import { StateGraph, END, START, MemorySaver } from "@langchain/langgraph";
import {
  Deliverables,
  DeliverablesArtifacts,
  DeliverablesExecution,
  DiscoveredSample,
  GraphStep,
  HarnessPlan,
  StageDiagnostic,
  TriageResult,
} from "../core";
import { llmService, mcpService, nativeBridge, logger } from "../services";
import { buildPlan } from "./planner";

export type { GraphStep };

export interface HarnessState {
  target: string;
  wish: string;
  mode?: string;
  history?: Array<{ role: "user" | "assistant"; content: string }>;
  board: string;
  triageInfo: Record<string, unknown>;
  kbFile?: string;
  kbExcerpt?: string;
  steps: GraphStep[];
  plan?: HarnessPlan;
  deliverables: {
    script?: string;
    key?: string;
    flag?: string;
    summary?: string;
  };
  isCompleted: boolean;
}

export type EventCallback = (event: {
  type: "NODE_EVENT" | "LOOT_REVEAL" | "LLM_DELTA" | "TARGET_DISCOVERED" | "STAGE_DIAGNOSTIC";
  step?: GraphStep;
  deliverables?: Deliverables;
  delta?: string;
  reasoningDelta?: string;
  model?: string;
  discoveredSamples?: string[];
  resolvedTarget?: string;
  diagnostic?: StageDiagnostic;
}) => void;

/** Narrow readers for MCP payloads: the shapes come from Python, so every
 *  field is checked before use rather than cast. */
function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function num(value: unknown): number {
  return typeof value === "number" ? value : 0;
}

function obj(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function arr(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** Flag-shaped strings found in real evidence; never invented. */
const FLAG_RE = /flag\{[^}]{1,200}\}|ctf\{[^}]{1,200}\}/gi;

function stepId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).substring(2, 8)}`;
}

/**
 * Classify the target without contacting anything. URL schemes and file
 * extensions decide the board; everything else stays "general".
 */
function classifyTarget(target: string): { board: string; kind: "url" | "file" | "unknown" } {
  const trimmed = target.trim();
  if (!trimmed) {
    return { board: "general", kind: "unknown" };
  }
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    return { board: "ctf-website", kind: "url" };
  }
  if (lower.endsWith(".apk") || lower.endsWith(".dex")) {
    return { board: "apk-reverse", kind: "file" };
  }
  if (lower.endsWith(".exe") || lower.endsWith(".dll") || lower.endsWith(".sys")) {
    return { board: "pe-reverse", kind: "file" };
  }
  if (lower.endsWith(".so") || lower.endsWith(".elf")) {
    return { board: "general", kind: "file" };
  }
  return { board: "general", kind: "file" };
}

/** Pull flag-shaped strings out of arbitrary evidence JSON. */
function harvestFlags(value: unknown, acc: Set<string>): void {
  if (typeof value === "string") {
    for (const m of value.matchAll(FLAG_RE)) acc.add(m[0]);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v) => harvestFlags(v, acc));
    return;
  }
  if (value && typeof value === "object") {
    Object.values(value as Record<string, unknown>).forEach((v) => harvestFlags(v, acc));
  }
}

const INTERACTIVE_ALLOWED_TOOLS = new Set<string>([
  "hash_file",
  "list_samples",
  "rizin_bin_info",
  "rizin_sections",
  "rizin_imports",
  "rizin_strings",
  "die_scan",
  "triage_pe",
  "search_pattern",
  "inspect_go_binary",
  "analyze_electron_app",
  "ghidra_headless_analyze",
  "make_x64dbg_breakpoint_script",
  "kb_router",
  "kb_read_file",
  "http_probe",
]);

function normalizeToolCallArgs(
  tool: string,
  inputArgs: Record<string, unknown>,
  target: string,
  kind: "url" | "file" | "unknown",
  wish: string
): Record<string, unknown> | null {
  const rawArgs: Record<string, unknown> = { ...inputArgs };
  if (tool === "kb_router" && !rawArgs.query) return null;
  if (tool === "kb_read_file" && !rawArgs.technique_path) return null;
  if (kind === "file" && target) {
    if (
      [
        "hash_file",
        "rizin_strings",
        "rizin_imports",
        "rizin_sections",
        "rizin_bin_info",
        "die_scan",
        "triage_pe",
        "search_pattern",
        "inspect_go_binary",
        "analyze_electron_app",
      ].includes(tool) &&
      !rawArgs.path
    ) {
      rawArgs.path = rawArgs.sample_path ?? rawArgs.file_path ?? target;
      delete rawArgs.sample_path;
      delete rawArgs.file_path;
    } else if (
      ["ghidra_headless_analyze", "make_x64dbg_breakpoint_script"].includes(tool) &&
      !rawArgs.sample_path
    ) {
      rawArgs.sample_path = rawArgs.path ?? rawArgs.file_path ?? target;
      delete rawArgs.path;
      delete rawArgs.file_path;
    }
  } else if (kind === "url" && tool === "http_probe" && !rawArgs.url) {
    rawArgs.url = target;
  }
  if (tool === "search_pattern" && !rawArgs.pattern) {
    const hexMatch = wish.match(
      /(?:pattern|search|搜索)\s*[:：]?\s*([0-9a-fA-F?]{2}(?:\s+[0-9a-fA-F?]{2})+)/i
    );
    if (!hexMatch) return null;
    rawArgs.pattern = hexMatch[1];
  }
  if (
    (tool === "android_package_info" || tool === "android_crypto_unpack_recipe") &&
    !rawArgs.package_name
  ) {
    return null;
  }
  if (tool === "run_sqlmap_request" && !rawArgs.request_path) {
    return null;
  }
  return rawArgs;
}

export function createHarnessEngine(onEvent?: EventCallback, signal?: AbortSignal) {
  const emit = (step: GraphStep) => {
    onEvent?.({ type: "NODE_EVENT", step });
  };

  const emitDiagnostic = (
    stageId: string,
    stageName: string,
    status: StageDiagnostic["status"],
    startedAt: number,
    summary: string,
    metrics: StageDiagnostic["metrics"],
    evidence?: Record<string, unknown>,
    error?: string
  ) => {
    onEvent?.({
      type: "STAGE_DIAGNOSTIC",
      diagnostic: {
        stageId,
        stageName,
        status,
        durationMs: Date.now() - startedAt,
        timestamp: Date.now(),
        summary,
        metrics,
        evidence,
        error,
      },
    });
  };

  const startStep = (
    agentId: string,
    title: string,
    detail: string,
    kbRef: string | undefined,
    parentId: string | null
  ): GraphStep => {
    const step: GraphStep = {
      id: stepId("node"),
      parentId,
      agentId,
      title,
      status: "running",
      detail,
      kbRef,
      timestamp: Date.now(),
    };
    emit(step);
    return step;
  };

  // ── Node 1: Triage — real fingerprint / probe through MCP ──
  const triageNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const startedAt = Date.now();
    let effectiveTarget = state.target.trim();
    let { board, kind } = classifyTarget(effectiveTarget);
    let discoveredCount = 0;
    let containerSamples: DiscoveredSample[] = [];
    let nativeTriage: TriageResult | null = null;

    // Stage external OS paths (e.g. Desktop/Downloads) into samples/_incoming/
    // and run native triage on both container directories and single files.
    const isHttpUrl = /^https?:\/\//i.test(effectiveTarget);
    if (!isHttpUrl && effectiveTarget && nativeBridge.isAvailable) {
      const looksAbsolute = /^[A-Za-z]:[\\/]/.test(effectiveTarget) || effectiveTarget.startsWith("/");
      if (looksAbsolute) {
        const staged = await nativeBridge.stageSample({ sourcePath: effectiveTarget });
        if (staged.target_path) {
          effectiveTarget = staged.target_path;
          const reclassified = classifyTarget(effectiveTarget);
          board = reclassified.board;
          kind = reclassified.kind;
        }
      }
      const discovered = await nativeBridge.triage(effectiveTarget);
      if (!discovered.error) {
        nativeTriage = discovered;
        if (discovered.isContainerDirectory) {
          containerSamples = discovered.discoveredSamples ?? [];
          discoveredCount = containerSamples.length;
          const resolved = discovered.resolvedBinary || discovered.resolvedBinaryPath;
          if (resolved) {
            effectiveTarget = resolved;
            const reclassified = classifyTarget(effectiveTarget);
            board = discovered.board || reclassified.board;
            kind = reclassified.kind;
            onEvent?.({
              type: "TARGET_DISCOVERED",
              discoveredSamples: containerSamples.map((s) => s.name),
              resolvedTarget: effectiveTarget,
            });
          }
        } else if (discovered.board) {
          board = discovered.board;
        }
      }
    }

    const step = startStep(
      "main",
      "目标初筛与特征检测",
      `解析目标特征: ${state.target}`,
      "kb/pe-reverse/techniques/01-triage/01-aob-signature-scan.md",
      state.steps.length > 0 ? state.steps[state.steps.length - 1].id : null
    );

    let triage: Record<string, unknown> = {
      kind,
      board,
      container_directory: nativeTriage?.containerDirectory,
      resolved_binary: effectiveTarget !== state.target.trim() ? effectiveTarget : undefined,
      discovered_samples: containerSamples.length > 0 ? containerSamples : undefined,
    };
    let status: GraphStep["status"] = "done";
    let detail = `类型识别: ${kind} · 归属板块: ${board}`;

    if (!mcpService.isAvailable) {
      status = "failed";
      detail = "MCP 桥不可用：请用 pnpm dev:desktop 启动 Tauri 宿主（纯浏览器模式无法调用工具链）";
    } else if (kind === "url") {
      try {
        const probe = obj(
          await mcpService.callTool("http_probe", { url: effectiveTarget, timeout: 15 }, 30)
        );
        const probeErr = str(probe.error);
        const httpStatus = num(probe.status) || null;
        triage = {
          kind,
          board,
          status: httpStatus,
          server: str(probe.server),
          content_type: str(probe.content_type),
          redirect_url: str(probe.redirect_url),
          headers: probe.headers,
          cookies: probe.cookies,
          body_preview: str(probe.body_preview),
          error: probeErr || undefined,
        };
        if (probeErr && !httpStatus) {
          status = "failed";
          detail = `HTTP 探测失败: ${probeErr}`;
        } else {
          detail = `HTTP ${httpStatus ?? "?"} · server=${str(probe.server) || "?"} · ${str(probe.content_type) || "?"}`;
        }
      } catch (err) {
        status = "failed";
        detail = `HTTP 探测失败: ${String(err)}`;
      }
    } else if (kind === "file") {
      let discoveredSamples: string[] = containerSamples.map((s) => s.name);
      const normTarget = effectiveTarget.replace(/\\/g, "/").replace(/\/+$/, "");
      const looksLikeSamplesDir = normTarget === "samples" || normTarget.startsWith("samples/");

      const tryDiscoverInSamples = async (): Promise<string | null> => {
        const subdir = normTarget === "samples" ? "" : normTarget.replace(/^samples\//i, "");
        const listing = obj(await mcpService.callTool("list_samples", { limit: 30, subdir }, 30));
        const items = arr(listing.samples).map(obj);
        const relPaths = items
          .map((it) => str(it.relative_path).replace(/\\/g, "/"))
          .filter((rel) => rel && !rel.toLowerCase().endsWith("readme.md") && !rel.endsWith(".gitkeep"))
          .map((rel) => `samples/${rel}`);
        if (relPaths.length === 0) return null;
        discoveredSamples = relPaths;
        discoveredCount = relPaths.length;
        const binaryRe = /\.(exe|dll|sys|apk|dex|so|elf|asar|bin|dmp)$/i;
        return relPaths.find((p) => binaryRe.test(p)) || relPaths[0];
      };

      try {
        let hash: Record<string, unknown>;
        try {
          hash = obj(await mcpService.callTool("hash_file", { path: effectiveTarget }, 30));
        } catch (firstErr) {
          if (looksLikeSamplesDir || String(firstErr).toLowerCase().includes("not a file")) {
            const candidate = await tryDiscoverInSamples();
            if (!candidate) throw firstErr;
            effectiveTarget = candidate;
            const reclassified = classifyTarget(effectiveTarget);
            board = reclassified.board;
            kind = reclassified.kind;
            onEvent?.({
              type: "TARGET_DISCOVERED",
              discoveredSamples,
              resolvedTarget: effectiveTarget,
            });
            hash = obj(await mcpService.callTool("hash_file", { path: effectiveTarget }, 30));
          } else {
            throw firstErr;
          }
        }

        let fileType = "";
        let compiler = "";
        try {
          const binInfo = obj(
            await mcpService.callTool("rizin_bin_info", { path: effectiveTarget }, 30)
          );
          const stdoutObj = obj(binInfo.stdout);
          const innerInfo = obj(stdoutObj.info);
          fileType = [str(innerInfo.bintype), str(innerInfo.class)].filter(Boolean).join("/");
          compiler = str(innerInfo.compiler);
        } catch {
          try {
            const die = obj(
              await mcpService.callTool("die_scan", { path: effectiveTarget }, 30)
            );
            const dieOut = obj(die.stdout);
            const detects = arr(dieOut.detects).map(obj);
            const firstValues = arr(detects[0]?.values).map(obj);
            fileType = str(detects[0]?.filetype) || str(firstValues[0]?.type);
            compiler = str(firstValues[0]?.name);
          } catch {
            // Optional tools may not be installed; ignore
          }
        }
        const ntRecord = nativeTriage ? (nativeTriage as unknown as Record<string, unknown>) : {};
        triage = {
          kind,
          board,
          resolved_target: effectiveTarget,
          container_directory: nativeTriage?.containerDirectory,
          resolved_binary: nativeTriage?.isContainerDirectory ? effectiveTarget : undefined,
          container_samples: containerSamples.length > 0 ? containerSamples : undefined,
          discovered_samples: discoveredSamples.length > 0 ? discoveredSamples : undefined,
          name: str(hash.name),
          size: num(hash.size) || null,
          md5: str(hash.md5),
          sha1: str(hash.sha1),
          sha256: str(hash.sha256),
          file_type: fileType || str(ntRecord.fileType) || undefined,
          arch: str(ntRecord.arch) || undefined,
          packer: str(ntRecord.packer) || undefined,
          compiler: compiler || str(ntRecord.compiler) || undefined,
          section_count: Array.isArray(ntRecord.sections) ? ntRecord.sections.length : undefined,
          import_count: Array.isArray(ntRecord.importedDlls) ? ntRecord.importedDlls.length : undefined,
          string_count: Array.isArray(ntRecord.stringsSample) ? ntRecord.stringsSample.length : undefined,
          capabilities: ntRecord.capabilities,
        };
        const kb = num(hash.size) ? `${(num(hash.size) / 1024).toFixed(1)} KB` : "size ?";
        const typeInfo = [fileType, compiler].filter(Boolean).join(" · ");
        const dirTag = discoveredSamples.length > 0 ? ` [目录自动发现 ${discoveredSamples.length} 样本]` : "";
        detail = `${str(hash.name) || effectiveTarget}${dirTag} · ${kb}${typeInfo ? ` · ${typeInfo}` : ""} · sha256 ${str(hash.sha256).slice(0, 16)}…`;
      } catch (err) {
        status = "failed";
        detail = `文件指纹失败（路径需相对仓库根）: ${String(err)}`;
      }
    } else {
      status = "failed";
      detail = `无法解析目标类型: ${state.target}（给 URL 或仓库内文件路径）`;
    }

    const doneStep: GraphStep = { ...step, status, detail, evidence: triage };
    emit(doneStep);
    emitDiagnostic(
      "target-discovery",
      "目标发现与初筛",
      status === "failed" ? "fail" : "pass",
      startedAt,
      detail,
      [
        { label: "Board", value: board, status: "pass" },
        { label: "Kind", value: kind, status: "pass" },
        { label: "Resolved Target", value: effectiveTarget, status: "pass" },
        {
          label: "Discovered Samples",
          value: discoveredCount,
          unit: "files",
          status: discoveredCount > 0 ? "pass" : "info",
        },
      ],
      { target: effectiveTarget, container: nativeTriage?.containerDirectory, triage },
      status === "failed" ? detail : undefined
    );
    return { target: effectiveTarget, board, triageInfo: triage, steps: [...state.steps, doneStep] };
  };

  // ── Node 2: KB routing — real kb_router query ──
  const kbRoutingNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const startedAt = Date.now();
    const parentId = state.steps[state.steps.length - 1]?.id || null;
    const kbRef =
      state.board === "windows"
        ? "kb/windows/README.md"
        : `kb/${state.board}/techniques/attack-network.md`;
    const step = startStep(
      "main",
      "攻击网拓扑路由匹配",
      `检索 ${state.board} 知识库与攻击链路...`,
      kbRef,
      parentId
    );

    // Build the query from real triage signals.
    // The KB index is keyed by technique topics (triage / static-analysis / …),
    // not filenames — querying with the sample name returns nothing. Build the
    // query from observed characteristics plus the board's own vocabulary.
    const info = state.triageInfo ?? {};
    const fileType = str(info.file_type);
    const topicHints: string[] = [];
    if (fileType.includes("PE")) topicHints.push("triage", "pe-structure");
    if (fileType.includes("ELF") || fileType.includes("MACH")) topicHints.push("static-analysis");
    if (info.packer) topicHints.push("crypto-unpack");
    if (info.server || info.content_type) topicHints.push("recon");
    if (!topicHints.length) topicHints.push("methodology", "triage");

    const signals: string[] = [
      ...topicHints,
      str(info.server),
      str(info.content_type),
      str(info.compiler),
    ];
    const query = signals.filter(Boolean).join(" ");

    let matches: Array<Record<string, unknown>> = [];
    let status: GraphStep["status"] = "done";
    let detail = `已对齐 ${state.board} 知识库`;
    let error = "";

    if (!mcpService.isAvailable) {
      status = "failed";
      detail = "MCP 桥不可用，无法检索知识库";
    } else {
      const boardArg = state.board === "general" ? "" : state.board;
      try {
        let result = obj(await mcpService.callTool("kb_router", { query, board: boardArg }, 60));
        matches = arr(result.top ?? result.results).map(obj);

        // Fallback: the specific topic missed, but the board itself always has
        // entry points. Retry with the board's broadest vocabulary so the chain
        // still grounds itself in real documents.
        if (matches.length === 0) {
          const broad = state.board === "pe-reverse" ? "pe" : state.board === "apk-reverse" ? "dex" : "methodology";
          result = obj(await mcpService.callTool("kb_router", { query: broad, board: boardArg }, 60));
          matches = arr(result.top ?? result.results).map(obj);
          if (matches.length > 0) {
            detail = `按主题查询未命中，回退到板块入口 · 命中 ${matches.length} 条`;
          }
        }

        if (matches.length > 0) {
          const first = matches[0];
          detail = detail.startsWith("按主题")
            ? detail
            : `命中 ${matches.length} 条 · 首选 [${str(first.id) || "?"}] priority=${num(first.priority) || "?"}`;
        } else {
          status = "failed";
          detail = `知识库无命中（query: ${query}）`;
        }
      } catch (err) {
        status = "failed";
        error = String(err);
        detail = `知识库检索失败: ${error}`;
      }
    }

    // Preload the top-ranked KB document right after routing so `plannerNode`
    // and `subAgentNode` both ground themselves in real KB methodology.
    let kbFile = "";
    let kbExcerpt = "";
    const topFiles = arr(matches[0]?.files).filter((f): f is string => typeof f === "string");
    if (topFiles[0]) {
      const rawPath = topFiles[0];
      kbFile = rawPath;
      if (nativeBridge.isAvailable && rawPath.includes("kb/")) {
        const kbRel = rawPath.slice(rawPath.indexOf("kb/"));
        const fullText = await nativeBridge.readKb(kbRel);
        if (fullText) {
          kbExcerpt = fullText.slice(0, 4500);
          kbFile = kbRel;
        }
      }
      if (!kbExcerpt && mcpService.isAvailable) {
        try {
          const strippedPath = rawPath.replace(/^.*?\bkb\/[^/]+\/techniques\//, "");
          const doc = obj(
            await mcpService.callTool(
              "kb_read_file",
              { technique_path: strippedPath, board: state.board === "general" ? "" : state.board },
              45
            )
          );
          const content = str(doc.content) || str(doc.text);
          const tail = str(doc.mcp_mapping_section);
          kbExcerpt = [content.slice(0, 3800), tail].filter(Boolean).join("\n\n");
          kbFile = str(doc.path) || rawPath;
        } catch {
          // Optional preload; subAgentNode still proceeds on triage evidence
        }
      }
    }

    const doneStep: GraphStep = {
      ...step,
      status,
      detail,
      kbRef: kbFile || kbRef,
      evidence: {
        query,
        match_count: matches.length,
        loaded_doc: kbFile || undefined,
        matches: matches.slice(0, 5).map((m) => ({
          id: str(m.id),
          priority: num(m.priority),
          files: arr(m.files).filter((f): f is string => typeof f === "string").slice(0, 3),
        })),
        error: error || undefined,
      },
    };
    emit(doneStep);
    emitDiagnostic(
      "kb-routing",
      "知识库攻击网路由",
      status === "failed" ? "fail" : "pass",
      startedAt,
      detail,
      [
        { label: "Board", value: state.board, status: "pass" },
        { label: "Query", value: query, status: "info" },
        { label: "Matches", value: matches.length, unit: "docs", status: matches.length > 0 ? "pass" : "warn" },
      ],
      { query, match_count: matches.length, loaded_doc: kbFile || undefined, error: error || undefined },
      error || undefined
    );
    return { kbFile, kbExcerpt, steps: [...state.steps, doneStep] };
  };

  // ── Node 3: AI plan — validated against the tools this harness exposes ──
  const plannerNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const startedAt = Date.now();
    const parentId = state.steps[state.steps.length - 1]?.id || null;
    const step = startStep(
      "planner",
      "AI 任务规划",
      "根据初筛证据与知识库命中生成执行计划...",
      state.kbFile || undefined,
      parentId
    );

    try {
      const plan = await buildPlan({
        target: state.target,
        wish: state.wish,
        board: state.board,
        triage: state.triageInfo,
        kbExcerpt: state.kbExcerpt,
        signal,
      });
      const doneStep: GraphStep = {
        ...step,
        status: "done",
        detail: `${plan.summary} · ${plan.steps.length} 步 · ${plan.source === "llm" ? "LLM 规划" : "领域回退"}`,
        evidence: {
          source: plan.source,
          summary: plan.summary,
          steps: plan.steps,
          script_lines: plan.script ? plan.script.split("\n").length : 0,
        },
      };
      emit(doneStep);
      emitDiagnostic(
        "planner",
        "AI 任务规划",
        plan.source === "llm" ? "pass" : "warn",
        startedAt,
        `${plan.steps.length} 步计划（${plan.source === "llm" ? "LLM" : "领域回退"}）`,
        [
          { label: "Source", value: plan.source, status: plan.source === "llm" ? "pass" : "warn" },
          { label: "Planned Steps", value: plan.steps.length, unit: "steps", status: "pass" },
          {
            label: "Verification Script",
            value: plan.script ? `${plan.script.split("\n").length} lines` : "none",
            status: plan.script ? "pass" : "info",
          },
        ],
        { summary: plan.summary, steps: plan.steps, source: plan.source }
      );
      return { plan, steps: [...state.steps, doneStep] };
    } catch (err) {
      if (signal?.aborted) throw err;
      const failedStep: GraphStep = {
        ...step,
        status: "failed",
        detail: `规划失败: ${String(err)}`,
      };
      emit(failedStep);
      emitDiagnostic(
        "planner",
        "AI 任务规划",
        "fail",
        startedAt,
        `规划失败: ${String(err)}`,
        [{ label: "Status", value: "Failed", status: "fail" }],
        undefined,
        String(err)
      );
      return { steps: [...state.steps, failedStep] };
    }
  };

  // ── Node 4: Deep analysis + evidence closure ──
  const subAgentNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const parentId = state.steps[state.steps.length - 1]?.id || null;
    const { kind } = classifyTarget(state.target);
    const staticStartedAt = Date.now();

    // Sub-agent A: target-aware static triage (PE / APK / ASAR / ELF / Go / Text).
    const lowerTarget = state.target.toLowerCase();
    const isAsar = lowerTarget.endsWith(".asar");
    const isApkOrDex = lowerTarget.endsWith(".apk") || lowerTarget.endsWith(".dex");
    const isPlainDoc = /\.(md|txt|json|ya?ml|toml|ini|csv|html?)$/i.test(lowerTarget);
    const isPe =
      lowerTarget.endsWith(".exe") ||
      lowerTarget.endsWith(".dll") ||
      lowerTarget.endsWith(".sys") ||
      str(state.triageInfo.file_type).toUpperCase().includes("PE");
    const staticTitle = isAsar
      ? "静态子Agent: Electron ASAR 审计"
      : isApkOrDex
        ? "静态子Agent: Android 样本特征与字符串扫描"
        : isPlainDoc
          ? "静态子Agent: 文本目标基线"
          : "静态子Agent: 样本深度初筛";
    const staticStep = startStep(
      "sub-static",
      staticTitle,
      kind === "file" ? `分析本地样本: ${state.target}` : "目标不是本地文件，跳过二进制初筛",
      "kb/pe-reverse/techniques/03-static-analysis/01-struct-reconstruction.md",
      parentId
    );

    let binaryEvidence: Record<string, unknown> = {};
    let staticStatus: GraphStep["status"] = "done";
    let staticDetail = "已跳过（非二进制目标）";

    if (kind === "file" && mcpService.isAvailable) {
      try {
        if (isPlainDoc) {
          binaryEvidence = { note: "文本/配置类文件，跳过 PE 二进制解析", hash: state.triageInfo.sha256 };
          staticDetail = `文本文件 (${state.target}) · 跳过 PE 节区/导入表扫描`;
        } else if (isAsar) {
          const elec = obj(await mcpService.callTool("analyze_electron_app", { path: state.target }, 120));
          binaryEvidence = elec;
          staticDetail = `Electron=${String(elec.is_electron)} · IPC=${arr(elec.ipc_channels).length} · files=${num(elec.file_count)}`;
        } else if (isApkOrDex) {
          const die = obj(await mcpService.callTool("die_scan", { path: state.target }, 60));
          const strs = obj(await mcpService.callTool("rizin_strings", { path: state.target, limit: 200 }, 60));
          const strOut = obj(strs.stdout);
          binaryEvidence = {
            die_scan: die.stdout,
            string_count: num(strOut.strings_total) || arr(strOut.strings).length,
            strings_sample: arr(strOut.strings).slice(0, 30),
          };
          staticDetail = `APK/DEX 扫描完成 · strings=${binaryEvidence.string_count}`;
        } else if (isPe) {
          const triage = obj(
            await mcpService.callTool("triage_pe", { path: state.target }, 180)
          );
          const hashes = obj(triage.hashes);
          const info = obj(obj(obj(triage.rizin_info).stdout).info);
          const sections = arr(obj(obj(triage.sections).stdout).sections);
          const imports = arr(obj(obj(triage.imports).stdout).imports);
          const strings = arr(obj(obj(triage.strings).stdout).strings);
          const fileType = [str(info.bintype), str(info.class)].filter(Boolean).join("/");
          const arch = [str(info.arch), str(info.bits)].filter(Boolean).join(" ");

          binaryEvidence = {
            name: str(hashes.name),
            size: num(hashes.size),
            file_type: fileType,
            arch,
            entry: str(info.entry),
            subsystem: str(info.subsys),
            compiler: str(info.compiler),
            section_count: sections.length,
            import_count: num(obj(obj(triage.imports).stdout).imports_total) || imports.length,
            string_count: num(obj(obj(triage.strings).stdout).strings_total) || strings.length,
            strings_sample: strings.slice(0, 40),
          };
          staticDetail = `${fileType || "?"} · ${arch || "?"} · sections=${sections.length} imports=${imports.length} strings=${num(obj(obj(triage.strings).stdout).strings_total) || strings.length}`;
        } else {
          // ELF / SO / firmware / generic binary: use rizin_bin_info + rizin_strings instead of triage_pe.
          const binInfo = obj(await mcpService.callTool("rizin_bin_info", { path: state.target }, 60));
          const strs = obj(await mcpService.callTool("rizin_strings", { path: state.target, limit: 200 }, 60));
          const info = obj(obj(binInfo.stdout).info);
          const strOut = obj(strs.stdout);
          const fileType = [str(info.bintype), str(info.class)].filter(Boolean).join("/") || str(state.triageInfo.file_type);
          const arch = [str(info.arch), str(info.bits)].filter(Boolean).join(" ") || str(state.triageInfo.arch);
          binaryEvidence = {
            file_type: fileType,
            arch,
            entry: str(info.entry),
            compiler: str(info.compiler),
            string_count: num(strOut.strings_total) || arr(strOut.strings).length,
            strings_sample: arr(strOut.strings).slice(0, 40),
          };
          staticDetail = `${fileType || "Binary"} · ${arch || "?"} · strings=${binaryEvidence.string_count}`;
        }

        if (
          !isPlainDoc &&
          !isApkOrDex &&
          !isAsar &&
          (str(binaryEvidence.compiler).toLowerCase().includes("go") ||
            str(state.triageInfo.compiler).toLowerCase().includes("go") ||
            state.wish.toLowerCase().includes("go"))
        ) {
          try {
            const goRes = obj(await mcpService.callTool("inspect_go_binary", { path: state.target, max_user_funcs: 50 }, 60));
            if (goRes.is_go) {
              binaryEvidence.go_info = {
                go_version: str(goRes.go_version),
                module_path: str(goRes.module_path),
                user_function_count: num(goRes.user_function_count),
                user_functions: arr(goRes.user_functions).slice(0, 30),
              };
              staticDetail += ` · Go(${str(goRes.go_version)}) funcs=${num(goRes.user_function_count)}`;
            }
          } catch {
            // Optional Go enrichment
          }
        }
      } catch (err) {
        staticStatus = "failed";
        staticDetail = `静态深度初筛失败: ${String(err)}`;
      }
    } else if (kind === "url") {
      binaryEvidence = {
        status: state.triageInfo.status,
        server: state.triageInfo.server,
        content_type: state.triageInfo.content_type,
        headers: state.triageInfo.headers,
        cookies: state.triageInfo.cookies,
        body_preview: state.triageInfo.body_preview,
      };
      staticStatus = "done";
      staticDetail = "Web 目标：已汇总响应头、Cookie 与页面摘要证据";
    } else if (!mcpService.isAvailable) {
      staticStatus = "failed";
      staticDetail = "MCP 桥不可用";
    }

    const doneStatic: GraphStep = {
      ...staticStep,
      status: staticStatus,
      detail: staticDetail,
      evidence: binaryEvidence,
    };
    emit(doneStatic);
    emitDiagnostic(
      "static-triage",
      "静态深度初筛",
      staticStatus === "failed" ? "fail" : "pass",
      staticStartedAt,
      staticDetail,
      [
        { label: "Target Kind", value: kind, status: "pass" },
        { label: "Static Status", value: staticStatus, status: staticStatus === "failed" ? "fail" : "pass" },
        { label: "Evidence Fields", value: Object.keys(binaryEvidence).length, unit: "keys", status: "pass" },
      ],
      binaryEvidence,
      staticStatus === "failed" ? staticDetail : undefined
    );
    // Sub-agent B: expose preloaded KB methodology (or fetch on demand).
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const dynamicStep = startStep(
      "sub-dynamic",
      "动态子Agent: 知识库技术文档加载",
      "读取首选技术文件...",
      state.kbFile || "kb/pe-reverse/techniques/04-dynamic-analysis/05-anti-debug-bypass.md",
      parentId
    );

    let kbExcerpt = state.kbExcerpt ?? "";
    let kbFile = state.kbFile ?? "";
    let dynamicStatus: GraphStep["status"] = "done";
    let dynamicDetail = kbExcerpt
      ? `已加载 ${kbFile}（${kbExcerpt.length} 字符）`
      : "未加载知识库文档";

    if (!kbExcerpt && mcpService.isAvailable) {
      const kbStep = [...state.steps].reverse().find((s) => s.title.includes("攻击网"));
      const topMatch = (kbStep?.evidence?.matches ?? [])[0] as
        | { id?: string; files?: string[] }
        | undefined;
      if (topMatch?.files?.[0]) {
        try {
          const rawPath = topMatch.files[0];
          const strippedPath = rawPath.replace(/^.*?\bkb\/[^/]+\/techniques\//, "");
          const doc = obj(
            await mcpService.callTool(
              "kb_read_file",
              { technique_path: strippedPath, board: state.board === "general" ? "" : state.board },
              60
            )
          );
          const content = str(doc.content) || str(doc.text);
          const tail = str(doc.mcp_mapping_section);
          kbExcerpt = [content.slice(0, 4000), tail].filter(Boolean).join("\n\n");
          kbFile = str(doc.path) || topMatch.files[0];
          dynamicDetail = `已加载 ${kbFile}（${content.length} 字符）`;
        } catch (err) {
          dynamicStatus = "failed";
          dynamicDetail = `技术文档读取失败: ${String(err)}`;
        }
      } else {
        dynamicStatus = "failed";
        dynamicDetail = "无知识库命中，跳过文档加载";
      }
    } else if (!kbExcerpt && !mcpService.isAvailable) {
      dynamicStatus = "failed";
      dynamicDetail = "MCP 桥不可用";
    }

    const doneDynamic: GraphStep = {
      ...dynamicStep,
      status: dynamicStatus,
      detail: dynamicDetail,
      kbRef: kbFile || dynamicStep.kbRef,
      evidence: { file: kbFile, excerpt_chars: kbExcerpt.length },
    };
    emit(doneDynamic);

    // ── Execute Planned Tool Steps (sub-ai) ──
    const extraSteps: GraphStep[] = [];
    const plannedOutputs: Record<string, unknown> = {};
    const alreadyCovered = new Set<string>(["hash_file"]);
    if (isPe) alreadyCovered.add("triage_pe");
    if (isApkOrDex) {
      alreadyCovered.add("die_scan");
      alreadyCovered.add("rizin_strings");
    }
    if (isAsar) alreadyCovered.add("analyze_electron_app");

    if (mcpService.isAvailable && state.plan?.steps?.length) {
      for (const pStep of state.plan.steps) {
        if (signal?.aborted) {
          throw new Error("Execution aborted by user");
        }
        const rawArgs: Record<string, unknown> = { ...(pStep.args ?? {}) };
        if (alreadyCovered.has(pStep.tool)) continue;
        if (pStep.tool === "kb_router" && !rawArgs.query) continue;
        if (pStep.tool === "kb_read_file" && !rawArgs.technique_path) continue;
        if (pStep.tool === "http_probe" && (!rawArgs.url || rawArgs.url === state.target)) continue;

        // Normalize target parameter name across MCP tool conventions.
        if (kind === "file") {
          if (
            ["rizin_strings", "rizin_imports", "rizin_sections", "rizin_bin_info", "die_scan", "search_pattern", "inspect_go_binary", "analyze_electron_app"].includes(
              pStep.tool
            ) &&
            !rawArgs.path
          ) {
            rawArgs.path = rawArgs.sample_path ?? rawArgs.file_path ?? state.target;
            delete rawArgs.sample_path;
            delete rawArgs.file_path;
          } else if (
            ["ghidra_headless_analyze", "make_x64dbg_breakpoint_script"].includes(pStep.tool) &&
            !rawArgs.sample_path
          ) {
            rawArgs.sample_path = rawArgs.path ?? rawArgs.file_path ?? state.target;
            delete rawArgs.path;
            delete rawArgs.file_path;
          }
        } else if (kind === "url" && pStep.tool === "http_probe" && !rawArgs.url) {
          rawArgs.url = state.target;
        }
        if (pStep.tool === "search_pattern" && !rawArgs.pattern) {
          const hexMatch = state.wish.match(
            /(?:pattern|search|搜索)\s*[:：]?\s*([0-9a-fA-F?]{2}(?:\s+[0-9a-fA-F?]{2})+)/i
          );
          if (!hexMatch) continue;
          rawArgs.pattern = hexMatch[1];
        }
        if (
          (pStep.tool === "android_package_info" || pStep.tool === "android_crypto_unpack_recipe") &&
          !rawArgs.package_name
        ) {
          continue;
        }
        if (pStep.tool === "run_sqlmap_request" && !rawArgs.request_path) {
          continue;
        }

        const aiStep = startStep(
          "sub-ai",
          `计划执行: ${pStep.title}`,
          `${pStep.tool}(${JSON.stringify(rawArgs).slice(0, 120)})`,
          undefined,
          parentId
        );
        try {
          const timeoutSecs = pStep.tool === "ghidra_headless_analyze" ? 300 : 90;
          const toolRes = obj(await mcpService.callTool(pStep.tool, rawArgs, timeoutSecs));
          plannedOutputs[pStep.id] = { tool: pStep.tool, result: toolRes };
          alreadyCovered.add(`${pStep.tool}:${JSON.stringify(rawArgs)}`);
          const doneAi: GraphStep = {
            ...aiStep,
            status: "done",
            detail: `${pStep.tool} 完成`,
            evidence: toolRes,
          };
          emit(doneAi);
          extraSteps.push(doneAi);
        } catch (err) {
          const failedAi: GraphStep = {
            ...aiStep,
            status: "failed",
            detail: `${pStep.tool} 失败: ${String(err).slice(0, 160)}`,
          };
          emit(failedAi);
          extraSteps.push(failedAi);
        }
      }
    }

    // Explicit hex-pattern search requested in user prompt if not already executed by plan.
    if (mcpService.isAvailable && kind === "file" && !isPlainDoc) {
      const hexMatch = state.wish.match(/(?:pattern|search|搜索)\s*[:：]?\s*([0-9a-fA-F?]{2}(?:\s+[0-9a-fA-F?]{2})+)/i);
      const alreadySearched = Object.values(plannedOutputs).some(
        (v) => (v as { tool?: string })?.tool === "search_pattern"
      );
      if (hexMatch && !alreadySearched) {
        const aiStep = startStep(
          "sub-ai",
          "自主工具调度: 特征字节码搜索",
          `search_pattern(${hexMatch[1]})`,
          undefined,
          parentId
        );
        try {
          const patRes = obj(
            await mcpService.callTool("search_pattern", { path: state.target, pattern: hexMatch[1], max_matches: 20 }, 60)
          );
          binaryEvidence.pattern_matches = patRes.matches;
          const doneAi: GraphStep = {
            ...aiStep,
            status: "done",
            detail: `命中 ${num(patRes.matches_returned)} 处偏移`,
            evidence: patRes,
          };
          emit(doneAi);
          extraSteps.push(doneAi);
        } catch (err) {
          const failedAi: GraphStep = {
            ...aiStep,
            status: "failed",
            detail: `search_pattern 失败: ${String(err)}`,
          };
          emit(failedAi);
          extraSteps.push(failedAi);
        }
      }
    }
    if (Object.keys(plannedOutputs).length > 0) {
      binaryEvidence.planned_results = plannedOutputs;
    }

    // ── Evidence closure: flags come from real evidence; the LLM only synthesizes ──
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const flags = new Set<string>();
    harvestFlags(state.triageInfo, flags);
    harvestFlags(binaryEvidence, flags);
    const preExecFlags = [...flags];

    let summary = "分析完成。";
    let script = "";
    let key = "";
    let llmUsed = false;
    const llmStartedAt = Date.now();

    if (llmService.canInvoke()) {
      try {
        const priorHistory = (state.history ?? []).slice(-6).map((m) => ({
          role: m.role,
          content: m.content.slice(0, 1500),
        }));
        const res = await llmService.streamComplete(
          [
            {
              role: "system",
              content:
                "你是二进制逆向工程与安全分析专家。基于给定的真实证据输出结构化 Markdown 研判结论，并在需要时附带一段完整可运行的 ```python 复现/提取脚本。" +
                "严格引用证据中真实出现的哈希、节区、导入表、字符串或技术路径，禁止编造地址、密钥或 flag。" +
                "若从证据中确认了密钥，单独用一行 `KEY: <value>` 标出。",
            },
            ...priorHistory,
            {
              role: "user",
              content: [
                `目标: ${state.target}`,
                `归属板块: ${state.board}`,
                `初筛证据: ${JSON.stringify(state.triageInfo)}`,
                `深度初筛证据: ${JSON.stringify(binaryEvidence)}`,
                preExecFlags.length ? `已从证据中提取的 flag: ${preExecFlags.join(", ")}` : "证据中未发现现成 flag",
                kbExcerpt ? `知识库参考(${kbFile}):\n${kbExcerpt}` : "无知识库参考",
                `用户需求: ${state.wish || "还原核心校验算法并生成复现脚本"}`,
              ].join("\n"),
            },
          ],
          {
            maxTokens: 1800,
            temperature: 0.2,
            signal,
            onToken: (delta) => onEvent?.({ type: "LLM_DELTA", delta, model: llmService.getModel() }),
            onReasoning: (reasoningDelta) =>
              onEvent?.({ type: "LLM_DELTA", reasoningDelta, model: llmService.getModel() }),
          }
        );
        const rawText = res.content.trim();
        if (rawText.startsWith("{") && rawText.endsWith("}")) {
          try {
            const parsed = JSON.parse(rawText);
            if (parsed.summary) summary = String(parsed.summary);
            if (parsed.script) script = String(parsed.script);
            if (parsed.key) key = String(parsed.key);
          } catch {
            summary = rawText;
          }
        } else if (rawText) {
          const pyMatch = /```python\r?\n([\s\S]*?)```/i.exec(rawText);
          if (pyMatch?.[1]) {
            script = pyMatch[1].trim();
          }
          const keyMatch = /^KEY:\s*(.+)$/im.exec(rawText);
          if (keyMatch?.[1]) {
            key = keyMatch[1].trim();
          }
          summary = rawText.replace(/```python[\s\S]*?```/gi, "").trim() || rawText;
        }
        llmUsed = Boolean(rawText);
      } catch (err) {
        if (signal?.aborted) throw err;
        logger.warn("harness", `LLM 合成失败，使用证据摘要: ${String(err)}`);
      }
    }

    if (!llmUsed) {
      const parts = [
        `目标: ${state.target} (${state.board})`,
        staticDetail,
        dynamicDetail,
      ];
      if (preExecFlags.length) parts.push(`证据中的 flag: ${preExecFlags.join(", ")}`);
      summary = parts.join("\n");
    }

    emitDiagnostic(
      "llm-stream",
      "LLM 证据综合",
      llmUsed ? "pass" : "warn",
      llmStartedAt,
      llmUsed
        ? `模型 ${llmService.getModel()} 已生成研判结论（${summary.length} 字符）`
        : "LLM 不可用或调用失败，已回退到证据摘要",
      [
        { label: "Model", value: llmService.getModel(), status: "info" },
        { label: "LLM Used", value: llmUsed ? "yes" : "no", status: llmUsed ? "pass" : "warn" },
        { label: "Summary Length", value: summary.length, unit: "chars", status: "pass" },
        { label: "Script", value: script ? "present" : "none", status: script ? "pass" : "info" },
      ],
      { llm_synthesized: llmUsed, script_lines: script ? script.split("\n").length : 0 }
    );

    // ── Execute the verification script when one was produced ──
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    let executable = (script || state.plan?.script || "").trim();
    let executionOutput: DeliverablesExecution | undefined;
    const execSteps: GraphStep[] = [];
    if (executable) {
      if (nativeBridge.isAvailable) {
        const execStartedAt = Date.now();
        const execNode = startStep(
          "sub-exec",
          "复现脚本执行",
          `执行 ${executable.split("\n").length} 行 Python 验证脚本...`,
          undefined,
          parentId
        );
        const execRes = await nativeBridge.execPython(executable, 120);
        if (execRes.stdout) {
          harvestFlags(execRes.stdout, flags);
        }
        executionOutput = {
          success: execRes.success,
          stdout: execRes.stdout,
          stderr: execRes.stderr,
          exitCode: execRes.exitCode ?? null,
          executionTimeMs: execRes.executionTimeMs,
          timedOut: execRes.timedOut,
        };
        const execStep: GraphStep = {
          ...execNode,
          status: execRes.success ? "done" : "failed",
          detail: execRes.success
            ? `退出码 0 · ${execRes.executionTimeMs ?? 0}ms · stdout ${execRes.stdout.length} 字符`
            : `执行失败${execRes.timedOut ? "（超时）" : ""}: ${
                execRes.stderr.slice(0, 200) || "无 stderr"
              }`,
          evidence: {
            exit_code: execRes.exitCode ?? null,
            execution_time_ms: execRes.executionTimeMs,
            timed_out: Boolean(execRes.timedOut),
            stdout: execRes.stdout.slice(0, 4000),
            stderr: execRes.stderr.slice(0, 4000),
          },
        };
        emit(execStep);
        execSteps.push(execStep);

        // One-shot script self-repair when execution failed with a Python runtime/syntax error.
        if (!execRes.success && !execRes.timedOut && llmService.canInvoke() && !signal?.aborted) {
          try {
            const repairCompletion = await llmService.complete(
              [
                {
                  role: "system",
                  content:
                    "你是 Python 逆向验证脚本修复助手。给定执行报错的 Python 脚本、stderr 与真实初筛证据，" +
                    "修复语法、编码、路径、导入或解算错误。只输出完整可运行的 ```python 代码块，不要附加解释，禁止编造地址、密钥或 flag。",
                },
                {
                  role: "user",
                  content: [
                    `目标: ${state.target}`,
                    `初筛证据摘要: ${JSON.stringify(state.triageInfo).slice(0, 1500)}`,
                    `原脚本:\n\`\`\`python\n${executable}\n\`\`\``,
                    `stderr:\n${execRes.stderr.slice(0, 2000)}`,
                    execRes.stdout ? `stdout:\n${execRes.stdout.slice(0, 800)}` : "",
                  ]
                    .filter(Boolean)
                    .join("\n\n"),
                },
              ],
              { maxTokens: 1500, temperature: 0.1, signal }
            );
            const pyFixMatch = /```python\r?\n([\s\S]*?)```/i.exec(repairCompletion.content);
            const repairedCode = (pyFixMatch?.[1] ?? repairCompletion.content)
              .replace(/^```\w*\r?\n?|```$/g, "")
              .trim();
            if (repairedCode && repairedCode !== executable && !signal?.aborted) {
              const retryNode = startStep(
                "sub-exec",
                "复现脚本自修复重试",
                `根据 stderr 修复后重试（${repairedCode.split("\n").length} 行）...`,
                undefined,
                execStep.id
              );
              const retryRes = await nativeBridge.execPython(repairedCode, 120);
              if (retryRes.stdout) {
                harvestFlags(retryRes.stdout, flags);
              }
              executable = repairedCode;
              script = repairedCode;
              executionOutput = {
                success: retryRes.success,
                stdout: retryRes.stdout,
                stderr: retryRes.stderr,
                exitCode: retryRes.exitCode ?? null,
                executionTimeMs: retryRes.executionTimeMs,
                timedOut: retryRes.timedOut,
              };
              const retryStep: GraphStep = {
                ...retryNode,
                status: retryRes.success ? "done" : "failed",
                detail: retryRes.success
                  ? `自修复通过 · ${retryRes.executionTimeMs ?? 0}ms · stdout ${retryRes.stdout.length} 字符`
                  : `自修复后仍失败: ${retryRes.stderr.slice(0, 200) || "无 stderr"}`,
                evidence: {
                  repaired: true,
                  exit_code: retryRes.exitCode ?? null,
                  execution_time_ms: retryRes.executionTimeMs,
                  timed_out: Boolean(retryRes.timedOut),
                  stdout: retryRes.stdout.slice(0, 4000),
                  stderr: retryRes.stderr.slice(0, 4000),
                },
              };
              emit(retryStep);
              execSteps.push(retryStep);
            }
          } catch (repairErr) {
            if (signal?.aborted) throw repairErr;
            logger.warn("harness", `复现脚本自修复跳过: ${String(repairErr)}`);
          }
        }

        const finalExecStep = execSteps[execSteps.length - 1];
        const finalStdout = executionOutput.stdout ?? "";
        const finalStderr = executionOutput.stderr ?? "";
        emitDiagnostic(
          "script-execution",
          "复现脚本执行",
          executionOutput.success ? "pass" : "fail",
          execStartedAt,
          finalExecStep.detail,
          [
            {
              label: "Exit Code",
              value: executionOutput.exitCode ?? -1,
              status: executionOutput.success ? "pass" : "fail",
            },
            {
              label: "Duration",
              value: executionOutput.executionTimeMs ?? 0,
              unit: "ms",
              status: "pass",
            },
            { label: "Stdout", value: finalStdout.length, unit: "chars", status: "info" },
            {
              label: "Stderr",
              value: finalStderr.length,
              unit: "chars",
              status: finalStderr ? "warn" : "pass",
            },
          ],
          {
            exit_code: executionOutput.exitCode,
            timed_out: executionOutput.timedOut,
            self_repaired: execSteps.length > 1,
          },
          executionOutput.success ? undefined : finalStderr.slice(0, 500)
        );
      } else {
        emitDiagnostic(
          "script-execution",
          "复现脚本执行",
          "skipped",
          Date.now(),
          "脚本已生成，但当前环境没有 Tauri 宿主，未执行",
          [{ label: "Status", value: "Skipped", status: "info" }]
        );
      }
    }

    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const realFlags = [...flags];
    const deliverables: Deliverables = {
      script: script || state.plan?.script || undefined,
      key: key || undefined,
      // Only ever a string that actually appeared in collected evidence or solver stdout.
      flag: realFlags[0],
      summary,
      executionOutput,
    };

    let savedArtifacts: DeliverablesArtifacts | undefined;
    if (nativeBridge.isAvailable && (summary || deliverables.script)) {
      const saveStartedAt = Date.now();
      savedArtifacts = await nativeBridge.saveReport({
        target: state.target,
        summary,
        script: deliverables.script,
        key: deliverables.key,
        flag: deliverables.flag,
        executionOutput,
      });
      deliverables.savedArtifacts = savedArtifacts;
      emitDiagnostic(
        "forensics-deliverables",
        "取证与交付物",
        savedArtifacts.status === "saved" ? "pass" : "warn",
        saveStartedAt,
        savedArtifacts.status === "saved"
          ? `已保存 ${savedArtifacts.report_path}${
              savedArtifacts.script_path ? ` 与 ${savedArtifacts.script_path}` : ""
            }`
          : `交付物未落盘: ${savedArtifacts.status ?? "unknown"}`,
        [
          {
            label: "Report",
            value: savedArtifacts.report_path ?? "none",
            status: savedArtifacts.report_path ? "pass" : "warn",
          },
          {
            label: "Script",
            value: savedArtifacts.script_path ?? "none",
            status: savedArtifacts.script_path ? "pass" : "info",
          },
        ],
        { report_path: savedArtifacts.report_path, script_path: savedArtifacts.script_path }
      );
    } else {
      emitDiagnostic(
        "forensics-deliverables",
        "取证与交付物",
        "skipped",
        Date.now(),
        "当前环境无法落盘交付物",
        [{ label: "Status", value: "Skipped", status: "info" }]
      );
    }

    const joinStep: GraphStep = {
      id: stepId("join"),
      parentId: staticStep.id,
      agentId: "main",
      title: "证据闭环: 算法提取与复现脚本",
      status: "done",
      detail: summary.slice(0, 200),
      kbRef: kbFile || "kb/general/techniques/crypto/01-algorithm-identification.md",
      evidence: {
        llm_synthesized: llmUsed,
        flags_from_evidence: realFlags,
        key,
        script_executed: executionOutput ? executionOutput.success : false,
        report_path: savedArtifacts?.report_path,
        script_path: savedArtifacts?.script_path,
      },
      timestamp: Date.now(),
    };
    emit(joinStep);

    onEvent?.({ type: "LOOT_REVEAL", deliverables });

    return {
      steps: [
        ...state.steps,
        doneStatic,
        doneDynamic,
        ...extraSteps,
        ...execSteps,
        joinStep,
      ],
      deliverables,
      isCompleted: true,
    };
  };

  // ── Node 5: Lightweight Interactive Mode (fast multi-turn + on-demand MCP tools, no report spam) ──
  const interactiveNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const startedAt = Date.now();
    const parentId = state.steps[state.steps.length - 1]?.id || null;
    const { kind } = classifyTarget(state.target);
    const interactiveSteps: GraphStep[] = [];
    const toolOutputs: Array<{ tool: string; args: Record<string, unknown>; result: Record<string, unknown> }> = [];

    if (!llmService.canInvoke()) {
      const fallbackMsg = [
        state.target ? `当前目标: \`${state.target}\` (${state.board || "general"})` : "当前未指定样本目标。",
        Object.keys(state.triageInfo ?? {}).length > 0
          ? `初筛摘要: \`${JSON.stringify(state.triageInfo).slice(0, 500)}\``
          : "",
        state.kbFile ? `参考知识库: \`${state.kbFile}\`` : "",
        "当前未配置可用的 LLM API Key（或本地模型端点），仅完成快速初筛与知识库定位。",
      ]
        .filter(Boolean)
        .join("\n\n");
      onEvent?.({ type: "LLM_DELTA", delta: fallbackMsg, model: llmService.getModel() });
      emitDiagnostic(
        "interactive-turn",
        "交互对话轮次",
        "warn",
        startedAt,
        "LLM 未配置，已返回初筛与知识库摘要",
        [{ label: "LLM", value: "offline", status: "warn" }]
      );
      return { steps: [...state.steps, ...interactiveSteps], isCompleted: true };
    }

    const priorHistory = (state.history ?? []).slice(-10).map((m) => ({
      role: m.role,
      content: m.content.slice(0, 2000),
    }));

    const contextBlock = [
      state.target ? `当前目标: ${state.target} (board=${state.board || "general"}, kind=${kind})` : "当前未绑定具体目标文件/URL。",
      Object.keys(state.triageInfo ?? {}).length > 0
        ? `缓存初筛证据: ${JSON.stringify(state.triageInfo)}`
        : "",
      state.kbExcerpt ? `知识库节选(${state.kbFile}):\n${state.kbExcerpt.slice(0, 3000)}` : "",
      `MCP 工具桥可用: ${mcpService.isAvailable ? "是" : "否"}`,
    ]
      .filter(Boolean)
      .join("\n");

    const systemPrompt =
      "你是 Open-ReverseLab 交互式逆向工程助手（Interactive 模式）。\n" +
      "回答必须简洁、准确，严格基于真实证据与知识库方法论，禁止编造地址、密钥或 flag。\n" +
      (mcpService.isAvailable
        ? "若现有初筛证据与对话上下文已足够回答用户问题，直接输出 Markdown 回复。\n" +
          "仅当必须补充采集具体证据时，不要输出任何正文，只输出一段 `<tool_calls>[{\"tool\":\"工具名\",\"args\":{...},\"title\":\"简短说明\"}]</tool_calls>`（最多 3 个工具）。\n" +
          "可调用工具与参数签名：\n" +
          "- hash_file({path}), list_samples({subdir?, limit?}), rizin_bin_info({path}), rizin_sections({path}), rizin_imports({path, limit?}), rizin_strings({path, limit?})\n" +
          "- die_scan({path}), triage_pe({path}), search_pattern({path, pattern, max_matches?}), inspect_go_binary({path}), analyze_electron_app({path})\n" +
          "- ghidra_headless_analyze({sample_path}), make_x64dbg_breakpoint_script({sample_path, rvas})\n" +
          "- kb_router({query, board?}), kb_read_file({technique_path, board?, offset?, max_chars?}), http_probe({url})"
        : "当前 MCP 桥不可用，请直接基于现有上下文输出 Markdown 回复。");

    const modeState: { mode: "unknown" | "tool" | "answer" } = { mode: "unknown" };
    let headBuf = "";
    const TOOL_TAG = "<tool_calls>";

    const firstTurn = await llmService.streamComplete(
      [
        { role: "system", content: systemPrompt },
        ...priorHistory,
        {
          role: "user",
          content: `${contextBlock}\n\n用户问题: ${state.wish}`,
        },
      ],
      {
        maxTokens: 1800,
        temperature: 0.2,
        signal,
        onToken: (delta) => {
          if (modeState.mode === "answer") {
            onEvent?.({ type: "LLM_DELTA", delta, model: llmService.getModel() });
            return;
          }
          if (modeState.mode === "tool") {
            return;
          }
          headBuf += delta;
          const trimmed = headBuf.trimStart();
          if (!trimmed) return;
          if (TOOL_TAG.startsWith(trimmed) && trimmed.length < TOOL_TAG.length) {
            return;
          }
          if (trimmed.startsWith(TOOL_TAG)) {
            modeState.mode = "tool";
            return;
          }
          modeState.mode = "answer";
          onEvent?.({ type: "LLM_DELTA", delta: headBuf, model: llmService.getModel() });
          headBuf = "";
        },
        onReasoning: (reasoningDelta) =>
          onEvent?.({ type: "LLM_DELTA", reasoningDelta, model: llmService.getModel() }),
      }
    );

    const rawFirst = firstTurn.content.trim();
    const tagMatch = /<tool_calls>\s*([\s\S]*?)\s*<\/tool_calls>/i.exec(rawFirst);

    if (tagMatch && mcpService.isAvailable) {
      let requestedCalls: Array<{ tool?: unknown; args?: unknown; title?: unknown }> = [];
      try {
        const parsed = JSON.parse(tagMatch[1]);
        if (Array.isArray(parsed)) {
          requestedCalls = parsed.slice(0, 3);
        }
      } catch {
        requestedCalls = [];
      }

      let lastParent = parentId;
      for (const req of requestedCalls) {
        if (signal?.aborted) {
          throw new Error("Execution aborted by user");
        }
        const toolName = str(req?.tool).trim();
        if (!INTERACTIVE_ALLOWED_TOOLS.has(toolName)) continue;
        const normArgs = normalizeToolCallArgs(
          toolName,
          obj(req?.args),
          state.target,
          kind,
          state.wish
        );
        if (!normArgs) continue;
        const callTitle = str(req?.title).trim() || toolName;
        const toolStep = startStep(
          "sub-ai",
          `按需工具调用: ${callTitle}`,
          `${toolName}(${JSON.stringify(normArgs).slice(0, 120)})`,
          undefined,
          lastParent
        );
        try {
          const timeoutSecs = toolName === "ghidra_headless_analyze" ? 300 : 90;
          const resObj = obj(await mcpService.callTool(toolName, normArgs, timeoutSecs));
          toolOutputs.push({ tool: toolName, args: normArgs, result: resObj });
          const doneTool: GraphStep = {
            ...toolStep,
            status: "done",
            detail: `${toolName} 完成`,
            evidence: resObj,
          };
          emit(doneTool);
          interactiveSteps.push(doneTool);
          lastParent = doneTool.id;
        } catch (err) {
          const errMsg = String(err).slice(0, 200);
          toolOutputs.push({ tool: toolName, args: normArgs, result: { error: errMsg } });
          const failedTool: GraphStep = {
            ...toolStep,
            status: "failed",
            detail: `${toolName} 失败: ${errMsg}`,
          };
          emit(failedTool);
          interactiveSteps.push(failedTool);
          lastParent = failedTool.id;
        }
      }

      await llmService.streamComplete(
        [
          {
            role: "system",
            content:
              "你是 Open-ReverseLab 交互式逆向工程助手。基于刚才实时执行的 MCP 工具输出与上下文，直接用结构化 Markdown 回答用户问题，禁止编造地址、密钥或 flag。",
          },
          ...priorHistory,
          {
            role: "user",
            content: [
              contextBlock,
              `按需工具执行结果:\n${JSON.stringify(toolOutputs).slice(0, 12000)}`,
              `用户问题: ${state.wish}`,
            ].join("\n\n"),
          },
        ],
        {
          maxTokens: 1800,
          temperature: 0.2,
          signal,
          onToken: (delta) => onEvent?.({ type: "LLM_DELTA", delta, model: llmService.getModel() }),
          onReasoning: (reasoningDelta) =>
            onEvent?.({ type: "LLM_DELTA", reasoningDelta, model: llmService.getModel() }),
        }
      );
    } else if (modeState.mode !== "answer" && rawFirst) {
      // Flush short buffered content that never crossed the prefix threshold.
      const cleaned = rawFirst.replace(/<\/?tool_calls>/gi, "").trim();
      if (cleaned) {
        onEvent?.({ type: "LLM_DELTA", delta: cleaned, model: llmService.getModel() });
      }
    }

    emitDiagnostic(
      "interactive-turn",
      "交互对话轮次",
      "pass",
      startedAt,
      `已完成交互回复（按需调用 ${toolOutputs.length} 个工具）`,
      [
        { label: "Mode", value: "interactive", status: "pass" },
        { label: "On-Demand Tools", value: toolOutputs.length, unit: "calls", status: "info" },
      ],
      { tools_called: toolOutputs.map((t) => t.tool) }
    );

    return {
      steps: [...state.steps, ...interactiveSteps],
      isCompleted: true,
    };
  };

  const graph = new StateGraph<HarnessState>({
    channels: {
      target: { value: (x, y) => y ?? x, default: () => "" },
      wish: { value: (x, y) => y ?? x, default: () => "" },
      mode: { value: (x, y) => y ?? x, default: () => "wish" },
      history: { value: (x, y) => y ?? x, default: () => [] },
      board: { value: (x, y) => y ?? x, default: () => "" },
      triageInfo: { value: (x, y) => y ?? x, default: () => ({}) },
      kbFile: { value: (x, y) => y ?? x, default: () => "" },
      kbExcerpt: { value: (x, y) => y ?? x, default: () => "" },
      steps: { value: (x, y) => y ?? x, default: () => [] },
      plan: { value: (x, y) => y ?? x, default: () => undefined },
      deliverables: { value: (x, y) => y ?? x, default: () => ({}) },
      isCompleted: { value: (x, y) => y ?? x, default: () => false },
    },
  })
    .addNode("triage", triageNode)
    .addNode("kbRouting", kbRoutingNode)
    .addNode("planner", plannerNode)
    .addNode("subAgent", subAgentNode)
    .addNode("interactive", interactiveNode)
    .addConditionalEdges(START, (state: HarnessState) => {
      if (state.mode === "interactive") {
        const hasCachedTriage = Object.keys(state.triageInfo ?? {}).length > 0;
        if (!state.target.trim() || hasCachedTriage) {
          return "interactive";
        }
      }
      return "triage";
    })
    .addEdge("triage", "kbRouting")
    .addConditionalEdges("kbRouting", (state: HarnessState) =>
      state.mode === "interactive" ? "interactive" : "planner"
    )
    .addEdge("planner", "subAgent")
    .addEdge("subAgent", END)
    .addEdge("interactive", END);

  return graph.compile({ checkpointer: new MemorySaver() });
}
