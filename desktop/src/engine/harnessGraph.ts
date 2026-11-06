import { StateGraph, END, START, MemorySaver } from "@langchain/langgraph";
import { Deliverables, GraphStep } from "../core";
import { llmService, mcpService, logger } from "../services";

export type { GraphStep };

export interface HarnessState {
  target: string;
  wish: string;
  mode?: string;
  history?: Array<{ role: "user" | "assistant"; content: string }>;
  board: string;
  triageInfo: Record<string, unknown>;
  steps: GraphStep[];
  deliverables: {
    script?: string;
    key?: string;
    flag?: string;
    summary?: string;
  };
  isCompleted: boolean;
}

export type EventCallback = (event: {
  type: "NODE_EVENT" | "LOOT_REVEAL" | "LLM_DELTA" | "TARGET_DISCOVERED";
  step?: GraphStep;
  deliverables?: Deliverables;
  delta?: string;
  reasoningDelta?: string;
  model?: string;
  discoveredSamples?: string[];
  resolvedTarget?: string;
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

export function createHarnessEngine(onEvent?: EventCallback, signal?: AbortSignal) {
  const emit = (step: GraphStep) => {
    onEvent?.({ type: "NODE_EVENT", step });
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
    let effectiveTarget = state.target.trim();
    let { board, kind } = classifyTarget(effectiveTarget);
    const step = startStep(
      "main",
      "目标初筛与特征检测",
      `解析目标特征: ${state.target}`,
      "kb/pe-reverse/techniques/01-triage/01-aob-signature-scan.md",
      state.steps.length > 0 ? state.steps[state.steps.length - 1].id : null
    );

    let triage: Record<string, unknown> = { kind, board };
    let status: GraphStep["status"] = "done";
    let detail = `类型识别: ${kind} · 归属板块: ${board}`;

    if (!mcpService.isAvailable) {
      status = "failed";
      detail = "MCP 桥不可用：请用 pnpm dev:desktop 启动 Tauri 宿主（纯浏览器模式无法调用工具链）";
    } else if (kind === "url") {
      try {
        const probe = obj(
          await mcpService.callTool("http_probe", { url: state.target, timeout: 15 }, 30)
        );
        triage = {
          kind,
          board,
          status: num(probe.status) || null,
          server: str(probe.server),
          content_type: str(probe.content_type),
          redirect_url: str(probe.redirect_url),
          error: str(probe.error),
        };
        detail = `HTTP ${num(probe.status) || "?"} · server=${str(probe.server) || "?"} · ${str(probe.content_type) || "?"}`;
      } catch (err) {
        status = "failed";
        detail = `HTTP 探测失败: ${String(err)}`;
      }
    } else if (kind === "file") {
      let discoveredSamples: string[] = [];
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
            fileType = str(die.file_type);
            compiler = str(die.compiler);
          } catch {
            // Optional tools may not be installed; ignore
          }
        }
        triage = {
          kind,
          board,
          resolved_target: effectiveTarget,
          discovered_samples: discoveredSamples.length > 0 ? discoveredSamples : undefined,
          name: str(hash.name),
          size: num(hash.size) || null,
          md5: str(hash.md5),
          sha1: str(hash.sha1),
          sha256: str(hash.sha256),
          file_type: fileType || undefined,
          compiler: compiler || undefined,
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
    return { target: effectiveTarget, board, triageInfo: triage, steps: [...state.steps, doneStep] };
  };

  // ── Node 2: KB routing — real kb_router query ──
  const kbRoutingNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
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

    const doneStep: GraphStep = {
      ...step,
      status,
      detail,
      evidence: {
        query,
        match_count: matches.length,
        matches: matches.slice(0, 5).map((m) => ({
          id: str(m.id),
          priority: num(m.priority),
          files: arr(m.files).filter((f): f is string => typeof f === "string").slice(0, 3),
        })),
        error: error || undefined,
      },
    };
    emit(doneStep);
    return { steps: [...state.steps, doneStep] };
  };

  // ── Node 3: Deep analysis + evidence closure ──
  const subAgentNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
    if (signal?.aborted) {
      throw new Error("Execution aborted by user");
    }
    const parentId = state.steps[state.steps.length - 1]?.id || null;
    const { kind } = classifyTarget(state.target);

    // Sub-agent A: target-aware static triage (PE / APK / ASAR / Go).
    const lowerTarget = state.target.toLowerCase();
    const isAsar = lowerTarget.endsWith(".asar");
    const isApkOrDex = lowerTarget.endsWith(".apk") || lowerTarget.endsWith(".dex");
    const staticTitle = isAsar
      ? "静态子Agent: Electron ASAR 审计"
      : isApkOrDex
        ? "静态子Agent: Android 样本特征与字符串扫描"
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
        if (isAsar) {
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
        } else {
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
          };
          staticDetail = `${fileType || "?"} · ${arch || "?"} · sections=${sections.length} imports=${imports.length} strings=${num(obj(obj(triage.strings).stdout).strings_total) || strings.length}`;

          if (str(info.compiler).toLowerCase().includes("go") || state.wish.toLowerCase().includes("go")) {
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
        }
      } catch (err) {
        staticStatus = "failed";
        staticDetail = `静态深度初筛失败: ${String(err)}`;
      }
    } else if (kind === "url") {
      staticStatus = "done";
      staticDetail = "Web 目标：HTTP 探测证据已在初筛节点采集";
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
    // Sub-agent B: read the top KB match to ground the LLM summary.
    const dynamicStep = startStep(
      "sub-dynamic",
      "动态子Agent: 知识库技术文档加载",
      "读取首选技术文件...",
      "kb/pe-reverse/techniques/04-dynamic-analysis/05-anti-debug-bypass.md",
      parentId
    );

    let kbExcerpt = "";
    let kbFile = "";
    let dynamicStatus: GraphStep["status"] = "done";
    let dynamicDetail = "未加载知识库文档";

    if (mcpService.isAvailable) {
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
          kbExcerpt = content.slice(0, 4000);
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
    } else {
      dynamicStatus = "failed";
      dynamicDetail = "MCP 桥不可用";
    }

    const doneDynamic: GraphStep = {
      ...dynamicStep,
      status: dynamicStatus,
      detail: dynamicDetail,
      evidence: { file: kbFile, excerpt_chars: kbExcerpt.length },
    };
    emit(doneDynamic);

    // ── Optional Interactive / Autonomous Tool Step (sub-ai) ──
    const extraSteps: GraphStep[] = [];
    if (mcpService.isAvailable && kind === "file") {
      const hexMatch = state.wish.match(/(?:pattern|search|搜索)\s*[:：]?\s*([0-9a-fA-F?]{2}(?:\s+[0-9a-fA-F?]{2})+)/i);
      if (hexMatch) {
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

    // ── Evidence closure: flags come from evidence; the LLM only synthesizes ──
    const flags = new Set<string>();
    harvestFlags(binaryEvidence, flags);
    const realFlags = [...flags];

    let summary = "分析完成。";
    let script = "";
    let key = "";
    let llmUsed = false;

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
                realFlags.length ? `已从证据中提取的 flag: ${realFlags.join(", ")}` : "证据中未发现 flag",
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
      if (realFlags.length) parts.push(`证据中的 flag: ${realFlags.join(", ")}`);
      summary = parts.join("\n");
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
      },
      timestamp: Date.now(),
    };
    emit(joinStep);

    const deliverables: Deliverables = {
      script: script || undefined,
      key: key || undefined,
      // Only ever a string that actually appeared in collected evidence.
      flag: realFlags[0],
      summary,
    };

    onEvent?.({ type: "LOOT_REVEAL", deliverables });

    return {
      steps: [...state.steps, doneStatic, doneDynamic, ...extraSteps, joinStep],
      deliverables,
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
      steps: { value: (x, y) => y ?? x, default: () => [] },
      deliverables: { value: (x, y) => y ?? x, default: () => ({}) },
      isCompleted: { value: (x, y) => y ?? x, default: () => false },
    },
  })
    .addNode("triage", triageNode)
    .addNode("kbRouting", kbRoutingNode)
    .addNode("subAgent", subAgentNode)
    .addEdge(START, "triage")
    .addEdge("triage", "kbRouting")
    .addEdge("kbRouting", "subAgent")
    .addEdge("subAgent", END);

  return graph.compile({ checkpointer: new MemorySaver() });
}
