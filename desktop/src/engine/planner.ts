import type { HarnessPlan, PlanStep } from "../core";
import { llmService, logger } from "../services";

/** Tools the planner is allowed to name. Anything else is dropped. */
const TOOLS_BY_BOARD: Record<string, string[]> = {
  "pe-reverse": [
    "hash_file",
    "triage_pe",
    "rizin_strings",
    "search_pattern",
    "ghidra_headless_analyze",
    "make_x64dbg_breakpoint_script",
    "kb_router",
    "kb_read_file",
  ],
  "apk-reverse": [
    "hash_file",
    "die_scan",
    "rizin_strings",
    "android_package_info",
    "android_crypto_unpack_recipe",
    "kb_router",
    "kb_read_file",
  ],
  "ctf-website": [
    "http_probe",
    "kb_router",
    "kb_read_file",
    "run_sqlmap_request",
    "ctf_save_request",
  ],
  general: ["hash_file", "rizin_bin_info", "rizin_strings", "kb_router", "kb_read_file"],
};

function allowedTools(board: string): string[] {
  return TOOLS_BY_BOARD[board] ?? TOOLS_BY_BOARD.general;
}

function step(id: string, title: string, tool: string, rationale: string, args?: Record<string, unknown>): PlanStep {
  return { id, title, tool, args, rationale };
}

/**
 * Domain-aware plan used when the LLM is unavailable or returns unusable JSON.
 * Every step names a real tool that the harness can call.
 */
export function createFallbackPlan(
  target: string,
  wish: string,
  board: string,
  triage: Record<string, unknown>
): HarnessPlan {
  const steps: PlanStep[] = [];
  const isUrl = /^https?:\/\//i.test(target);
  const hexMatch = wish.match(
    /(?:pattern|search|搜索)\s*[:：]?\s*([0-9a-fA-F?]{2}(?:\s+[0-9a-fA-F?]{2})+)/
  );

  if (isUrl || board === "ctf-website") {
    steps.push(
      step("plan-1", "HTTP 指纹与响应头探测", "http_probe", "确认服务端、状态码与重定向链"),
      step("plan-2", "攻击网路由", "kb_router", "按探测信号匹配 Web 攻击路径")
    );
    if (/(sql|注入|injection)/i.test(wish)) {
      steps.push(
        step("plan-3", "SQL 注入验证", "run_sqlmap_request", "用户需求指向注入面，用真实请求验证")
      );
    }
  } else if (board === "apk-reverse") {
    steps.push(
      step("plan-1", "样本指纹", "hash_file", "建立样本身份"),
      step("plan-2", "APK 结构与壳检测", "die_scan", "识别 dex/native 布局与加固"),
      step("plan-3", "字符串与密钥线索", "rizin_strings", "从真实字符串中提取端点与密钥线索"),
      step("plan-4", "攻击网路由", "kb_router", "按信号匹配 APK 分析路径")
    );
  } else if (board === "pe-reverse") {
    steps.push(
      step("plan-1", "样本指纹", "hash_file", "建立样本身份"),
      step("plan-2", "PE 静态初筛", "triage_pe", "节区、导入表、字符串与哈希"),
      step("plan-3", "可疑字符串提取", "rizin_strings", "补充端点、注册表与错误信息"),
      step("plan-4", "攻击网路由", "kb_router", "按信号匹配 PE 分析路径")
    );
    if (hexMatch) {
      steps.push(
        step("plan-5", "特征码定位", "search_pattern", `用户给出了特征码: ${hexMatch[1]}`, {
          pattern: hexMatch[1],
        })
      );
    }
  } else {
    steps.push(
      step("plan-1", "样本指纹", "hash_file", "建立样本身份"),
      step("plan-2", "二进制结构", "rizin_bin_info", "架构、入口点与类型"),
      step("plan-3", "攻击网路由", "kb_router", "按信号匹配分析路径")
    );
  }

  const triageBoard = typeof triage.board === "string" ? triage.board : board;
  const summary =
    steps.length > 0
      ? `按 ${triageBoard || board} 板块执行 ${steps.length} 步静态分析`
      : "执行通用静态分析";

  return { summary, steps, source: "fallback" };
}

function parsePlanJson(raw: string, board: string): HarnessPlan | null {
  const text = raw.trim();
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(text);
  const candidate = fenced?.[1]?.trim() ?? text;
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start < 0 || end <= start) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(candidate.slice(start, end + 1));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;

  const record = parsed as Record<string, unknown>;
  const allowed = new Set(allowedTools(board));
  const rawSteps = Array.isArray(record.steps) ? record.steps : [];
  const steps: PlanStep[] = [];
  rawSteps.slice(0, 8).forEach((item, index) => {
    if (!item || typeof item !== "object") return;
    const entry = item as Record<string, unknown>;
    const tool = typeof entry.tool === "string" ? entry.tool.trim() : "";
    const title = typeof entry.title === "string" ? entry.title.trim() : "";
    if (!tool || !title || !allowed.has(tool)) return;
    steps.push({
      id: `plan-${index + 1}`,
      title,
      tool,
      args:
        entry.args && typeof entry.args === "object" && !Array.isArray(entry.args)
          ? (entry.args as Record<string, unknown>)
          : undefined,
      rationale: typeof entry.rationale === "string" ? entry.rationale.trim() : undefined,
    });
  });
  if (steps.length === 0) return null;

  const summary =
    typeof record.summary === "string" && record.summary.trim()
      ? record.summary.trim().slice(0, 600)
      : `按 ${board} 板块执行 ${steps.length} 步分析`;
  const script =
    typeof record.script === "string" && record.script.trim()
      ? record.script.trim().slice(0, 20000)
      : undefined;

  return { summary, steps, script, source: "llm" };
}

export interface BuildPlanInput {
  target: string;
  wish: string;
  board: string;
  triage: Record<string, unknown>;
  kbExcerpt?: string;
  signal?: AbortSignal;
}

/**
 * Ask the configured model for a plan, then validate it against the tools the
 * harness actually exposes. Falls back to a deterministic domain plan.
 */
export async function buildPlan(input: BuildPlanInput): Promise<HarnessPlan> {
  const { target, wish, board, triage, kbExcerpt, signal } = input;
  const fallback = () => createFallbackPlan(target, wish, board, triage);

  if (!llmService.canInvoke()) {
    return fallback();
  }

  const allowed = allowedTools(board).join(", ");
  const compactTriage = {
    board,
    target,
    fileType: triage.file_type ?? triage.fileType,
    arch: triage.arch,
    packer: triage.packer,
    sections: triage.section_count,
    imports: triage.import_count,
    strings: triage.string_count,
    discoveredSamples: triage.discovered_samples,
  };

  try {
    const res = await llmService.streamComplete(
      [
        {
          role: "system",
          content:
            "你是逆向工程任务规划器。只输出一个 JSON 对象，不要输出 Markdown 说明。\n" +
            "结构: {\"summary\": string, \"steps\": [{\"title\": string, \"tool\": string, \"args\"?: object, \"rationale\"?: string}], \"script\"?: string}。\n" +
            `可用工具: ${allowed}。\n` +
            "规则: 3-6 步；只规划真实可执行的工具调用；不得编造哈希、地址、密钥或 flag；" +
            "script 仅在需要离线验证时给出完整可运行的 Python（约 30-60 行）。",
        },
        {
          role: "user",
          content: [
            `目标: ${target}`,
            `板块: ${board}`,
            `用户需求: ${wish || "完成静态初筛并给出验证路径"}`,
            `已有初筛证据: ${JSON.stringify(compactTriage)}`,
            kbExcerpt ? `知识库摘要:\n${kbExcerpt.slice(0, 1500)}` : "无知识库摘要",
          ].join("\n"),
        },
      ],
      { maxTokens: 900, temperature: 0.2, signal }
    );

    const plan = parsePlanJson(res.content, board);
    if (plan) return plan;
    logger.warn("planner", "LLM 返回的规划 JSON 不可用，使用领域回退计划");
  } catch (err) {
    if (signal?.aborted) throw err;
    logger.warn("planner", `LLM 规划失败，使用领域回退计划: ${String(err)}`);
  }

  return fallback();
}
