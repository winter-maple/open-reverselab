import { DiagnosticItem } from "../../core";
import { logger } from "../logging/loggerService";
import { llmService } from "../llm/llmService";
import { mcpService } from "../mcp/mcpService";

/**
 * Environment probe for the diagnostics panel.
 *
 * Everything that can be verified against a live subsystem is: the MCP server
 * is really spawned and its tool inventory counted, the toolchain rows come from
 * the server's own status tools (`python_re_tool_status`, `toolbox_list`), and
 * the sample row hashes the target through `hash_file`. Rows that cannot be
 * probed in this process are reported as `warn` with the reason, never as a
 * fake `pass`.
 */
class DiagnosticService {
  private items: DiagnosticItem[] = [
    {
      id: "diag-llm",
      category: "system",
      name: "TokenRhythm LLM 网关 (qwen3.8-flash)",
      status: "checking",
      detail: "检测 TokenRhythm API 网关连通性...",
    },
    {
      id: "diag-mcp",
      category: "mcp",
      name: "reverse_lab_tools MCP 服务",
      status: "checking",
      detail: "等待连接...",
    },
    {
      id: "diag-py",
      category: "toolchain",
      name: "Python 逆向库 (angr/capstone/frida/lief...)",
      status: "checking",
      detail: "等待 MCP 探测...",
    },
    {
      id: "diag-toolbox",
      category: "toolchain",
      name: "工具箱 (Ghidra / x64dbg / DiE / Rizin / Cutter)",
      status: "checking",
      detail: "等待 MCP 探测...",
    },
    {
      id: "diag-sample",
      category: "sample",
      name: "分析目标初筛校验",
      status: "checking",
      detail: "等待目标输入...",
    },
  ];

  public async runFullDiagnostics(target?: string): Promise<DiagnosticItem[]> {
    logger.info("diag", "Starting full environment and toolchain probe...");
    const start = Date.now();

    // ── MCP: real connect + tool inventory ──
    const mcpItem = this.items.find((i) => i.id === "diag-mcp")!;
    let mcpReady = false;
    if (!mcpService.isAvailable) {
      mcpItem.status = "warn";
      mcpItem.detail = "纯浏览器模式：MCP 桥仅在 Tauri 宿主中可用（pnpm dev:desktop）";
    } else {
      try {
        const status = await mcpService.connect();
        mcpReady = status.phase === "ready";
        mcpItem.status = mcpReady ? "pass" : "fail";
        // 名单由服务器实际注册结果返回，不用 status.tool_count 这个自报数 —— 两者
        // 不一致时正是需要看见的信号。
        let registered = 0;
        let countNote = "";
        if (mcpReady) {
          try {
            registered = (await mcpService.toolNames()).length;
            if (registered !== status.tool_count) {
              countNote = ` · 名单 ${registered} 与自报 ${status.tool_count} 不一致`;
            }
          } catch (err) {
            countNote = ` · 名单读取失败: ${String(err)}`;
          }
        }
        mcpItem.detail = mcpReady
          ? `${status.tool_count} tools · ${status.server_name} v${status.server_version} · ${status.repo_root}${countNote}`
          : `连接失败: ${status.error || status.phase}`;
      } catch (err) {
        mcpItem.status = "fail";
        mcpItem.detail = `连接失败: ${String(err)}`;
      }
    }

    // ── Toolchain rows: ask the server instead of asserting ──
    const pyItem = this.items.find((i) => i.id === "diag-py")!;
    const toolboxItem = this.items.find((i) => i.id === "diag-toolbox")!;
    if (mcpReady) {
      try {
        const py = await mcpService.callTool<{
          installed_count?: number;
          tools?: Array<{ tool_id: string; installed: boolean }>;
          python_executable?: string;
        }>("python_re_tool_status");
        const installed = py.installed_count ?? 0;
        const total = py.tools?.length ?? 0;
        const missing = (py.tools ?? []).filter((t) => !t.installed).map((t) => t.tool_id);
        pyItem.status = missing.length === 0 ? "pass" : "warn";
        pyItem.detail =
          `${installed}/${total} 已安装` +
          (missing.length ? ` · 缺失: ${missing.join(", ")}` : "") +
          (py.python_executable ? ` · ${py.python_executable}` : "");
      } catch (err) {
        pyItem.status = "warn";
        pyItem.detail = `探测失败: ${String(err)}`;
      }

      try {
        const toolbox = await mcpService.callTool<{
          tool_count?: number;
          available_count?: number;
          tools?: Array<{ tool_id: string; exists: boolean }>;
        }>("toolbox_list");
        const available = toolbox.available_count ?? 0;
        const total = toolbox.tool_count ?? 0;
        const missing = (toolbox.tools ?? []).filter((t) => !t.exists).map((t) => t.tool_id);
        toolboxItem.status = missing.length === 0 ? "pass" : "warn";
        toolboxItem.detail =
          `${available}/${total} 可用` + (missing.length ? ` · 缺失: ${missing.join(", ")}` : "");
      } catch (err) {
        toolboxItem.status = "warn";
        toolboxItem.detail = `探测失败: ${String(err)}`;
      }
    } else {
      pyItem.status = "warn";
      pyItem.detail = "MCP 未就绪，无法探测 Python 逆向库";
      toolboxItem.status = "warn";
      toolboxItem.detail = "MCP 未就绪，无法探测工具箱";
    }

    // ── Sample row: real hash of the target ──
    const sampleItem = this.items.find((i) => i.category === "sample")!;
    if (!target) {
      sampleItem.status = "warn";
      sampleItem.detail = "未指定目标：在输入框选择样本文件后重新诊断";
    } else if (!mcpReady) {
      sampleItem.status = "warn";
      sampleItem.detail = `目标 [${target}] 已记录，但 MCP 未就绪，无法计算指纹`;
    } else {
      try {
        const fp = await mcpService.fileFingerprint(target);
        sampleItem.status = "pass";
        const kb = fp.size != null ? `${(fp.size / 1024).toFixed(1)} KB` : "size ?";
        sampleItem.detail = `${fp.name ?? target} · ${kb} · sha256 ${fp.sha256?.slice(0, 16) ?? "?"}…`;
      } catch (err) {
        sampleItem.status = "warn";
        sampleItem.detail = `目标 [${target}] 指纹计算失败: ${String(err)}`;
      }
    }

    // ── LLM gateway ──
    const llmHealth = await llmService.checkHealth();
    const llmItem = this.items.find((i) => i.id === "diag-llm")!;
    if (llmHealth.ok) {
      llmItem.status = "pass";
      llmItem.detail = `API 连通正常 (${llmService.getModel()}) · 往返延迟: ${llmHealth.latencyMs}ms`;
    } else {
      llmItem.status = "warn";
      llmItem.detail = `网关异常: ${llmHealth.error || "未配置 API Key"}`;
    }

    const summary = {
      total: this.items.length,
      pass: this.items.filter((i) => i.status === "pass").length,
      warn: this.items.filter((i) => i.status === "warn").length,
      fail: this.items.filter((i) => i.status === "fail").length,
    };
    logger.tool("diag", "diagnostics:probe_all", Date.now() - start, summary);

    return [...this.items];
  }

  public getCached(): DiagnosticItem[] {
    return [...this.items];
  }
}

export const diagnosticService = new DiagnosticService();
