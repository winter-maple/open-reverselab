import { useEffect, useState } from "react";
import { X, Check, AlertTriangle, Loader2 } from "lucide-react";
import { mcpService, McpStatus } from "../../services";

interface ToolMonitorDrawerProps {
  isOpen: boolean;
  onClose: () => void;
}

/**
 * Live view of the bundled MCP server.
 *
 * Connects through the Tauri bridge on open and shows the real tool count and
 * server version. In the plain-browser dev mode there is no bridge, so the
 * drawer says so instead of inventing a status.
 */
export function ToolMonitorDrawer({ isOpen, onClose }: ToolMonitorDrawerProps) {
  const [status, setStatus] = useState<McpStatus | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;

    (async () => {
      if (!mcpService.isAvailable) {
        setStatus({
          connected: false,
          phase: "idle",
          tool_count: 0,
          server_name: "",
          server_version: "",
          error: "纯浏览器模式：MCP 桥仅在 Tauri 宿主中可用（pnpm dev:desktop）",
          repo_root: "",
        });
        return;
      }
      setLoading(true);
      try {
        const s = await mcpService.connect();
        if (!cancelled) setStatus(s);
      } catch (err) {
        if (!cancelled) {
          setStatus({
            connected: false,
            phase: "failed",
            tool_count: 0,
            server_name: "",
            server_version: "",
            error: String(err),
            repo_root: "",
          });
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const ready = status?.phase === "ready";
  const failed = status?.phase === "failed";

  return (
    <div className="absolute top-0 right-0 h-full w-96 bg-[#121215]/95 border-l border-zinc-800 backdrop-blur-xl shadow-2xl z-40 flex flex-col p-5 animate-in slide-in-from-right duration-200">
      <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
        <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-300">
          Environment & Tools
        </h3>
        <button
          onClick={onClose}
          className="p-1 rounded-md hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 transition cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto space-y-5 pt-4 pr-1">
        <div>
          <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider mb-2">
            MCP Server
          </div>
          <div className="p-2.5 rounded-lg bg-zinc-950/60 border border-zinc-800/60 space-y-1">
            <div className="flex items-center justify-between">
              <div className="text-xs text-zinc-200">
                {status?.server_name || "reverse_lab_tools"}
              </div>
              <div className="shrink-0">
                {loading ? (
                  <Loader2 className="w-3.5 h-3.5 text-zinc-400 animate-spin" />
                ) : ready ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : failed ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                )}
              </div>
            </div>
            <div className="text-[10px] font-mono text-zinc-500">
              {loading
                ? "连接中…"
                : ready
                  ? `${status?.tool_count} tools · v${status?.server_version}`
                  : status?.error || "未连接"}
            </div>
            {status?.repo_root && (
              <div className="text-[10px] font-mono text-zinc-600 truncate" title={status.repo_root}>
                {status.repo_root}
              </div>
            )}
          </div>
        </div>

        <div className="text-[10px] font-mono text-zinc-600 leading-relaxed">
          工具清单由服务器在连接时上报；完整注册表见
          <span className="text-zinc-500"> tools/skills/mcp/ReverseLabToolsMCP/README.md</span>。
          诊断页可查看 Python 逆向库与工具箱的逐项探测结果。
        </div>
      </div>
    </div>
  );
}
