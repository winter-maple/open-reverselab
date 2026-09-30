import { X, Check } from "lucide-react";

interface ToolMonitorDrawerProps {
  isOpen: boolean;
  onClose: () => void;
}

export function ToolMonitorDrawer({ isOpen, onClose }: ToolMonitorDrawerProps) {
  if (!isOpen) return null;

  // 与仓库 .mcp.json 保持一致：实际只有 reverse_lab_tools 一个 server（109 个工具）。
  // 旧实现列出 4 个不存在的 server（pe-reverse / apk-reverse / …）且工具数合计恰好
  // 凑成 109，看起来像真实分端口，实际是虚构数据。
  const mcpServers = [
    { name: "reverse_lab_tools", status: "ready", tools: 109, label: "ReverseLab 工具集" },
  ];

  const hostBinaries = [
    { name: "Ghidra Headless", path: "tools/common/ghidra_*/support/analyzeHeadless" },
    { name: "Frida CLI / Server", path: "python_re_tool_status → frida" },
    { name: "x64dbg", path: "tools/windows/x64dbg/" },
    { name: "Python 3", path: "由 MCP config.py 自动发现" },
    { name: "DiE", path: "tools/windows/die/" },
  ];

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
            MCP Servers (109 tools)
          </div>
          <div className="space-y-1.5">
            {mcpServers.map((s, idx) => (
              <div
                key={idx}
                className="p-2.5 rounded-lg bg-zinc-950/60 border border-zinc-800/60 flex items-center justify-between"
              >
                <div>
                  <div className="text-xs text-zinc-200">{s.label}</div>
                  <div className="text-[10px] font-mono text-zinc-500">{s.tools} tools</div>
                </div>
                <Check className="w-3.5 h-3.5 text-zinc-400" />
              </div>
            ))}
          </div>
        </div>

        <div>
          <div className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider mb-2">
            Host Toolchain
          </div>
          <div className="space-y-1.5">
            {hostBinaries.map((b, idx) => (
              <div
                key={idx}
                className="p-2.5 rounded-lg bg-zinc-950/60 border border-zinc-800/60 flex items-center justify-between"
              >
                <div className="min-w-0 pr-2">
                  <div className="text-xs text-zinc-200">{b.name}</div>
                  <div className="text-[10px] font-mono text-zinc-500 truncate">{b.path}</div>
                </div>
                <Check className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
