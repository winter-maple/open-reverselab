import { useState } from "react";
import { DiagnosticItem } from "../../core";
import { useHarness } from "../../state";
import { CheckCircle2, AlertTriangle, XCircle, RefreshCw, Cpu, Database, FileSearch, ShieldCheck, Workflow } from "lucide-react";

interface DiagnosticsPanelProps {
  currentTarget?: string;
}

export function DiagnosticsPanel(_props: DiagnosticsPanelProps) {
  const { diagnostics: items, runDiagnostics } = useHarness();
  const [isScanning, setIsScanning] = useState(false);

  const handleRunDiagnostics = async () => {
    setIsScanning(true);
    try {
      await runDiagnostics();
    } finally {
      setIsScanning(false);
    }
  };

  const getStatusIcon = (status: DiagnosticItem["status"]) => {
    switch (status) {
      case "pass":
        return <CheckCircle2 className="w-4 h-4 text-emerald-400" />;
      case "warn":
        return <AlertTriangle className="w-4 h-4 text-amber-400" />;
      case "fail":
        return <XCircle className="w-4 h-4 text-rose-400" />;
      default:
        return <RefreshCw className="w-4 h-4 text-zinc-400 animate-spin" />;
    }
  };

  const toolchainItems = items.filter((i) => i.category === "toolchain");
  const mcpItems = items.filter((i) => i.category === "mcp");
  const sampleItems = items.filter((i) => i.category === "sample");
  const systemItems = items.filter((i) => i.category === "system");
  const pipelineItems = items.filter((i) => i.category === "pipeline");

  const summary = {
    pass: items.filter((i) => i.status === "pass").length,
    warn: items.filter((i) => i.status === "warn").length,
    fail: items.filter((i) => i.status === "fail").length,
  };

  const renderRow = (item: DiagnosticItem, compact = false) => (
    <div
      key={item.id}
      className="p-3 rounded-xl bg-[#121215] border border-zinc-800/80 flex items-center justify-between"
    >
      <div className="min-w-0 pr-2">
        <div className="text-xs font-medium text-zinc-200">{item.name}</div>
        <div
          className={
            compact
              ? "text-[10px] font-mono text-zinc-500 mt-0.5 truncate"
              : "text-[11px] font-mono text-zinc-500 mt-0.5"
          }
        >
          {item.detail}
        </div>
      </div>
      <div className="shrink-0">{getStatusIcon(item.status)}</div>
    </div>
  );

  return (
    <div className="w-full h-full bg-[#09090b] text-zinc-100 flex flex-col font-sans select-none overflow-y-auto p-4 sm:p-6 pb-48 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-zinc-900">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-zinc-300" />
            <span>全域诊断中心 (Diagnostics)</span>
          </h2>
          <p className="text-xs font-mono text-zinc-500 mt-0.5">
            逆向工具链、MCP 服务及分析样本健康自检
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-[10px] font-mono text-zinc-500">
            {summary.pass} pass · {summary.warn} warn · {summary.fail} fail
          </span>
          <button
            onClick={handleRunDiagnostics}
            disabled={isScanning}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs font-mono text-zinc-300 transition cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? "animate-spin" : ""}`} />
            <span>{isScanning ? "诊断中..." : "重新诊断"}</span>
          </button>
        </div>
      </div>

      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
          <FileSearch className="w-3.5 h-3.5" />
          <span>目标初筛状态</span>
        </div>
        <div className="space-y-1.5">{sampleItems.map((item) => renderRow(item))}</div>
      </div>

      {pipelineItems.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
            <Workflow className="w-3.5 h-3.5" />
            <span>流水线阶段</span>
          </div>
          <div className="grid grid-cols-1 gap-2">
            {pipelineItems.map((item) => renderRow(item))}
          </div>
        </div>
      )}

      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
          <Database className="w-3.5 h-3.5" />
          <span>MCP 协议服务</span>
        </div>
        <div className="grid grid-cols-1 gap-2">{mcpItems.map((item) => renderRow(item))}</div>
      </div>

      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
          <Cpu className="w-3.5 h-3.5" />
          <span>逆向工具链</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {toolchainItems.map((item) => renderRow(item, true))}
        </div>
      </div>

      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>系统服务</span>
        </div>
        <div className="grid grid-cols-1 gap-2">{systemItems.map((item) => renderRow(item))}</div>
      </div>
    </div>
  );
}
