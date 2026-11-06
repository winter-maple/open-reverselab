import { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  Brain,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Copy,
  Check,
  ChevronDown,
  Terminal,
  BookOpen,
  Workflow,
  Trash2,
  FolderTree,
} from "lucide-react";
import { HarnessChatMessage, ChatToolCall, useI18n } from "../../core";

interface AgentChatViewProps {
  messages: HarnessChatMessage[];
  currentTarget?: string;
  onClear?: () => void;
  onSwitchToCanvas?: () => void;
  onSelectKbRef?: (ref: string) => void;
}

function ChatCodeBlock({ code, lang }: { code: string; lang: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(code).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="my-2.5 rounded-lg border border-zinc-800 bg-zinc-950 overflow-hidden font-mono">
      <div className="flex items-center justify-between px-3 py-1 bg-zinc-900/60 border-b border-zinc-800 text-[10px] text-zinc-400">
        <span className="uppercase">{lang || "code"}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="hover:text-zinc-200 flex items-center gap-1 cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 rounded px-1"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-emerald-400" />
              <span className="text-emerald-400">{t.common.copied}</span>
            </>
          ) : (
            <>
              <Copy className="w-3 h-3" />
              <span>{t.common.copy}</span>
            </>
          )}
        </button>
      </div>
      <pre className="p-3 overflow-x-auto text-[11px] text-zinc-200 leading-relaxed select-text">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function ToolCallPill({
  toolCall,
  onSelectKbRef,
}: {
  toolCall: ChatToolCall;
  onSelectKbRef?: (ref: string) => void;
}) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <div className="rounded-lg bg-zinc-950/80 border border-zinc-900 overflow-hidden font-mono text-[11px]">
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between px-2.5 py-1.5 cursor-pointer hover:bg-zinc-900/40 transition text-left focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
      >
        <div className="flex items-center gap-2 min-w-0">
          {toolCall.status === "running" ? (
            <Loader2 className="w-3 h-3 text-amber-400 animate-spin shrink-0" />
          ) : toolCall.status === "done" ? (
            <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />
          ) : (
            <AlertCircle className="w-3 h-3 text-rose-400 shrink-0" />
          )}
          <span className="text-zinc-300 font-medium shrink-0">{toolCall.tool}</span>
          <span className="text-zinc-500 truncate">{toolCall.title}</span>
        </div>

        <div className="flex items-center gap-2 shrink-0 ml-2">
          {toolCall.kbRef && onSelectKbRef && (
            <span
              role="button"
              tabIndex={0}
              onClick={(e) => {
                e.stopPropagation();
                onSelectKbRef(toolCall.kbRef!);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  e.stopPropagation();
                  onSelectKbRef(toolCall.kbRef!);
                }
              }}
              className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400 hover:text-zinc-200"
            >
              <BookOpen className="w-2.5 h-2.5" />
              <span>KB</span>
            </span>
          )}
          <ChevronDown
            className={`w-3 h-3 text-zinc-500 transition-transform ${
              isOpen ? "rotate-180" : ""
            }`}
          />
        </div>
      </button>

      {isOpen && (toolCall.detail || toolCall.output !== undefined) && (
        <div className="p-2.5 border-t border-zinc-900 bg-zinc-950 text-zinc-400 whitespace-pre-wrap max-h-48 overflow-y-auto select-text text-[11px]">
          {toolCall.detail && <div className="mb-1 text-zinc-300">{toolCall.detail}</div>}
          {toolCall.output !== undefined && (
            <pre className="text-[10px] text-zinc-500 overflow-x-auto">
              {typeof toolCall.output === "string"
                ? toolCall.output
                : JSON.stringify(toolCall.output, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

export function AgentChatView({
  messages,
  currentTarget,
  onClear,
  onSwitchToCanvas,
  onSelectKbRef,
}: AgentChatViewProps) {
  const bottomRef = useRef<HTMLDivElement>(null);
  const lastContentLen = messages[messages.length - 1]?.content.length ?? 0;

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, lastContentLen]);

  return (
    <div className="w-full h-full flex flex-col bg-[#09090b] text-zinc-200 select-none overflow-hidden font-sans">
      {/* Compact Header */}
      <div className="h-10 px-4 border-b border-zinc-900 bg-[#0d0d10] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 min-w-0">
          <Terminal className="w-3.5 h-3.5 text-zinc-500 shrink-0" />
          <span className="font-semibold text-zinc-200 shrink-0">Harness Chat</span>
          {currentTarget && (
            <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400 truncate max-w-[200px]">
              {currentTarget}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {onSwitchToCanvas && (
            <button
              type="button"
              onClick={onSwitchToCanvas}
              className="flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-mono text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/70 border border-zinc-800 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
            >
              <Workflow className="w-3 h-3" />
              <span className="hidden sm:inline">Graph</span>
            </button>
          )}
          {messages.length > 0 && onClear && (
            <button
              type="button"
              onClick={onClear}
              title="Clear chat"
              className="p-1.5 rounded-md text-zinc-500 hover:text-rose-400 hover:bg-zinc-900 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Scrollable Feed with pb-48 bottom clearance for floating PromptConsole */}
      <div className="flex-1 overflow-y-auto px-4 sm:px-8 py-5 space-y-5 pb-48">
        {messages.length === 0 ? (
          <div className="h-full flex items-center justify-center pointer-events-none">
            <div className="text-center space-y-1.5 px-5 py-3.5 rounded-xl bg-zinc-950/60 border border-zinc-900/80">
              <div className="text-xs font-mono text-zinc-400">Harness Agent Ready</div>
              <div className="text-[11px] font-mono text-zinc-600">
                选择「交互诊断」或输入指令，实时流式查看工具链调用与研判输出
              </div>
            </div>
          </div>
        ) : (
          messages.map((msg) => (
            <div
              key={msg.id}
              className={`flex flex-col gap-1.5 max-w-3xl ${
                msg.role === "user" ? "ml-auto items-end" : "mr-auto items-start w-full"
              }`}
            >
              <div className="flex items-center gap-2 px-1 text-[10px] font-mono text-zinc-500">
                <span>{msg.role === "user" ? "USER" : "AGENT"}</span>
                {msg.model && <span className="text-zinc-600">· {msg.model}</span>}
                {msg.target && <span className="text-zinc-600 truncate max-w-[180px]">· {msg.target}</span>}
              </div>

              <div
                className={`p-3.5 rounded-2xl text-xs leading-relaxed select-text ${
                  msg.role === "user"
                    ? "bg-[#18181b] border border-zinc-800 text-zinc-100 max-w-xl"
                    : "bg-[#121215] border border-zinc-800/80 text-zinc-200 w-full"
                }`}
              >
                {msg.discoveredSamples && msg.discoveredSamples.length > 0 && (
                  <div className="mb-3 p-2.5 rounded-lg bg-zinc-950/70 border border-zinc-800/80 font-mono text-[10px] text-zinc-400 space-y-1">
                    <div className="flex items-center gap-1.5 text-zinc-300">
                      <FolderTree className="w-3 h-3 text-zinc-400" />
                      <span>目录自动发现 ({msg.discoveredSamples.length} 个样本)</span>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {msg.discoveredSamples.slice(0, 6).map((s) => (
                        <span key={s} className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-400">
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {msg.reasoning && (
                  <details className="mb-3 rounded-lg bg-zinc-950/60 border border-zinc-900 group">
                    <summary className="flex items-center justify-between px-3 py-1.5 text-[10px] font-mono text-zinc-400 cursor-pointer list-none hover:text-zinc-200">
                      <div className="flex items-center gap-1.5">
                        <Brain className="w-3 h-3 text-zinc-500" />
                        <span>Reasoning</span>
                      </div>
                      <ChevronDown className="w-3 h-3 transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="p-3 border-t border-zinc-900 text-[11px] font-mono text-zinc-400 whitespace-pre-wrap leading-normal">
                      {msg.reasoning}
                    </div>
                  </details>
                )}

                {msg.toolCalls && msg.toolCalls.length > 0 && (
                  <div className="mb-3 space-y-1">
                    {msg.toolCalls.map((tc) => (
                      <ToolCallPill key={tc.id} toolCall={tc} onSelectKbRef={onSelectKbRef} />
                    ))}
                  </div>
                )}

                {msg.content && (
                  <ReactMarkdown
                    remarkPlugins={[remarkGfm]}
                    components={{
                      h1: ({ children }) => <h2 className="text-sm font-semibold text-zinc-100 mt-3 mb-1.5">{children}</h2>,
                      h2: ({ children }) => <h3 className="text-xs font-semibold text-zinc-100 mt-3 mb-1.5">{children}</h3>,
                      h3: ({ children }) => <h4 className="text-xs font-medium text-zinc-200 mt-2 mb-1">{children}</h4>,
                      p: ({ children }) => <p className="mb-2 last:mb-0 leading-relaxed">{children}</p>,
                      ul: ({ children }) => <ul className="list-disc list-outside pl-4 space-y-1 mb-2">{children}</ul>,
                      ol: ({ children }) => <ol className="list-decimal list-outside pl-4 space-y-1 mb-2">{children}</ol>,
                      table: ({ children }) => (
                        <div className="overflow-x-auto my-2 rounded-lg border border-zinc-800">
                          <table className="w-full text-[11px] text-left border-collapse">{children}</table>
                        </div>
                      ),
                      thead: ({ children }) => <thead className="bg-zinc-900/80 text-zinc-300 font-mono border-b border-zinc-800">{children}</thead>,
                      th: ({ children }) => <th className="p-2 font-medium">{children}</th>,
                      td: ({ children }) => <td className="p-2 border-t border-zinc-800/50 font-mono">{children}</td>,
                      code: ({ className, children }) => {
                        const codeStr = String(children).replace(/\n$/, "");
                        const langMatch = /language-([\w-]+)/.exec(className || "");
                        const isBlock = Boolean(langMatch) || codeStr.includes("\n");
                        if (isBlock) {
                          return <ChatCodeBlock code={codeStr} lang={langMatch?.[1] || "code"} />;
                        }
                        return (
                          <code className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-zinc-200">
                            {children}
                          </code>
                        );
                      },
                      pre: ({ children }) => <>{children}</>,
                    }}
                  >
                    {msg.content}
                  </ReactMarkdown>
                )}

                {msg.isStreaming && (
                  <span className="inline-block w-1.5 h-3.5 bg-zinc-400 ml-1 animate-pulse align-middle" />
                )}
              </div>
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}
