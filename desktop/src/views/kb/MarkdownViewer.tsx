import { useMemo, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import remarkFrontmatter from "remark-frontmatter";
import { Check, Copy, Play, X, Tag, ChevronRight, Loader2 } from "lucide-react";
import { KbCatalogEntry, useI18n } from "../../core";

interface MarkdownViewerProps {
  entry: KbCatalogEntry;
  content: string;
  loading?: boolean;
  onRun: (docPath: string) => void;
  onClose: () => void;
}

function stripFrontmatter(raw: string): { difficulty: string; body: string } {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(raw.trim());
  if (!match) {
    return { difficulty: "", body: raw };
  }
  const diffMatch = /difficulty:\s*["']?([^"'\r\n]+)/.exec(match[1]);
  return {
    difficulty: diffMatch ? diffMatch[1].trim() : "",
    body: match[2],
  };
}

function CodeBlock({ code, lang }: { code: string; lang: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(code).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="my-3 rounded-xl border border-zinc-800/90 bg-[#0c0c0e] overflow-hidden">
      <div className="flex items-center justify-between px-3.5 py-1.5 bg-zinc-900/70 border-b border-zinc-800/80 text-[10px] font-mono text-zinc-400">
        <span className="uppercase tracking-wider font-semibold">{lang || "code"}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="flex items-center gap-1 px-2 py-0.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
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
      <pre className="p-3.5 overflow-x-auto text-xs font-mono text-zinc-200 leading-relaxed select-text">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function MarkdownViewer({
  entry,
  content,
  loading = false,
  onRun,
  onClose,
}: MarkdownViewerProps) {
  const { t, locale } = useI18n();
  const { difficulty, body } = useMemo(() => stripFrontmatter(content), [content]);

  return (
    <div className="h-full flex flex-col bg-[#0c0c0f] overflow-hidden font-sans">
      {/* Header Bar */}
      <div className="h-12 px-4 sm:px-5 border-b border-zinc-900/80 bg-[#101014] flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-1.5 text-xs font-mono text-zinc-400 min-w-0">
          <span className="uppercase text-zinc-500 shrink-0">{entry.board}</span>
          <ChevronRight className="w-3 h-3 text-zinc-600 shrink-0" />
          <span className="text-zinc-200 truncate">
            {locale === "zh" ? entry.title : entry.titleEn || entry.title}
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onRun(entry.docPath)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-medium transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
          >
            <Play className="w-3 h-3 fill-zinc-950" />
            <span>{t.kb.applyToHarness}</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            title={t.kb.backToList}
            className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Document Body with pb-48 clearance for floating PromptConsole */}
      <div className="flex-1 overflow-y-auto px-4 sm:px-6 py-5 space-y-5 pb-48 text-zinc-200 text-xs leading-relaxed select-text">
        {/* Frontmatter Metadata Summary Card */}
        <div className="p-4 rounded-xl bg-[#141418] border border-zinc-800/80 space-y-2.5">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h1 className="text-sm sm:text-base font-semibold text-zinc-100">{entry.title}</h1>
              {entry.titleEn && entry.titleEn !== entry.title && (
                <div className="text-[11px] font-mono text-zinc-500 mt-0.5">{entry.titleEn}</div>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {difficulty && (
                <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-zinc-800 text-zinc-300 border border-zinc-700">
                  {difficulty}
                </span>
              )}
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-900 border border-zinc-800 text-zinc-400">
                P{entry.priority}
              </span>
            </div>
          </div>

          {entry.summary && (
            <p className="text-xs text-zinc-400 leading-relaxed">{entry.summary}</p>
          )}

          {entry.signals.length > 0 && (
            <div className="flex items-center flex-wrap gap-1.5 pt-1">
              <Tag className="w-3 h-3 text-zinc-500 shrink-0" />
              {entry.signals.map((sig) => (
                <span
                  key={sig}
                  className="px-2 py-0.5 rounded bg-zinc-900/90 border border-zinc-800 text-[10px] font-mono text-zinc-400"
                >
                  {sig}
                </span>
              ))}
            </div>
          )}
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-xs font-mono text-zinc-500">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>{t.kb.loadingDoc}</span>
          </div>
        ) : (
          <div className="markdown-body space-y-3">
            <ReactMarkdown
              remarkPlugins={[remarkGfm, remarkFrontmatter]}
              components={{
                h1: ({ children }) => (
                  <h2 className="text-base font-bold text-zinc-100 border-b border-zinc-800 pb-2 mt-6 mb-3 first:mt-0">
                    {children}
                  </h2>
                ),
                h2: ({ children }) => (
                  <h3 className="text-sm font-semibold text-zinc-100 border-b border-zinc-800/60 pb-1 mt-5 mb-2">
                    {children}
                  </h3>
                ),
                h3: ({ children }) => (
                  <h4 className="text-xs font-semibold text-zinc-200 mt-4 mb-1.5">{children}</h4>
                ),
                p: ({ children }) => <p className="text-xs text-zinc-300 leading-relaxed mb-2.5">{children}</p>,
                ul: ({ children }) => (
                  <ul className="list-disc list-outside pl-4 space-y-1 text-xs text-zinc-300 mb-2.5">
                    {children}
                  </ul>
                ),
                ol: ({ children }) => (
                  <ol className="list-decimal list-outside pl-4 space-y-1 text-xs text-zinc-300 mb-2.5">
                    {children}
                  </ol>
                ),
                li: ({ children }) => <li className="text-xs text-zinc-300 leading-relaxed">{children}</li>,
                blockquote: ({ children }) => (
                  <blockquote className="border-l-2 border-zinc-600 bg-zinc-900/40 pl-3.5 py-1.5 text-zinc-400 text-xs my-3 rounded-r-lg">
                    {children}
                  </blockquote>
                ),
                table: ({ children }) => (
                  <div className="overflow-x-auto my-3 rounded-xl border border-zinc-800 bg-zinc-950/60">
                    <table className="w-full text-xs text-left border-collapse">{children}</table>
                  </div>
                ),
                thead: ({ children }) => (
                  <thead className="bg-zinc-900/90 text-zinc-200 font-mono text-[11px] border-b border-zinc-800">
                    {children}
                  </thead>
                ),
                tbody: ({ children }) => (
                  <tbody className="divide-y divide-zinc-800/60 font-mono text-[11px]">{children}</tbody>
                ),
                th: ({ children }) => <th className="px-3 py-2 font-medium text-zinc-200">{children}</th>,
                td: ({ children }) => <td className="px-3 py-2 text-zinc-300">{children}</td>,
                code: ({ className, children }) => {
                  const codeStr = String(children).replace(/\n$/, "");
                  const langMatch = /language-([\w-]+)/.exec(className || "");
                  const isBlock = Boolean(langMatch) || codeStr.includes("\n");
                  if (isBlock) {
                    return <CodeBlock code={codeStr} lang={langMatch?.[1] || "code"} />;
                  }
                  return (
                    <code className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-zinc-200">
                      {children}
                    </code>
                  );
                },
                pre: ({ children }) => <>{children}</>,
                hr: () => <hr className="my-4 border-zinc-800" />,
                a: ({ href, children }) => (
                  <a
                    href={href}
                    target="_blank"
                    rel="noreferrer"
                    className="text-zinc-200 underline decoration-zinc-600 hover:text-white transition"
                  >
                    {children}
                  </a>
                ),
              }}
            >
              {body}
            </ReactMarkdown>
          </div>
        )}
      </div>
    </div>
  );
}
