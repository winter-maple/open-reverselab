import { useEffect, useMemo, useState } from "react";
import { BookOpen, FileCode, Search, ExternalLink, ChevronRight } from "lucide-react";
import { useI18n, KB_CATALOG, KbCatalogEntry } from "../../core";
import { mcpService, nativeBridge } from "../../services";
import { MarkdownViewer } from "./MarkdownViewer";

interface KbNavigatorProps {
  initialDocPath?: string | null;
  onSelectTechnique?: (ref: string) => void;
}

const BOARD_LABELS: Record<string, { zh: string; en: string }> = {
  "ctf-website": { zh: "CTF / Web", en: "CTF / Web" },
  "apk-reverse": { zh: "APK / Android", en: "APK / Android" },
  "pe-reverse": { zh: "PE / Windows", en: "PE / Windows" },
  general: { zh: "General 通用", en: "General" },
  windows: { zh: "Windows 专项", en: "Windows" },
};

function buildFallbackMarkdown(entry: KbCatalogEntry): string {
  const signalList =
    entry.signals.length > 0
      ? entry.signals.map((s) => `- \`${s}\``).join("\n")
      : "- 通用逆向信号";
  return [
    `## 概述`,
    entry.summary || entry.title,
    "",
    `> 知识库路径: \`${entry.docPath}\`（启动 Tauri 桌面宿主后自动经 \`kb_read_file\` 加载完整正文与伪代码）`,
    "",
    `## 触发信号`,
    signalList,
  ].join("\n");
}

/**
 * Knowledge base navigator with integrated Master-Detail Markdown reader.
 *
 * Reads `KB_CATALOG`, generated from the real `kb/` tree by
 * `scripts/misc/gen_desktop_kb_catalog.py`.
 */
export function KbNavigator({ initialDocPath, onSelectTechnique }: KbNavigatorProps) {
  const { t, locale } = useI18n();
  const [selectedBoard, setSelectedBoard] = useState<string>("all");
  const [search, setSearch] = useState<string>("");
  const [selectedEntry, setSelectedEntry] = useState<KbCatalogEntry | null>(null);
  const [docContent, setDocContent] = useState<string>("");
  const [loadingDoc, setLoadingDoc] = useState<boolean>(false);

  const boards = useMemo(
    () => [
      { id: "all", label: t.kb.all },
      ...Object.keys(KB_CATALOG.boards)
        .filter((id) => KB_CATALOG.boards[id].length > 0)
        .map((id) => ({ id, label: BOARD_LABELS[id]?.[locale] ?? id })),
    ],
    [t.kb.all, locale]
  );

  const allEntries = useMemo<KbCatalogEntry[]>(
    () => Object.values(KB_CATALOG.boards).flat(),
    []
  );

  useEffect(() => {
    if (!initialDocPath) return;
    const norm = initialDocPath.replace(/\\/g, "/");
    const found = allEntries.find(
      (it) => it.docPath === norm || norm.endsWith(it.docPath) || it.docPath.endsWith(norm)
    );
    if (found) {
      setSelectedEntry(found);
      return;
    }
    // Support deep-linking to attack-network.md, README.md, and articles outside top-24 catalog.
    const parts = norm.replace(/^\/+/, "").split("/");
    const boardCandidate = parts[0] === "kb" && parts[1] ? parts[1] : "general";
    const fileName = parts[parts.length - 1] || norm;
    setSelectedEntry({
      id: norm,
      board: boardCandidate,
      category: parts[2] || "overview",
      title: fileName.replace(/\.md$/i, ""),
      titleEn: fileName.replace(/\.md$/i, ""),
      summary: "",
      docPath: norm.startsWith("kb/") ? norm : `kb/${boardCandidate}/techniques/${norm}`,
      signals: [],
      priority: 0,
    });
  }, [initialDocPath, allEntries]);

  useEffect(() => {
    if (!selectedEntry) {
      setDocContent("");
      return;
    }
    let cancelled = false;
    const loadDoc = async () => {
      const fullKbPath = selectedEntry.docPath.startsWith("kb/")
        ? selectedEntry.docPath
        : `kb/${selectedEntry.board}/techniques/${selectedEntry.docPath}`;
      setLoadingDoc(true);
      try {
        if (nativeBridge.isAvailable) {
          const nativeContent = await nativeBridge.readKb(fullKbPath);
          if (!cancelled && nativeContent && nativeContent.trim()) {
            setDocContent(nativeContent);
            return;
          }
        }
        if (!mcpService.isAvailable) {
          if (!cancelled) setDocContent(buildFallbackMarkdown(selectedEntry));
          return;
        }
        const res = await mcpService.callTool<{ content?: string; error?: string }>(
          "kb_read_file",
          {
            technique_path: selectedEntry.docPath,
            board: selectedEntry.board,
            max_chars: 65536,
          },
          30
        );
        if (!cancelled) {
          if (res && typeof res.content === "string" && res.content.trim()) {
            setDocContent(res.content);
          } else {
            setDocContent(buildFallbackMarkdown(selectedEntry));
          }
        }
      } catch {
        if (!cancelled) {
          setDocContent(buildFallbackMarkdown(selectedEntry));
        }
      } finally {
        if (!cancelled) {
          setLoadingDoc(false);
        }
      }
    };
    void loadDoc();
    return () => {
      cancelled = true;
    };
  }, [selectedEntry]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allEntries
      .filter((item) => selectedBoard === "all" || item.board === selectedBoard)
      .filter((item) => {
        if (!q) return true;
        const haystack = [
          item.title,
          item.titleEn,
          item.id,
          item.category,
          item.summary,
          ...item.signals,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(q);
      })
      .sort((a, b) => b.priority - a.priority);
  }, [allEntries, selectedBoard, search]);

  return (
    <div className="w-full h-full flex overflow-hidden font-sans select-none bg-[#09090b]">
      {/* Left Master Column */}
      <div
        className={`h-full flex flex-col gap-3 p-4 sm:p-5 border-r border-zinc-900 transition-all ${
          selectedEntry ? "w-[360px] shrink-0 hidden lg:flex" : "flex-1 min-w-0"
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider min-w-0">
            <BookOpen className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{t.kb.title}</span>
            <span className="text-zinc-600 text-[10px] shrink-0">
              {KB_CATALOG.total} · {allEntries.length} indexed
            </span>
          </div>
          <div className="relative flex-1 sm:flex-initial min-w-[160px]">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.kb.searchPlaceholder}
              className="w-full sm:w-56 pl-8 pr-3 py-1.5 rounded-lg bg-zinc-950/80 border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {boards.map((b) => (
            <button
              type="button"
              key={b.id}
              onClick={() => setSelectedBoard(b.id)}
              className={`px-2.5 py-1 rounded-md text-[11px] font-mono border transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                selectedBoard === b.id
                  ? "bg-zinc-800 border-zinc-700 text-zinc-100"
                  : "bg-zinc-950/60 border-zinc-800/80 text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {b.label}
            </button>
          ))}
        </div>

        {/* Scrollable List with pb-48 clearance for floating PromptConsole */}
        <div className="flex-1 overflow-y-auto space-y-1.5 pr-1 pb-48">
          {filtered.length === 0 && (
            <div className="text-xs font-mono text-zinc-500 py-8 text-center">
              无匹配条目{search ? `：“${search}”` : ""}
            </div>
          )}
          {filtered.map((item) => {
            const isSelected =
              selectedEntry?.board === item.board && selectedEntry?.docPath === item.docPath;
            return (
              <button
                type="button"
                key={`${item.board}/${item.docPath}`}
                onClick={() => setSelectedEntry(item)}
                className={`w-full text-left p-3 rounded-xl border transition group cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                  isSelected
                    ? "bg-[#18181c] border-zinc-700 shadow-sm"
                    : "bg-[#121215] border-zinc-800/80 hover:border-zinc-700"
                }`}
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-mono text-zinc-500 uppercase">
                        {BOARD_LABELS[item.board]?.[locale] ?? item.board}
                      </span>
                      {item.category && (
                        <span className="text-[10px] font-mono text-zinc-600 truncate">
                          {item.category}
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-medium text-zinc-100 mt-1 truncate">
                      {locale === "zh" ? item.title : item.titleEn || item.title}
                    </div>
                    {item.summary && (
                      <div className="text-[10px] font-mono text-zinc-500 mt-1 line-clamp-2">
                        {item.summary.slice(0, 140)}
                      </div>
                    )}
                    {item.signals.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-1.5">
                        {item.signals.slice(0, 4).map((sig) => (
                          <span
                            key={sig}
                            className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[9px] font-mono text-zinc-500"
                          >
                            {sig}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="shrink-0 flex items-center gap-1 text-zinc-600 group-hover:text-zinc-300">
                    <FileCode className="w-3.5 h-3.5" />
                    <ChevronRight className="w-3.5 h-3.5" />
                  </div>
                </div>
              </button>
            );
          })}
          <div className="pt-2 text-[10px] font-mono text-zinc-600 flex items-center gap-1.5">
            <ExternalLink className="w-3 h-3 shrink-0" />
            <span className="truncate">
              目录由 scripts/misc/gen_desktop_kb_catalog.py 生成 · 点击阅读正文或投入分析
            </span>
          </div>
        </div>
      </div>

      {/* Right Detail Reader Column */}
      {selectedEntry && (
        <div className="flex-1 h-full min-w-0">
          <MarkdownViewer
            entry={selectedEntry}
            content={docContent}
            loading={loadingDoc}
            onRun={(docPath) => onSelectTechnique?.(docPath)}
            onClose={() => setSelectedEntry(null)}
          />
        </div>
      )}
    </div>
  );
}
