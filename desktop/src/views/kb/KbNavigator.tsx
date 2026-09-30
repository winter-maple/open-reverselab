import { useMemo, useState } from "react";
import { BookOpen, FileCode, Search, ExternalLink, ChevronRight } from "lucide-react";
import { useI18n, KB_CATALOG, KbCatalogEntry } from "../../core";

interface KbNavigatorProps {
  onSelectTechnique?: (ref: string) => void;
}

const BOARD_LABELS: Record<string, { zh: string; en: string }> = {
  "ctf-website": { zh: "CTF / Web", en: "CTF / Web" },
  "apk-reverse": { zh: "APK / Android", en: "APK / Android" },
  "pe-reverse": { zh: "PE / Windows", en: "PE / Windows" },
  general: { zh: "General 通用", en: "General" },
  windows: { zh: "Windows 专项", en: "Windows" },
};

/**
 * Knowledge base navigator.
 *
 * Reads `KB_CATALOG`, generated from the real `kb/` tree by
 * `scripts/misc/gen_desktop_kb_catalog.py` — the previous hand-written list had
 * drifted onto paths that no longer existed.
 */
export function KbNavigator({ onSelectTechnique }: KbNavigatorProps) {
  const { t, locale } = useI18n();
  const [selectedBoard, setSelectedBoard] = useState<string>("all");
  const [search, setSearch] = useState<string>("");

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
    <div className="w-full h-full p-6 flex flex-col gap-4 font-sans select-none overflow-hidden">
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 uppercase tracking-wider">
          <BookOpen className="w-3.5 h-3.5" />
          <span>Knowledge Base</span>
          <span className="text-zinc-600">
            {KB_CATALOG.total} entries · {allEntries.length} indexed
          </span>
        </div>
        <div className="flex-1" />
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索技术 / 信号…"
            className="pl-8 pr-3 py-1.5 w-64 rounded-lg bg-zinc-950/80 border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-zinc-700"
          />
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {boards.map((b) => (
          <button
            key={b.id}
            onClick={() => setSelectedBoard(b.id)}
            className={`px-2.5 py-1 rounded-md text-[11px] font-mono border transition cursor-pointer ${
              selectedBoard === b.id
                ? "bg-zinc-800 border-zinc-700 text-zinc-100"
                : "bg-zinc-950/60 border-zinc-800/80 text-zinc-400 hover:text-zinc-200"
            }`}
          >
            {b.label}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
        {filtered.length === 0 && (
          <div className="text-xs font-mono text-zinc-500 py-8 text-center">
            无匹配条目{search ? `：“${search}”` : ""}
          </div>
        )}
        {filtered.map((item) => (
          <button
            key={`${item.board}/${item.docPath}`}
            onClick={() => onSelectTechnique?.(item.docPath)}
            className="w-full text-left p-3 rounded-xl bg-[#121215] border border-zinc-800/80 hover:border-zinc-700 transition group cursor-pointer"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-zinc-500 uppercase">
                    {BOARD_LABELS[item.board]?.[locale] ?? item.board}
                  </span>
                  {item.category && (
                    <span className="text-[10px] font-mono text-zinc-600">{item.category}</span>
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
              <div className="shrink-0 flex items-center gap-1 text-zinc-600 group-hover:text-zinc-400">
                <FileCode className="w-3.5 h-3.5" />
                <ChevronRight className="w-3.5 h-3.5" />
              </div>
            </div>
          </button>
        ))}
      </div>

      <div className="text-[10px] font-mono text-zinc-600 flex items-center gap-1.5">
        <ExternalLink className="w-3 h-3" />
        <span>
          目录由 scripts/misc/gen_desktop_kb_catalog.py 从 kb/ 生成 · 点击条目在 Harness 中引用
        </span>
      </div>
    </div>
  );
}
