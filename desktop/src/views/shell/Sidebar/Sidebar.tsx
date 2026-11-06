import React, { useState } from "react";
import {
  Plus,
  Terminal,
  Network,
  Shield,
  FolderGit2,
  Activity,
  BookOpen,
  Settings,
  MessageSquare,
  Archive,
  ArchiveRestore,
  Trash2,
} from "lucide-react";
import { HarnessView, SessionItem, useI18n } from "../../../core";

interface SidebarProps {
  sessions: SessionItem[];
  activeSessionId: string;
  onSelectSession: (id: string) => void;
  onNewSession: () => void;
  onArchiveSession?: (id: string) => void;
  onDeleteSession?: (id: string) => void;
  onOpenTools: () => void;
  onOpenSettings?: () => void;
  activeView: HarnessView;
  onToggleView: (view: HarnessView) => void;
}

export function Sidebar({
  sessions,
  activeSessionId,
  onSelectSession,
  onNewSession,
  onArchiveSession,
  onDeleteSession,
  onOpenTools,
  onOpenSettings,
  activeView,
  onToggleView,
}: SidebarProps) {
  const { t } = useI18n();
  const [historyTab, setHistoryTab] = useState<"active" | "archived">("active");

  const navItems: {
    id: HarnessView;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    { id: "canvas", label: t.sidebar.graph, icon: Network },
    { id: "chat", label: t.sidebar.chat, icon: MessageSquare },
    { id: "console", label: t.sidebar.logs, icon: Terminal },
    { id: "diagnostics", label: t.sidebar.diag, icon: Activity },
    { id: "kb", label: t.sidebar.kb, icon: BookOpen },
  ];

  const activeSessions = sessions.filter((s) => !s.isArchived);
  const archivedSessions = sessions.filter((s) => !!s.isArchived);
  const displayedSessions = historyTab === "active" ? activeSessions : archivedSessions;

  return (
    <aside className="w-14 md:w-56 h-full bg-[#0d0d10] border-r border-zinc-900 flex flex-col select-none shrink-0 z-10 font-sans transition-all">
      {/* New Analysis Button */}
      <div className="p-2 md:p-3 border-b border-zinc-900/80">
        <button
          type="button"
          onClick={onNewSession}
          title={t.sidebar.newAnalysis}
          className="w-full flex items-center justify-center gap-2 py-2 px-2 md:px-3 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800/80 text-xs font-medium text-zinc-200 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
        >
          <Plus className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
          <span className="hidden md:inline truncate">{t.sidebar.newAnalysis}</span>
        </button>
      </div>

      {/* Vertical Navigation Items */}
      <div className="px-1.5 md:px-2 pt-3 pb-2 border-b border-zinc-900/60">
        <div className="hidden md:block text-[10px] font-mono uppercase tracking-wider text-zinc-500 mb-1.5 px-2">
          {t.sidebar.views}
        </div>
        <nav className="space-y-0.5">
          {navItems.map((item) => {
            const isActive = activeView === item.id;
            const Icon = item.icon;
            return (
              <button
                type="button"
                key={item.id}
                onClick={() => onToggleView(item.id)}
                title={item.label}
                className={`w-full flex items-center justify-center md:justify-start gap-2.5 px-2 md:px-2.5 py-2 md:py-1.5 rounded-lg text-xs font-medium transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                  isActive
                    ? "bg-zinc-800 text-zinc-100 shadow-sm"
                    : "text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900/50"
                }`}
              >
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 transition-colors ${
                    isActive ? "text-zinc-100" : "text-zinc-500"
                  }`}
                />
                <span className="hidden md:inline truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* History Session List (Desktop md+) */}
      <div className="hidden md:flex flex-1 flex-col min-h-0 overflow-hidden px-2 py-3">
        <div className="flex items-center justify-between mb-2 px-1">
          <span className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
            {t.sidebar.history}
          </span>
          <div className="flex items-center p-0.5 rounded-md bg-zinc-950/80 border border-zinc-900">
            <button
              type="button"
              onClick={() => setHistoryTab("active")}
              className={`px-1.5 py-0.5 rounded text-[10px] font-mono transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                historyTab === "active"
                  ? "bg-zinc-800 text-zinc-200 font-medium"
                  : "text-zinc-500 hover:text-zinc-300"
              }`}
            >
              {t.sidebar.active} ({activeSessions.length})
            </button>
            <button
              type="button"
              onClick={() => setHistoryTab("archived")}
              className={`px-1.5 py-0.5 rounded text-[10px] font-mono transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                historyTab === "archived"
                  ? "bg-zinc-800 text-zinc-200 font-medium"
                  : "text-zinc-500 hover:text-zinc-300"
              }`}
            >
              {t.sidebar.archived} ({archivedSessions.length})
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto space-y-1 pr-0.5">
          {displayedSessions.length === 0 ? (
            <div className="text-[11px] font-mono text-zinc-600 text-center py-8">
              {historyTab === "active" ? t.sidebar.noHistory : t.sidebar.noArchived}
            </div>
          ) : (
            displayedSessions.map((s) => {
              const isActive = s.id === activeSessionId;
              return (
                <div
                  key={s.id}
                  onClick={() => onSelectSession(s.id)}
                  tabIndex={0}
                  role="button"
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelectSession(s.id);
                    }
                  }}
                  className={`group relative p-2.5 rounded-lg cursor-pointer transition flex flex-col gap-0.5 border focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                    isActive
                      ? "bg-zinc-900/90 border-zinc-800 text-zinc-100 shadow-sm"
                      : "border-transparent text-zinc-400 hover:bg-zinc-900/50 hover:text-zinc-300"
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-xs font-medium truncate flex-1">{s.title}</span>
                    <div className="flex items-center gap-0.5 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity shrink-0">
                      {onArchiveSession && (
                        <button
                          type="button"
                          title={s.isArchived ? t.sidebar.unarchive : t.sidebar.archive}
                          onClick={(e) => {
                            e.stopPropagation();
                            onArchiveSession(s.id);
                          }}
                          className="p-1 rounded text-zinc-500 hover:text-amber-300 hover:bg-amber-950/40 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
                        >
                          {s.isArchived ? (
                            <ArchiveRestore className="w-3 h-3" />
                          ) : (
                            <Archive className="w-3 h-3" />
                          )}
                        </button>
                      )}
                      {onDeleteSession && (
                        <button
                          type="button"
                          title={t.sidebar.deleteSession}
                          onClick={(e) => {
                            e.stopPropagation();
                            onDeleteSession(s.id);
                          }}
                          className="p-1 rounded text-zinc-500 hover:text-rose-400 hover:bg-rose-950/40 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
                    <span className="truncate max-w-[100px]">{s.target || "—"}</span>
                    <span>{s.time}</span>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Spacer on mobile icon rail */}
      <div className="flex-1 md:hidden" />

      {/* Footer: Environment & Settings */}
      <div className="p-1.5 md:p-2.5 border-t border-zinc-900/80 bg-zinc-950/40 space-y-1">
        <div className="flex flex-col md:flex-row items-center gap-1.5">
          <button
            type="button"
            onClick={onOpenTools}
            title={t.sidebar.environment}
            className="w-full md:flex-1 flex items-center justify-center md:justify-between p-2 rounded-lg hover:bg-zinc-900 text-zinc-400 hover:text-zinc-200 text-xs font-mono transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
          >
            <div className="flex items-center gap-2">
              <Shield className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
              <span className="hidden md:inline">{t.sidebar.environment}</span>
            </div>
            <span className="hidden md:inline text-[10px] px-1.5 py-0.2 rounded bg-zinc-900 border border-zinc-800 text-zinc-400">
              115 {t.sidebar.toolsUnit}
            </span>
          </button>

          <button
            type="button"
            onClick={onOpenSettings}
            title={t.settings.title}
            className="w-full md:w-auto flex items-center justify-center p-2 rounded-lg hover:bg-zinc-900 text-zinc-400 hover:text-zinc-200 transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
          >
            <Settings className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="hidden md:flex items-center justify-between px-2 pt-1 text-[10px] font-mono text-zinc-600">
          <div className="flex items-center gap-1.5">
            <FolderGit2 className="w-3 h-3" />
            <span>open-reverseLab</span>
          </div>
          <span>v0.1.0</span>
        </div>
      </div>
    </aside>
  );
}
