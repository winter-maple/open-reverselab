import { useState } from "react";
import { HarnessProvider, useHarness } from "./state";
import { I18nProvider } from "./core";
import {
  TitleBar,
  Sidebar,
  CanvasGraph,
  AgentChatView,
  LogConsole,
  DiagnosticsPanel,
  PromptConsole,
  DetailDrawer,
  ToolMonitorDrawer,
  LootCard,
  SettingsModal,
  KbNavigator,
} from "./views";
import "./App.css";

function AppContent() {
  const {
    sessions,
    activeSessionId,
    currentSession,
    viewMode,
    steps,
    messages,
    logs,
    selectedStep,
    deliverables,
    isRunning,
    isToolMonitorOpen,
    executeHarness,
    stopHarness,
    clearLogs,
    clearMessages,
    newSession,
    selectSession,
    archiveSession,
    deleteSession,
    selectStep,
    setViewMode,
    setToolMonitorOpen,
    dismissLoot,
  } = useHarness();

  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [kbFocusDoc, setKbFocusDoc] = useState<string | null>(null);
  return (
    <div className="w-screen h-screen bg-[#09090b] text-zinc-100 flex flex-col select-none overflow-hidden font-sans">
      {/* 1. Integrated borderless TitleBar with native dragging & controls */}
      <TitleBar title={currentSession?.target} />

      {/* 2. Decoupled Workspace */}
      <div className="flex-1 flex overflow-hidden relative">
        {/* Left Harness Sidebar */}
        <Sidebar
          sessions={sessions}
          activeSessionId={activeSessionId}
          onSelectSession={selectSession}
          onNewSession={newSession}
          onArchiveSession={archiveSession}
          onDeleteSession={deleteSession}
          onOpenTools={() => setToolMonitorOpen(true)}
          onOpenSettings={() => setIsSettingsOpen(true)}
          activeView={viewMode}
          onToggleView={setViewMode}
        />

        {/* Center Main Stage + Big Prompt Console */}
        <div className="flex-1 flex flex-col relative overflow-hidden bg-[#09090b] min-w-0">
          {/* Swappable Full-Bleed Views (Graph | Chat | Logs | Diagnostics | KB) */}
          <div className="flex-1 relative overflow-hidden">
            {viewMode === "canvas" && (
              <CanvasGraph
                steps={steps}
                selectedStep={selectedStep}
                onSelectStep={selectStep}
              />
            )}
            {viewMode === "chat" && (
              <AgentChatView
                messages={messages}
                currentTarget={currentSession?.target}
                onClear={clearMessages}
                onSwitchToCanvas={() => setViewMode("canvas")}
                onSelectKbRef={(ref) => {
                  setKbFocusDoc(ref);
                  setViewMode("kb");
                }}
              />
            )}
            {viewMode === "console" && (
              <LogConsole
                logs={logs}
                onClear={clearLogs}
              />
            )}
            {viewMode === "diagnostics" && (
              <DiagnosticsPanel
                currentTarget={currentSession?.target}
              />
            )}
            {viewMode === "kb" && (
              <KbNavigator
                initialDocPath={kbFocusDoc}
                onSelectTechnique={(ref) => {
                  if (isRunning) return;
                  executeHarness(currentSession?.target || "README.md", `深入参考 ${ref} 并执行针对性逆向`, "wish");
                  setViewMode("canvas");
                }}
              />
            )}
          </div>

          {/* Floating Bottom Prompt Console Dock */}
          <div className="absolute bottom-0 left-0 right-0 pointer-events-none p-3 sm:p-4 z-20 flex justify-center">
            <div className="w-full max-w-4xl pointer-events-auto">
              <PromptConsole
                isRunning={isRunning}
                defaultTarget={currentSession?.target}
                onExecute={executeHarness}
                onStop={stopHarness}
              />
            </div>
          </div>
        </div>

        {/* Drawers & Overlays */}
        <DetailDrawer
          step={selectedStep}
          onClose={() => selectStep(null)}
        />

        <ToolMonitorDrawer
          isOpen={isToolMonitorOpen}
          onClose={() => setToolMonitorOpen(false)}
        />

        {deliverables && (
          <LootCard
            deliverables={deliverables}
            onClose={dismissLoot}
          />
        )}

        <SettingsModal
          isOpen={isSettingsOpen}
          onClose={() => setIsSettingsOpen(false)}
        />
      </div>
    </div>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <HarnessProvider>
        <AppContent />
      </HarnessProvider>
    </I18nProvider>
  );
}
