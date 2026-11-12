import { createContext, useContext, useState, useEffect, useCallback, useRef, ReactNode } from "react";
import {
  GraphStep,
  LogEntry,
  DiagnosticItem,
  SessionItem,
  Deliverables,
  HarnessView,
  HarnessMode,
  HarnessChatMessage,
  ChatToolCall,
  StageDiagnostic,
} from "../../core";
import { logger, diagnosticService } from "../../services";
import { createHarnessEngine } from "../../engine/harnessGraph";

interface HarnessContextType {
  sessions: SessionItem[];
  activeSessionId: string;
  currentSession?: SessionItem;
  viewMode: HarnessView;
  steps: GraphStep[];
  messages: HarnessChatMessage[];
  logs: LogEntry[];
  diagnostics: DiagnosticItem[];
  selectedStep: GraphStep | null;
  deliverables: Deliverables | null;
  isRunning: boolean;
  isToolMonitorOpen: boolean;
  executeHarness: (target: string, prompt: string, mode: HarnessMode) => Promise<void>;
  stopHarness: () => void;
  runDiagnostics: () => Promise<void>;
  clearLogs: () => void;
  clearMessages: () => void;
  newSession: () => void;
  selectSession: (id: string) => void;
  archiveSession: (id: string) => void;
  deleteSession: (id: string) => void;
  selectStep: (step: GraphStep | null) => void;
  setViewMode: (view: HarnessView) => void;
  setToolMonitorOpen: (open: boolean) => void;
  dismissLoot: () => void;
}

// 空启动：不预置虚构会话。首屏给一句引导，用户建第一个会话后自然消失。
// （此前的三条演示会话指向 samples/calme/calme.exe 之类不存在的路径，
// 点进去只会报错，且与"去除全部演示数据"的提交信息不符。）
const INITIAL_SESSIONS: SessionItem[] = [];

const HarnessContext = createContext<HarnessContextType | null>(null);

export function HarnessProvider({ children }: { children: ReactNode }) {
  const [sessions, setSessions] = useState<SessionItem[]>(INITIAL_SESSIONS);
  const [activeSessionId, setActiveSessionId] = useState("");
  const [viewMode, setViewMode] = useState<HarnessView>("canvas");
  const [steps, setSteps] = useState<GraphStep[]>([]);
  const [messages, setMessages] = useState<HarnessChatMessage[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [diagnostics, setDiagnostics] = useState<DiagnosticItem[]>(diagnosticService.getCached());
  const [selectedStep, setSelectedStep] = useState<GraphStep | null>(null);
  const [deliverables, setDeliverables] = useState<Deliverables | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [isToolMonitorOpen, setIsToolMonitorOpen] = useState(false);

  const runningRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const activeSessionRef = useRef(activeSessionId);
  activeSessionRef.current = activeSessionId;

  useEffect(() => {
    return logger.subscribe((entry) => {
      setLogs((prev) => [...prev.slice(-999), entry]);
    });
  }, []);

  const currentSession = sessions.find((s) => s.id === activeSessionId) || sessions[0];

  const executeHarness = async (target: string, prompt: string, mode: HarnessMode) => {
    if (runningRef.current) return;
    runningRef.current = true;

    const controller = new AbortController();
    abortRef.current = controller;

    let sessionId = activeSessionId;
    const existingSession = sessions.find((s) => s.id === activeSessionId);
    const priorMessages = existingSession?.messages ?? [];
    const historyPayload = priorMessages
      .filter((m) => m.content.trim().length > 0)
      .map((m) => ({ role: m.role, content: m.content }));

    const userMsg: HarnessChatMessage = {
      id: `msg-u-${Date.now()}`,
      role: "user",
      content: prompt,
      target: target || undefined,
      timestamp: Date.now(),
    };
    const assistantId = `msg-a-${Date.now() + 1}`;
    let assistantMsg: HarnessChatMessage = {
      id: assistantId,
      role: "assistant",
      content: "",
      target: target || undefined,
      timestamp: Date.now(),
      toolCalls: [],
      isStreaming: true,
    };
    let sessionMessages: HarnessChatMessage[] = [...priorMessages, userMsg, assistantMsg];

    if (!sessionId || !existingSession) {
      sessionId = `sess-${Date.now()}`;
      const created: SessionItem = {
        id: sessionId,
        title: prompt.slice(0, 18) || "新建逆向会话",
        target,
        time: "Just now",
        status: "running",
        isArchived: false,
        steps: [],
        deliverables: null,
        messages: sessionMessages,
      };
      setSessions((prev) => [created, ...prev]);
      setActiveSessionId(sessionId);
      activeSessionRef.current = sessionId;
    } else {
      setSessions((prev) =>
        prev.map((s) =>
          s.id === sessionId
            ? {
                ...s,
                target: target || s.target,
                title: prompt.slice(0, 18) || s.title,
                status: "running",
                isArchived: false,
                steps: [],
                deliverables: null,
                messages: sessionMessages,
              }
            : s
        )
      );
    }

    if (mode === "interactive") {
      setViewMode("chat");
    }

    setIsRunning(true);
    setSteps([]);
    setMessages(sessionMessages);
    setSelectedStep(null);
    setDeliverables(null);
    setDiagnostics((prev) => prev.filter((i) => i.category !== "pipeline"));

    logger.info("main", `Starting ${mode.toUpperCase()} session on ${target}: ${prompt}`);

    let sessionSteps: GraphStep[] = [];
    let sessionDeliverables: Deliverables | null = null;
    let runFailed = false;

    const syncAssistant = (patch: Partial<HarnessChatMessage>) => {
      assistantMsg = { ...assistantMsg, ...patch };
      sessionMessages = sessionMessages.map((m) => (m.id === assistantId ? assistantMsg : m));
      setSessions((prev) =>
        prev.map((s) => (s.id === sessionId ? { ...s, messages: sessionMessages } : s))
      );
      if (activeSessionRef.current === sessionId) {
        setMessages(sessionMessages);
      }
    };

    const onSessionEvent = (event: {
      type: "NODE_EVENT" | "LOOT_REVEAL" | "LLM_DELTA" | "TARGET_DISCOVERED" | "STAGE_DIAGNOSTIC";
      step?: GraphStep;
      deliverables?: Deliverables;
      delta?: string;
      reasoningDelta?: string;
      model?: string;
      discoveredSamples?: string[];
      resolvedTarget?: string;
      diagnostic?: StageDiagnostic;
    }) => {
      if (event.type === "NODE_EVENT" && event.step) {
        const step = event.step;
        const idx = sessionSteps.findIndex((s) => s.id === step.id);
        if (idx >= 0) {
          sessionSteps = [...sessionSteps];
          sessionSteps[idx] = step;
        } else {
          sessionSteps = [...sessionSteps, step];
        }
        setSessions((prev) =>
          prev.map((s) => (s.id === sessionId ? { ...s, steps: sessionSteps } : s))
        );
        if (activeSessionRef.current === sessionId) {
          setSteps(sessionSteps);
        }

        const toolCall: ChatToolCall = {
          id: step.id,
          tool: step.agentId,
          title: step.title,
          status: step.status,
          detail: step.detail,
          output: step.evidence,
          kbRef: step.kbRef,
        };
        const prevCalls = assistantMsg.toolCalls ?? [];
        const cIdx = prevCalls.findIndex((c) => c.id === step.id);
        const nextCalls =
          cIdx >= 0
            ? prevCalls.map((c, i) => (i === cIdx ? toolCall : c))
            : [...prevCalls, toolCall];
        syncAssistant({ toolCalls: nextCalls });

        if (step.status === "running") {
          logger.tool(step.agentId, `${step.title}: ${step.detail}`, undefined, { kbRef: step.kbRef });
        } else if (step.status === "done" && step.evidence) {
          logger.evidence(step.agentId, step.title, step.evidence);
        }
      } else if (event.type === "TARGET_DISCOVERED") {
        if (event.resolvedTarget) {
          setSessions((prev) =>
            prev.map((s) => (s.id === sessionId ? { ...s, target: event.resolvedTarget! } : s))
          );
        }
        syncAssistant({
          target: event.resolvedTarget || assistantMsg.target,
          discoveredSamples: event.discoveredSamples,
        });
      } else if (event.type === "STAGE_DIAGNOSTIC" && event.diagnostic) {
        const diag = event.diagnostic;
        const item: DiagnosticItem = {
          id: `pipeline-${diag.stageId}`,
          category: "pipeline",
          name: diag.stageName,
          status:
            diag.status === "pass"
              ? "pass"
              : diag.status === "warn"
                ? "warn"
                : diag.status === "fail"
                  ? "fail"
                  : "checking",
          detail: diag.summary,
        };
        setDiagnostics((prev) => [item, ...prev.filter((i) => i.id !== item.id)]);
        logger.info("pipeline", `${diag.stageName}: ${diag.status} · ${diag.summary}`, diag.evidence);
      } else if (event.type === "LLM_DELTA") {
        syncAssistant({
          model: event.model || assistantMsg.model,
          content: assistantMsg.content + (event.delta ?? ""),
          reasoning: (assistantMsg.reasoning ?? "") + (event.reasoningDelta ?? ""),
        });
      } else if (event.type === "LOOT_REVEAL" && event.deliverables) {
        sessionDeliverables = event.deliverables;
        const fallbackContent =
          assistantMsg.content.trim() ||
          [
            event.deliverables.summary,
            event.deliverables.script ? `\n\`\`\`python\n${event.deliverables.script}\n\`\`\`` : "",
          ]
            .filter(Boolean)
            .join("\n");
        syncAssistant({
          content: fallbackContent,
          deliverables: event.deliverables,
        });
        setSessions((prev) =>
          prev.map((s) => (s.id === sessionId ? { ...s, deliverables: sessionDeliverables } : s))
        );
        const hasLoot = Boolean(
          event.deliverables.script || event.deliverables.key || event.deliverables.flag
        );
        const allFailed =
          sessionSteps.length > 0 && sessionSteps.every((s) => s.status === "failed");
        if (activeSessionRef.current === sessionId && mode === "wish" && (hasLoot || !allFailed)) {
          setDeliverables(event.deliverables);
        }
        logger.info("main", "Mission complete. Deliverables card generated.", event.deliverables);
      }
    };

    try {
      const app = createHarnessEngine(onSessionEvent, controller.signal);
      await app.invoke(
        {
          target,
          wish: prompt,
          mode,
          history: historyPayload,
          board: "",
          triageInfo: {},
          steps: [],
          deliverables: {},
          isCompleted: false,
        },
        {
          recursionLimit: 50,
          configurable: { thread_id: `harness-${sessionId}-${Date.now()}` },
        }
      );
      if (sessionSteps.length > 0 && sessionSteps.every((s) => s.status === "failed")) {
        runFailed = true;
      }
    } catch (err) {
      runFailed = true;
      if (!assistantMsg.content.trim()) {
        syncAssistant({
          content: controller.signal.aborted
            ? "分析已由用户中止。"
            : `分析执行异常: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      logger.error("main", "Harness execution failed", err);
    } finally {
      syncAssistant({ isStreaming: false });
      runningRef.current = false;
      abortRef.current = null;
      setIsRunning(false);
      const finalStatus = controller.signal.aborted || runFailed ? "failed" : "completed";
      setSessions((prev) =>
        prev.map((s) => (s.id === sessionId ? { ...s, status: finalStatus } : s))
      );
    }
  };

  const stopHarness = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      logger.warn("main", "User requested harness stop.");
    }
  }, []);

  const runDiagnostics = async () => {
    const results = await diagnosticService.runFullDiagnostics(currentSession?.target);
    setDiagnostics((prev) => [...results, ...prev.filter((i) => i.category === "pipeline")]);
  };

  const clearLogs = () => {
    logger.clear();
    setLogs([]);
  };
  const clearMessages = () => {
    if (!activeSessionId) {
      setMessages([]);
      return;
    }
    setMessages([]);
    setSessions((prev) =>
      prev.map((s) => (s.id === activeSessionId ? { ...s, messages: [] } : s))
    );
  };

  const newSession = () => {
    const newId = `sess-${Date.now()}`;
    const item: SessionItem = {
      id: newId,
      title: "新建逆向会话",
      target: "",
      time: "Just now",
      status: "idle",
      isArchived: false,
      steps: [],
      deliverables: null,
      messages: [],
    };
    setSessions((prev) => [item, ...prev]);
    setActiveSessionId(newId);
    activeSessionRef.current = newId;
    setSteps([]);
    setMessages([]);
    setSelectedStep(null);
    setDeliverables(null);
    logger.info("main", `Created new session ${newId}`);
  };

  const selectSession = (id: string) => {
    setActiveSessionId(id);
    activeSessionRef.current = id;
    const targetSession = sessions.find((s) => s.id === id);
    setSteps(targetSession?.steps ?? []);
    setMessages(targetSession?.messages ?? []);
    setSelectedStep(null);
    setDeliverables(targetSession?.deliverables ?? null);
  };

  const archiveSession = (id: string) => {
    setSessions((prev) =>
      prev.map((s) => (s.id === id ? { ...s, isArchived: !s.isArchived } : s))
    );
  };

  const deleteSession = (id: string) => {
    setSessions((prev) => {
      const remaining = prev.filter((s) => s.id !== id);
      if (activeSessionRef.current === id) {
        const next = remaining.find((s) => !s.isArchived) || remaining[0];
        const nextId = next?.id ?? "";
        setActiveSessionId(nextId);
        activeSessionRef.current = nextId;
        setSteps(next?.steps ?? []);
        setMessages(next?.messages ?? []);
        setSelectedStep(null);
        setDeliverables(next?.deliverables ?? null);
      }
      return remaining;
    });
  };

  return (
    <HarnessContext.Provider
      value={{
        sessions,
        activeSessionId,
        currentSession,
        viewMode,
        steps,
        messages,
        logs,
        diagnostics,
        selectedStep,
        deliverables,
        isRunning,
        isToolMonitorOpen,
        executeHarness,
        stopHarness,
        runDiagnostics,
        clearLogs,
        clearMessages,
        newSession,
        selectSession,
        archiveSession,
        deleteSession,
        selectStep: setSelectedStep,
        setViewMode,
        setToolMonitorOpen: setIsToolMonitorOpen,
        dismissLoot: () => setDeliverables(null),
      }}
    >
      {children}
    </HarnessContext.Provider>
  );
}

export function useHarness() {
  const ctx = useContext(HarnessContext);
  if (!ctx) throw new Error("useHarness must be used within HarnessProvider");
  return ctx;
}
