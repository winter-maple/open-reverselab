import { createContext, useContext, useState, useEffect, useCallback, useRef, ReactNode } from "react";
import { GraphStep, LogEntry, DiagnosticItem, SessionItem, Deliverables, HarnessView, HarnessMode } from "../../core";
import { logger, diagnosticService } from "../../services";
import { createHarnessEngine } from "../../engine/harnessGraph";

interface HarnessContextType {
  sessions: SessionItem[];
  activeSessionId: string;
  currentSession?: SessionItem;
  viewMode: HarnessView;
  steps: GraphStep[];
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
  newSession: () => void;
  selectSession: (id: string) => void;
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
    if (!sessionId || !sessions.some((s) => s.id === sessionId)) {
      sessionId = `sess-${Date.now()}`;
      const created: SessionItem = {
        id: sessionId,
        title: prompt.slice(0, 16) || "新建逆向会话",
        target,
        time: "Just now",
        status: "running",
        steps: [],
        deliverables: null,
      };
      setSessions((prev) => [created, ...prev]);
      setActiveSessionId(sessionId);
      activeSessionRef.current = sessionId;
    } else {
      setSessions((prev) =>
        prev.map((s) =>
          s.id === sessionId
            ? { ...s, target, title: prompt.slice(0, 16) || s.title, status: "running", steps: [], deliverables: null }
            : s
        )
      );
    }

    setIsRunning(true);
    setSteps([]);
    setSelectedStep(null);
    setDeliverables(null);

    logger.info("main", `Starting ${mode.toUpperCase()} session on ${target}: ${prompt}`);

    let sessionSteps: GraphStep[] = [];
    let sessionDeliverables: Deliverables | null = null;
    let runFailed = false;

    const onSessionEvent = (event: {
      type: "NODE_EVENT" | "LOOT_REVEAL";
      step?: GraphStep;
      deliverables?: Deliverables;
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
        if (step.status === "running") {
          logger.tool(step.agentId, `${step.title}: ${step.detail}`, undefined, { kbRef: step.kbRef });
        } else if (step.status === "done" && step.evidence) {
          logger.evidence(step.agentId, step.title, step.evidence);
        }
      } else if (event.type === "LOOT_REVEAL" && event.deliverables) {
        sessionDeliverables = event.deliverables;
        setSessions((prev) =>
          prev.map((s) => (s.id === sessionId ? { ...s, deliverables: sessionDeliverables } : s))
        );
        if (activeSessionRef.current === sessionId) {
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
      logger.error("main", "Harness execution failed", err);
      console.error("Harness error:", err);
    } finally {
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
    setDiagnostics(results);
  };

  const clearLogs = () => {
    logger.clear();
    setLogs([]);
  };

  const newSession = () => {
    const newId = `sess-${Date.now()}`;
    const item: SessionItem = {
      id: newId,
      title: "新建逆向会话",
      target: "",
      time: "Just now",
      status: "idle",
      steps: [],
      deliverables: null,
    };
    setSessions((prev) => [item, ...prev]);
    setActiveSessionId(newId);
    activeSessionRef.current = newId;
    setSteps([]);
    setSelectedStep(null);
    setDeliverables(null);
    logger.info("main", `Created new session ${newId}`);
  };

  const selectSession = (id: string) => {
    setActiveSessionId(id);
    activeSessionRef.current = id;
    const targetSession = sessions.find((s) => s.id === id);
    setSteps(targetSession?.steps ?? []);
    setSelectedStep(null);
    setDeliverables(targetSession?.deliverables ?? null);
  };
  return (
    <HarnessContext.Provider
      value={{
        sessions,
        activeSessionId,
        currentSession,
        viewMode,
        steps,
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
        newSession,
        selectSession,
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
