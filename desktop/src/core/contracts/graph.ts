export type StepStatus = "pending" | "running" | "done" | "failed";

export interface GraphStep {
  id: string;
  parentId: string | null;
  agentId: string;
  title: string;
  status: StepStatus;
  detail: string;
  kbRef?: string;
  evidence?: Record<string, any>;
  timestamp: number;
}

export interface DeliverablesExecution {
  success: boolean;
  stdout?: string;
  stderr?: string;
  exitCode?: number | null;
  executionTimeMs?: number;
  timedOut?: boolean;
}

export interface DeliverablesArtifacts {
  status?: string;
  report_path?: string;
  script_path?: string;
}

export interface Deliverables {
  script?: string;
  key?: string;
  flag?: string;
  summary?: string;
  executionOutput?: DeliverablesExecution;
  savedArtifacts?: DeliverablesArtifacts;
}
