import type { Deliverables, StepStatus } from "./graph";

export interface ChatToolCall {
  id: string;
  tool: string;
  title: string;
  status: StepStatus;
  detail?: string;
  output?: unknown;
  kbRef?: string;
}

export interface HarnessChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: number;
  target?: string;
  model?: string;
  reasoning?: string;
  toolCalls?: ChatToolCall[];
  deliverables?: Deliverables | null;
  discoveredSamples?: string[];
  isStreaming?: boolean;
}
