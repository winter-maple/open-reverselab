import type { Deliverables, GraphStep } from "./graph";
import type { HarnessChatMessage } from "./chat";

export interface SessionItem {
  id: string;
  title: string;
  target: string;
  time: string;
  status: "idle" | "running" | "completed" | "failed";
  isArchived?: boolean;
  steps?: GraphStep[];
  deliverables?: Deliverables | null;
  messages?: HarnessChatMessage[];
  board?: string;
  triageInfo?: Record<string, unknown>;
  kbFile?: string;
  kbExcerpt?: string;
}
