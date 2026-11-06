import type { Deliverables, GraphStep } from "./graph";

export interface SessionItem {
  id: string;
  title: string;
  target: string;
  time: string;
  status: "idle" | "running" | "completed" | "failed";
  steps?: GraphStep[];
  deliverables?: Deliverables | null;
}
