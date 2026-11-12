/**
 * Pipeline / harness contracts.
 *
 * These types describe what the engine reports about each stage it runs. They
 * are deliberately independent of any transport: the same shapes are produced
 * by the in-process LangGraph harness and by the native triage bridge.
 */

export type StageStatus = "pending" | "running" | "pass" | "warn" | "fail" | "skipped";

export interface DiagnosticMetric {
  label: string;
  value: string | number;
  unit?: string;
  status?: "pass" | "warn" | "fail" | "info";
}

export interface StageDiagnostic {
  stageId: string;
  stageName: string;
  status: StageStatus;
  durationMs: number;
  timestamp: number;
  summary: string;
  metrics: DiagnosticMetric[];
  evidence?: Record<string, unknown>;
  error?: string;
}

export interface DiscoveredSample {
  name: string;
  path: string;
  sizeBytes: number;
  ext: string;
  type: string;
  isPrimary?: boolean;
}

export interface TriageSection {
  name: string;
  entropy: number;
  virtualSize?: string;
  rawSize?: number;
  isExecutable?: boolean;
}

export interface TriageResult {
  board?: string;
  fileType?: string;
  target?: string;
  targetPath?: string;
  targetUrl?: string;
  resolvedBinary?: string;
  resolvedBinaryPath?: string;
  containerDirectory?: string;
  isContainerDirectory?: boolean;
  arch?: string;
  compiler?: string;
  subsystem?: string;
  packer?: string;
  entryPoint?: string;
  imageBase?: string;
  linkerVersion?: string;
  sha256?: string;
  sha1?: string;
  md5?: string;
  sizeBytes?: number;
  sections?: TriageSection[];
  executableSections?: string[];
  importedDlls?: string[];
  capabilities?: Record<string, string[]>;
  stringsSample?: string[];
  discoveredSamples?: DiscoveredSample[];
  httpStatus?: number;
  headers?: Record<string, string>;
  dexCount?: number;
  nativeLibraries?: string[];
  hasManifest?: boolean;
  parseWarning?: string;
  error?: string;
}

export interface PythonExecResult {
  success: boolean;
  stdout: string;
  stderr: string;
  exitCode?: number | null;
  executionTimeMs?: number;
  timedOut?: boolean;
}

export interface SavedArtifacts {
  status?: string;
  report_path?: string;
  script_path?: string;
}

/** One planned action the agent intends to take. Tools are MCP tool names. */
export interface PlanStep {
  id: string;
  title: string;
  tool: string;
  args?: Record<string, unknown>;
  rationale?: string;
}

export interface HarnessPlan {
  summary: string;
  steps: PlanStep[];
  script?: string;
  source: "llm" | "fallback";
}
