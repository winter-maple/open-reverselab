import { invoke } from "@tauri-apps/api/core";
import type {
  PythonExecResult,
  SavedArtifacts,
  TriageResult,
} from "../../core";
import { logger } from "../logging/loggerService";

export interface SaveReportInput {
  target: string;
  summary: string;
  script?: string;
  key?: string;
  flag?: string;
  executionOutput?: unknown;
}

/**
 * Host-side operations that cannot go through MCP.
 *
 * The commands live in `src-tauri/src/native.rs`. In the plain browser dev
 * server there is no Tauri host, so every method reports the missing bridge
 * instead of fabricating a result.
 */
export class NativeBridge {
  public get isAvailable(): boolean {
    return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
  }

  private unavailable<T>(shape: T, detail: string): T {
    logger.warn("native", detail);
    return shape;
  }

  /** Static triage of a file, directory or URL through the repo's Python engine. */
  public async triage(target: string): Promise<TriageResult> {
    if (!this.isAvailable) {
      return this.unavailable(
        { error: "Tauri 宿主不可用（纯浏览器模式无法执行原生初筛）" },
        "triage skipped: Tauri host unavailable"
      );
    }
    const start = performance.now();
    try {
      const result = await invoke<TriageResult>("triage_target", { target });
      logger.tool("native", "triage_target", Math.round(performance.now() - start), {
        target,
        board: result.board,
        samples: result.discoveredSamples?.length ?? 0,
        error: result.error,
      });
      return result;
    } catch (err) {
      logger.error("native", `triage_target failed: ${String(err)}`);
      return { error: String(err) };
    }
  }

  /** Execute an AI-generated verification script in the host environment. */
  public async execPython(script: string, timeoutSecs = 120): Promise<PythonExecResult> {
    if (!this.isAvailable) {
      return {
        success: false,
        stdout: "",
        stderr: "Tauri 宿主不可用（纯浏览器模式无法执行 Python 脚本）",
      };
    }
    const start = performance.now();
    try {
      const raw = await invoke<{
        success: boolean;
        stdout: string;
        stderr: string;
        exit_code?: number | null;
        execution_time_ms?: number;
        timed_out?: boolean;
      }>("run_python_code", { code: script, timeoutSecs });
      const result: PythonExecResult = {
        success: Boolean(raw.success),
        stdout: raw.stdout ?? "",
        stderr: raw.stderr ?? "",
        exitCode: raw.exit_code ?? null,
        executionTimeMs: raw.execution_time_ms,
        timedOut: Boolean(raw.timed_out),
      };
      logger.tool("native", "run_python_code", Math.round(performance.now() - start), {
        success: result.success,
        exitCode: result.exitCode,
        timedOut: result.timedOut,
      });
      return result;
    } catch (err) {
      logger.error("native", `run_python_code failed: ${String(err)}`);
      return { success: false, stdout: "", stderr: String(err) };
    }
  }

  /** Read a document under `kb/`; returns null when it cannot be read. */
  public async readKb(relativePath: string): Promise<string | null> {
    if (!this.isAvailable) {
      return null;
    }
    try {
      const raw = await invoke<{ content?: string }>("read_kb_doc", {
        path: relativePath,
      });
      return typeof raw?.content === "string" ? raw.content : null;
    } catch (err) {
      logger.warn("native", `read_kb_doc failed: ${String(err)}`);
      return null;
    }
  }

  /** Persist the report and script; the backend confines both to the repo. */
  public async saveReport(input: SaveReportInput): Promise<SavedArtifacts> {
    if (!this.isAvailable) {
      return { status: "unavailable" };
    }
    try {
      return await invoke<SavedArtifacts>("save_analysis_report", {
        payload: {
          target: input.target,
          summary: input.summary,
          script: input.script,
          key: input.key,
          flag: input.flag,
          executionOutput: input.executionOutput,
        },
      });
    } catch (err) {
      logger.warn("native", `save_analysis_report failed: ${String(err)}`);
      return { status: `error: ${String(err)}` };
    }
  }
}

export const nativeBridge = new NativeBridge();
