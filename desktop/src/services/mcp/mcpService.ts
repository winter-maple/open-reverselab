import { invoke } from "@tauri-apps/api/core";
import { logger } from "../logging/loggerService";

/** Mirrors the Rust `mcp::Phase` enum. */
export type McpPhase = "idle" | "handshaking" | "ready" | "failed";

export interface McpStatus {
  connected: boolean;
  phase: McpPhase;
  tool_count: number;
  server_name: string;
  server_version: string;
  error: string;
  repo_root: string;
}

export interface McpFileFingerprint {
  path: string;
  name?: string;
  size?: number;
  md5?: string;
  sha1?: string;
  sha256?: string;
}

const IDLE_STATUS: McpStatus = {
  connected: false,
  phase: "idle",
  tool_count: 0,
  server_name: "",
  server_version: "",
  error: "",
  repo_root: "",
};

/**
 * Thin wrapper over the Tauri MCP commands.
 *
 * Everything runs in the Rust backend (`src-tauri/src/mcp.rs`), which owns the
 * child process and the JSON-RPC session. This service only adapts the payloads
 * for the UI and keeps the browser (`pnpm dev`) path from throwing.
 */
export class McpService {
  private cached: McpStatus = { ...IDLE_STATUS };

  /** Tauri IPC is absent when running the plain Vite dev server. */
  public get isAvailable(): boolean {
    return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
  }

  /** Last known status, without touching the backend. */
  public get current(): McpStatus {
    return { ...this.cached };
  }

  private async call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    if (!this.isAvailable) {
      throw new Error("MCP 桥不可用：当前是纯浏览器模式（需要 pnpm dev:desktop 启动 Tauri 宿主）");
    }
    return invoke<T>(cmd, args);
  }

  /** Current status; never spawns the server. */
  public async status(): Promise<McpStatus> {
    try {
      const status = await this.call<McpStatus>("mcp_status");
      this.cached = status;
      return status;
    } catch (err) {
      logger.warn("mcp", `状态读取失败: ${String(err)}`);
      return { ...this.cached };
    }
  }

  /** Where the checkout lives, per the backend's discovery. */
  public async repoRoot(): Promise<{ ok: boolean; repo_root?: string; error?: string }> {
    try {
      return await this.call<{ ok: boolean; repo_root?: string; error?: string }>("mcp_repo_root");
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  /** Spawn + handshake. Idempotent on the backend side. */
  public async connect(): Promise<McpStatus> {
    const start = performance.now();
    logger.info("mcp", "正在启动 reverse_lab_tools MCP 服务...");
    try {
      const status = await this.call<McpStatus>("mcp_connect");
      this.cached = status;
      logger.tool("mcp", "mcp_connect", Math.round(performance.now() - start), {
        tools: status.tool_count,
        version: status.server_version,
      });
      return status;
    } catch (err) {
      const message = String(err);
      this.cached = { ...this.cached, connected: false, phase: "failed", error: message };
      logger.error("mcp", `MCP 连接失败: ${message}`);
      throw new Error(message);
    }
  }

  public async disconnect(): Promise<McpStatus> {
    const status = await this.call<McpStatus>("mcp_disconnect");
    this.cached = status;
    logger.info("mcp", "MCP 会话已断开");
    return status;
  }

  /** Invoke a tool by name. Connects on demand. */
  public async callTool<T = unknown>(
    name: string,
    args: Record<string, unknown> = {},
    timeoutSecs?: number
  ): Promise<T> {
    const start = performance.now();
    const result = await this.call<T>("mcp_call_tool", {
      name,
      arguments: args,
      timeoutSecs,
    });
    logger.tool("mcp", `${name}`, Math.round(performance.now() - start), args);
    return result;
  }

  /** Hash a file via the MCP server (used by the diagnostics sample probe). */
  public async fileFingerprint(path: string): Promise<McpFileFingerprint> {
    return this.call<McpFileFingerprint>("mcp_file_fingerprint", { path });
  }

  /** Names of the tools the live server actually registered. */
  public async toolNames(): Promise<string[]> {
    return this.call<string[]>("mcp_tool_names");
  }
}

export const mcpService = new McpService();
