export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface CompletionResult {
  content: string;
  reasoning?: string;
  usage?: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  };
  durationMs: number;
  model: string;
}

function readStorage(key: string): string {
  try {
    return typeof localStorage !== "undefined" ? localStorage.getItem(key) || "" : "";
  } catch {
    return "";
  }
}

function writeStorage(key: string, value: string): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage errors in restricted or headless test environments
  }
}

export class LlmService {
  private baseUrl: string;
  private apiKey: string;
  private defaultModel: string;

  constructor() {
    // setBaseUrl persists to reverselab_base_url; without reading it back here
    // the setting was written and then silently ignored on every restart.
    this.baseUrl =
      readStorage("reverselab_base_url") ||
      (import.meta.env.VITE_LLM_BASE_URL as string) ||
      "https://tokenrhythm.studio/v1";
    this.apiKey =
      readStorage("reverselab_api_key") ||
      (import.meta.env.VITE_LLM_API_KEY as string) ||
      "";
    this.defaultModel =
      readStorage("reverselab_model") ||
      (import.meta.env.VITE_LLM_MODEL as string) ||
      "qwen3.8-flash";
  }

  public getApiKey(): string {
    return this.apiKey;
  }

  public canInvoke(): boolean {
    if (this.apiKey.trim()) return true;
    const b = this.baseUrl.toLowerCase();
    return b.includes("127.0.0.1") || b.includes("localhost");
  }

  public setApiKey(key: string): void {
    this.apiKey = key;
    writeStorage("reverselab_api_key", key);
  }

  public getModel(): string {
    return this.defaultModel;
  }

  public setModel(model: string): void {
    this.defaultModel = model;
    writeStorage("reverselab_model", model);
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public setBaseUrl(url: string): void {
    this.baseUrl = url;
    writeStorage("reverselab_base_url", url);
  }

  private resolveUrl(path: string, baseUrlOverride?: string): string {
    const rawBase = (baseUrlOverride ?? this.baseUrl).trim().replace(/\/+$/, "");
    // In dev mode, route through Vite proxy to bypass browser CORS preflight
    if (
      import.meta.env.DEV &&
      (rawBase.includes("tokenrhythm.studio") || rawBase.startsWith("/api/llm"))
    ) {
      return `/api/llm/v1${path}`;
    }
    return `${rawBase}${path}`;
  }

  public async fetchModels(overrides?: { baseUrl?: string; apiKey?: string }): Promise<string[]> {
    try {
      const url = this.resolveUrl("/models", overrides?.baseUrl);
      const key = (overrides?.apiKey ?? this.apiKey).trim();
      const headers: Record<string, string> = {};
      if (key) {
        headers.Authorization = `Bearer ${key}`;
      }
      const res = await fetch(url, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(15000),
      });
      if (!res.ok) return [];
      const data = await res.json();
      const list = Array.isArray(data?.data) ? data.data : [];
      return list
        .map((m: { id?: unknown }) => (typeof m?.id === "string" ? m.id : ""))
        .filter(Boolean);
    } catch {
      return [];
    }
  }

  public async checkHealth(overrides?: {
    baseUrl?: string;
    apiKey?: string;
    model?: string;
  }): Promise<{ ok: boolean; latencyMs: number; error?: string }> {
    const start = performance.now();
    try {
      const url = this.resolveUrl("/chat/completions", overrides?.baseUrl);
      const key = (overrides?.apiKey ?? this.apiKey).trim();
      const model = (overrides?.model ?? this.defaultModel).trim() || this.defaultModel;
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (key) {
        headers.Authorization = `Bearer ${key}`;
      }
      const res = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({
          model,
          messages: [{ role: "user", content: "ping" }],
          max_tokens: 5,
        }),
        signal: AbortSignal.timeout(15000),
      });

      const latencyMs = Math.round(performance.now() - start);
      if (!res.ok) {
        const text = await res.text();
        return { ok: false, latencyMs, error: `HTTP ${res.status}: ${text}` };
      }
      return { ok: true, latencyMs };
    } catch (err: unknown) {
      return {
        ok: false,
        latencyMs: Math.round(performance.now() - start),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  public async complete(
    messages: ChatMessage[],
    options?: {
      model?: string;
      temperature?: number;
      maxTokens?: number;
      signal?: AbortSignal;
    }
  ): Promise<CompletionResult> {
    const start = performance.now();
    const model = options?.model || this.defaultModel;
    const url = this.resolveUrl("/chat/completions");
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.apiKey.trim()) {
      headers.Authorization = `Bearer ${this.apiKey.trim()}`;
    }

    const res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model,
        messages,
        temperature: options?.temperature ?? 0.3,
        max_tokens: options?.maxTokens ?? 2048,
      }),
      signal: options?.signal,
    });
    const durationMs = Math.round(performance.now() - start);

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`LLM Error ${res.status}: ${errText}`);
    }

    const data = await res.json();
    const choice = data.choices?.[0];
    const message = choice?.message || {};

    return {
      content: message.content || "",
      reasoning: message.reasoning_content || undefined,
      usage: data.usage
        ? {
            promptTokens: data.usage.prompt_tokens || 0,
            completionTokens: data.usage.completion_tokens || 0,
            totalTokens: data.usage.total_tokens || 0,
          }
        : undefined,
      durationMs,
      model,
    };
  }

  public async streamComplete(
    messages: ChatMessage[],
    options?: {
      model?: string;
      temperature?: number;
      maxTokens?: number;
      signal?: AbortSignal;
      onToken?: (delta: string) => void;
      onReasoning?: (delta: string) => void;
    }
  ): Promise<CompletionResult> {
    const start = performance.now();
    const model = options?.model || this.defaultModel;
    const url = this.resolveUrl("/chat/completions");
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.apiKey.trim()) {
      headers.Authorization = `Bearer ${this.apiKey.trim()}`;
    }

    const res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model,
        messages,
        stream: true,
        temperature: options?.temperature ?? 0.3,
        max_tokens: options?.maxTokens ?? 2048,
      }),
      signal: options?.signal,
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`LLM Error ${res.status}: ${errText}`);
    }

    const contentType = res.headers.get("content-type") || "";
    if (!res.body || (!contentType.includes("text/event-stream") && contentType.includes("application/json"))) {
      const data = await res.json();
      const message = data?.choices?.[0]?.message || {};
      const content = typeof message.content === "string" ? message.content : "";
      const reasoning = typeof message.reasoning_content === "string" ? message.reasoning_content : undefined;
      if (reasoning) options?.onReasoning?.(reasoning);
      if (content) options?.onToken?.(content);
      return {
        content,
        reasoning,
        durationMs: Math.round(performance.now() - start),
        model,
      };
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let content = "";
    let reasoning = "";

    const processSseLine = (rawLine: string): void => {
      const line = rawLine.trim();
      if (!line.startsWith("data:")) return;
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") return;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(payload) as Record<string, unknown>;
      } catch {
        // Ignore malformed partial SSE frames
        return;
      }
      if (parsed?.error) {
        const errObj = parsed.error as { message?: unknown } | string;
        const errMsg =
          typeof errObj === "string"
            ? errObj
            : typeof errObj?.message === "string"
              ? errObj.message
              : JSON.stringify(parsed.error);
        throw new Error(`LLM Stream Error: ${errMsg}`);
      }
      const choices = Array.isArray(parsed?.choices) ? parsed.choices : [];
      const firstChoice = choices[0] as { delta?: { reasoning_content?: unknown; content?: unknown } } | undefined;
      const delta = firstChoice?.delta;
      if (!delta) return;
      if (typeof delta.reasoning_content === "string" && delta.reasoning_content) {
        reasoning += delta.reasoning_content;
        options?.onReasoning?.(delta.reasoning_content);
      }
      if (typeof delta.content === "string" && delta.content) {
        content += delta.content;
        options?.onToken?.(delta.content);
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        if (buffer.trim()) {
          for (const rawLine of buffer.split(/\r?\n/)) {
            processSseLine(rawLine);
          }
        }
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";

      for (const rawLine of lines) {
        processSseLine(rawLine);
      }
    }

    return {
      content,
      reasoning: reasoning || undefined,
      durationMs: Math.round(performance.now() - start),
      model,
    };
  }
}

export const llmService = new LlmService();
