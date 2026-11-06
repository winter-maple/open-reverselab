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

export class LlmService {
  private baseUrl: string;
  private apiKey: string;
  private defaultModel: string;

  constructor() {
    // setBaseUrl persists to reverselab_base_url; without reading it back here
    // the setting was written and then silently ignored on every restart.
    this.baseUrl =
      localStorage.getItem("reverselab_base_url") ||
      (import.meta.env.VITE_LLM_BASE_URL as string) ||
      "https://tokenrhythm.studio/v1";
    this.apiKey =
      localStorage.getItem("reverselab_api_key") ||
      (import.meta.env.VITE_LLM_API_KEY as string) ||
      "";
    this.defaultModel =
      localStorage.getItem("reverselab_model") ||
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
    localStorage.setItem("reverselab_api_key", key);
  }

  public getModel(): string {
    return this.defaultModel;
  }

  public setModel(model: string): void {
    this.defaultModel = model;
    localStorage.setItem("reverselab_model", model);
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public setBaseUrl(url: string): void {
    this.baseUrl = url;
    localStorage.setItem("reverselab_base_url", url);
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
      const res = await fetch(url, { method: "GET", headers });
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

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") continue;
        try {
          const parsed = JSON.parse(payload);
          const delta = parsed?.choices?.[0]?.delta;
          if (!delta) continue;
          if (typeof delta.reasoning_content === "string" && delta.reasoning_content) {
            reasoning += delta.reasoning_content;
            options?.onReasoning?.(delta.reasoning_content);
          }
          if (typeof delta.content === "string" && delta.content) {
            content += delta.content;
            options?.onToken?.(delta.content);
          }
        } catch {
          // Ignore malformed partial SSE frames
        }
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
