import React, { useState, useRef, useEffect } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { Sparkles, Terminal, ArrowUp, Square, Paperclip, UploadCloud } from "lucide-react";
import { HarnessMode, useI18n } from "../../core";
import { logger, mcpService, nativeBridge } from "../../services";

interface PromptConsoleProps {
  isRunning: boolean;
  onExecute: (target: string, prompt: string, mode: HarnessMode) => void;
  onStop?: () => void;
  defaultTarget?: string;
}

export function PromptConsole({
  isRunning,
  onExecute,
  onStop,
  defaultTarget = "",
}: PromptConsoleProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<HarnessMode>("wish");
  const [target, setTarget] = useState(defaultTarget);
  const [prompt, setPrompt] = useState("");
  const [isEditingTarget, setIsEditingTarget] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setTarget(defaultTarget || "");
  }, [defaultTarget]);

  // Native Tauri file drop listener when running inside Tauri host
  useEffect(() => {
    if (!mcpService.isAvailable) return;
    let unlisten: (() => void) | undefined;
    let mounted = true;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!mounted) return;
        if (event.payload.type === "over") {
          setIsDragging(true);
        } else if (event.payload.type === "drop" && event.payload.paths.length > 0) {
          setIsDragging(false);
          const droppedPath = event.payload.paths[0];
          void (async () => {
            if (nativeBridge.isAvailable && !/^https?:\/\//i.test(droppedPath)) {
              const staged = await nativeBridge.stageSample({ sourcePath: droppedPath });
              if (staged.target_path) {
                setTarget(staged.target_path);
                logger.info(
                  "triage",
                  staged.staged
                    ? `外部样本已安全暂存: ${staged.target_path}`
                    : `目标路径已载入: ${staged.target_path}`
                );
                return;
              }
            }
            setTarget(droppedPath);
            logger.info("triage", `目标文件已拖入: ${droppedPath}`);
          })();
        } else {
          setIsDragging(false);
        }
      })
      .then((fn) => {
        if (mounted) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      mounted = false;
      unlisten?.();
    };
  }, []);

  const handleSubmit = (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!prompt.trim() || isRunning) return;
    onExecute(target.trim(), prompt.trim(), mode);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      handleSubmit();
    }
  };

  const processFile = async (file: File) => {
    try {
      const buffer = await file.arrayBuffer();
      const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      const sha256 = hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");

      const uint8 = new Uint8Array(buffer.slice(0, 4));
      let fileType = "Unknown Binary";
      if (uint8[0] === 0x4d && uint8[1] === 0x5a) {
        fileType = "PE";
      } else if (uint8[0] === 0x50 && uint8[1] === 0x4b) {
        fileType = "APK/ZIP";
      } else if (
        uint8[0] === 0x7f &&
        uint8[1] === 0x45 &&
        uint8[2] === 0x4c &&
        uint8[3] === 0x46
      ) {
        fileType = "ELF";
      }

      let effectivePath = file.name;
      if (nativeBridge.isAvailable) {
        const bytes = new Uint8Array(buffer);
        let binary = "";
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
          binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
        }
        const staged = await nativeBridge.stageSample({
          fileName: file.name,
          bytesBase64: btoa(binary),
        });
        if (staged.target_path) {
          effectivePath = staged.target_path;
        }
      }

      setTarget(effectivePath);
      logger.info(
        "triage",
        `Sample: ${effectivePath} (${(file.size / 1024).toFixed(1)} KB) · ${fileType}`,
        { sha256, sizeBytes: file.size, fileType }
      );
    } catch (err: unknown) {
      logger.error("triage", `Read error: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleFileChosen = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void processFile(file);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void processFile(file);
  };

  const quickChips = [
    {
      label: t.prompt.chipUpx,
      prompt: "Unpack and recover verification algorithm with python script",
    },
    {
      label: t.prompt.chipAntiDebug,
      prompt: "Bypass IsDebuggerPresent anti-debug branch and dump payload",
    },
    {
      label: t.prompt.chipNative,
      prompt: "Locate libsecurity.so exported symbols and recover encryption key",
    },
    {
      label: t.prompt.chipJwt,
      prompt: "Audit JWT auth token vulnerabilities and generate exploit",
    },
  ];

  return (
    <div
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className="w-full relative font-sans"
    >
      <input
        type="file"
        ref={fileInputRef}
        onChange={handleFileChosen}
        className="hidden"
      />

      <div
        className={`relative rounded-2xl bg-[#121215]/95 border transition-all duration-200 shadow-2xl backdrop-blur-xl p-2.5 sm:p-3 flex flex-col gap-2 ${
          isDragging
            ? "border-zinc-400 ring-2 ring-zinc-400/20 bg-zinc-900/95"
            : "border-zinc-800"
        }`}
      >
        {/* Zero-Layout-Shift Drag Overlay */}
        {isDragging && (
          <div className="absolute inset-0 rounded-2xl bg-zinc-950/90 backdrop-blur-md border-2 border-dashed border-zinc-400 z-30 flex flex-col items-center justify-center gap-2 pointer-events-none">
            <UploadCloud className="w-7 h-7 text-zinc-200 animate-bounce" />
            <span className="text-xs font-mono text-zinc-100">{t.prompt.dropHint}</span>
          </div>
        )}

        {/* Top Control Bar: Mode Capsule + Target Pill */}
        <div className="flex items-center justify-between gap-2 px-0.5 min-w-0">
          <div className="flex items-center p-0.5 rounded-lg bg-zinc-950/80 border border-zinc-900 shrink-0">
            <button
              type="button"
              onClick={() => setMode("wish")}
              title={t.prompt.wish}
              className={`flex items-center gap-1.5 px-2 sm:px-3 py-1 rounded-md text-xs font-mono transition cursor-pointer whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                mode === "wish"
                  ? "bg-zinc-800 text-zinc-100 shadow-sm"
                  : "text-zinc-500 hover:text-zinc-300"
              }`}
            >
              <Sparkles className="w-3 h-3 text-zinc-300 shrink-0" />
              <span className="hidden sm:inline">{t.prompt.wish}</span>
            </button>
            <button
              type="button"
              onClick={() => setMode("interactive")}
              title={t.prompt.interactive}
              className={`flex items-center gap-1.5 px-2 sm:px-3 py-1 rounded-md text-xs font-mono transition cursor-pointer whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400 ${
                mode === "interactive"
                  ? "bg-zinc-800 text-zinc-100 shadow-sm"
                  : "text-zinc-500 hover:text-zinc-300"
              }`}
            >
              <Terminal className="w-3 h-3 text-zinc-300 shrink-0" />
              <span className="hidden sm:inline">{t.prompt.interactive}</span>
            </button>
          </div>

          <div className="flex items-center gap-1 min-w-0">
            {isEditingTarget ? (
              <input
                type="text"
                autoFocus
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onBlur={() => setIsEditingTarget(false)}
                onKeyDown={(e) => e.key === "Enter" && setIsEditingTarget(false)}
                className="w-36 sm:w-52 px-2 py-0.5 rounded bg-zinc-950 border border-zinc-700 text-xs font-mono text-zinc-200 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
              />
            ) : (
              <div className="flex items-center gap-1 min-w-0">
                <button
                  type="button"
                  onClick={() => setIsEditingTarget(true)}
                  title={t.common.target}
                  className="flex items-center gap-1.5 px-2 sm:px-2.5 py-1 rounded-lg bg-zinc-900/80 hover:bg-zinc-800 border border-zinc-800/80 text-[11px] font-mono text-zinc-300 transition cursor-pointer min-w-0 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
                >
                  <Paperclip className="w-3 h-3 text-zinc-500 shrink-0" />
                  <span className="hidden sm:inline text-zinc-500 shrink-0">{t.common.target}:</span>
                  <span className="truncate max-w-[110px] sm:max-w-[200px]">
                    {target || "none"}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  title="Select sample file"
                  className="p-1.5 rounded-lg bg-zinc-900/80 hover:bg-zinc-800 border border-zinc-800/80 text-zinc-400 hover:text-zinc-200 transition cursor-pointer shrink-0 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
                >
                  <UploadCloud className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Input Area */}
        <div className="relative">
          <textarea
            ref={textareaRef}
            rows={2}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={
              mode === "wish" ? t.prompt.wishPlaceholder : t.prompt.interactivePlaceholder
            }
            className="w-full bg-transparent px-2 py-1 text-sm text-zinc-100 placeholder-zinc-600 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-500 rounded resize-none font-sans leading-relaxed"
          />
        </div>

        {/* Bottom Bar: Quick Chips + Run/Stop Action */}
        <div className="flex items-center justify-between gap-2 pt-1 border-t border-zinc-900/60 min-w-0">
          <div className="flex items-center gap-1.5 overflow-x-auto py-0.5 min-w-0">
            {quickChips.map((chip, idx) => (
              <button
                type="button"
                key={idx}
                onClick={() => setPrompt(chip.prompt)}
                className="px-2 py-1 rounded bg-zinc-900/60 hover:bg-zinc-800 border border-zinc-800/60 text-[11px] font-mono text-zinc-400 hover:text-zinc-200 transition whitespace-nowrap cursor-pointer shrink-0 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
              >
                {chip.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span className="text-[10px] font-mono text-zinc-600 hidden md:inline">
              Ctrl + Enter
            </span>
            {isRunning ? (
              <button
                type="button"
                onClick={onStop}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-950/80 hover:bg-rose-900 border border-rose-800/60 text-rose-200 text-xs font-mono transition cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-rose-400"
              >
                <Square className="w-3 h-3 fill-rose-200" />
                <span>{t.common.stop}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={handleSubmit}
                disabled={!prompt.trim()}
                className="flex items-center gap-1 px-3 sm:px-3.5 py-1.5 rounded-lg bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-medium transition disabled:bg-zinc-800 disabled:text-zinc-600 disabled:cursor-not-allowed cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-400"
              >
                <span>{t.common.run}</span>
                <ArrowUp className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
