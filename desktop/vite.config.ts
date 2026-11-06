import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
// @ts-expect-error type error without @types/node package
import process from "node:process";
const host = process.env.TAURI_DEV_HOST;

// https://vite.dev/config/
export default defineConfig(() => ({
  plugins: [react(), tailwindcss()],

  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "vendor-react", test: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/, priority: 30 },
            { name: "vendor-flow", test: /[\\/]node_modules[\\/]@xyflow[\\/]/, priority: 25 },
            { name: "vendor-zod", test: /[\\/]node_modules[\\/]zod[\\/]/, priority: 25 },
            { name: "vendor-langsmith", test: /[\\/]node_modules[\\/](?:langsmith|js-tiktoken|mustache|uuid|p-queue|p-retry)[\\/]/, priority: 22 },
            { name: "vendor-langchain-core", test: /[\\/]node_modules[\\/]@langchain[\\/]core[\\/]/, priority: 20 },
            { name: "vendor-langgraph", test: /[\\/]node_modules[\\/]@langchain[\\/]langgraph/, priority: 10 },
            { name: "vendor-markdown", test: /[\\/]node_modules[\\/](?:react-markdown|remark-|micromark|mdast-|unist-|vfile|hast-|devlop|property-information|comma-separated-tokens|space-separated-tokens)[\\/]/, priority: 18 },
            { name: "vendor-icons", test: /[\\/]node_modules[\\/]lucide-react[\\/]/, priority: 15 },
          ],
        },
      },
    },
  },
  // Vite options tailored for Tauri development and only applied in `tauri dev` or `tauri build`
  //
  // 1. prevent Vite from obscuring rust errors
  clearScreen: false,
  // 2. tauri expects a fixed port, fail if that port is not available
  server: {
    port: 1420,
    strictPort: true,
    host: host || "127.0.0.1",
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    proxy: {
      "/api/llm": {
        target: "https://tokenrhythm.studio",
        changeOrigin: true,
        secure: false,
        rewrite: (path) => path.replace(/^\/api\/llm/, ""),
        configure: (proxy) => {
          proxy.on("proxyReq", (proxyReq) => {
            // Strip origin and referer headers to prevent TokenRhythm CSRF_INVALID rejection
            proxyReq.removeHeader("origin");
            proxyReq.removeHeader("referer");
          });
        },
      },
    },
    watch: {
      // 3. tell Vite to ignore watching `src-tauri`
      ignored: ["**/src-tauri/**"],
    },
  },
}));
