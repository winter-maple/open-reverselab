# ReverseLab Desktop Harness — 开发者扩展指南 (DEV_GUIDE.md)

本文档面向逆向工程师与前端开发人员，说明如何调试、扩展及接入新工具。

---

## 1. 快速上手

### 1.1 前置要求
* Node.js >= 20，`pnpm` >= 9
* Rust >= 1.80 (MSVC 工具链)
* VS 2022 BuildTools (默认路径 `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`)

### 1.2 启动命令

```bash
# 进入桌面子工程
cd desktop

# 方式 A：纯前端 Web 快速调试 (浏览器访问 http://localhost:1420)
pnpm dev

# 方式 B：启动 Tauri 原生无边框桌面窗体 (自动加载 MSVC 编译环境)
pnpm dev:desktop

# 方式 C：生产构建验证
pnpm build
```

---

## 2. 如何接入新逆向工具或 MCP

所有逆向工具均按照 **契约优先 (Contract First)** 接入。MCP 工具通过 Tauri 桥
（`src-tauri/src/mcp.rs` → `mcp_call_tool` 命令）调用，前端只消费解析后的 JSON。

### 步骤 1：确认工具已在 MCP 服务端注册
```bash
cd tools/skills/mcp/ReverseLabToolsMCP
uv run python -c "import reverse_lab_tools_mcp as m; print([t.name for t in m.mcp._tool_manager.list_tools()][:5])"
```
服务端在 `reverse_lab_tools_mcp.py` 里以 `@mcp.tool()` 注册；新增工具后 README
的工具表由 `tests/test_kb_router.py` 的双向断言守着（不得引用未注册的名字）。

### 步骤 2：在 `src/engine/harnessGraph.ts` 注册状态节点
节点的证据**必须来自工具返回值**。外部 payload 一律按 `unknown` 收，再用文件里的
`obj()` / `arr()` / `str()` / `num()` 窄化读取——不要写 `any`，也不要假设平铺字段：

```typescript
const decompileNode = async (state: HarnessState): Promise<Partial<HarnessState>> => {
  const step = startStep("sub-ghidra", "Ghidra 反编译", "调用 ghidra_summary_call_focus...",
                         "kb/pe-reverse/techniques/03-static-analysis/01-struct-reconstruction.md", parentId);

  let evidence: Record<string, unknown> = {};
  let status: GraphStep["status"] = "done";
  let detail = "";
  try {
    const focus = obj(await mcpService.callTool("ghidra_summary_call_focus", { summary_path: "" }, 120));
    evidence = { items: arr(focus.items).slice(0, 10) };
    detail = `候选函数 ${arr(focus.items).length} 个`;
  } catch (err) {
    status = "failed";
    detail = `调用失败: ${String(err)}`;
  }

  const doneStep: GraphStep = { ...step, status, detail, evidence };
  emit(doneStep);
  return { steps: [...state.steps, doneStep] };
};

graph.addNode("decompile", decompileNode);
graph.addEdge("kbRouting", "decompile");
```

要点：
- **失败即 `failed`**：节点不得在工具报错时伪装成 `done`。
- **证据即事实**：`detail` 里的数字、路径、哈希都必须来自返回值；LLM 只做归纳。
- **flag 只能来自证据**：见 `harvestFlags()`——只在已采集数据里正则匹配，不生成。

### 步骤 3：新增 Tauri 命令（仅当需要服务端新能力时）
`src-tauri/src/mcp.rs` 已有通用 `call_tool`；只有当需要新的传输层语义
（如长驻订阅、资源读取）时才加命令，并在 `lib.rs` 的
`invoke_handler!` 里注册。命令一律在 `spawn_blocking` 中跑，避免阻塞 UI 线程。

### 步骤 4：验证
```bash
cd desktop && pnpm tsc --noEmit && pnpm build
cd src-tauri && cargo test && cargo test --lib -- --ignored mcp_live   # 真实握手 + 调用
```

---

## 3. 如何新增分析视图 (New View)

Harness 支持自由横向扩展视图（例如反汇编视图、十六进制查看器、YARA 匹配器）：

1. **注册视图标识**：在 `src/core/types.ts` 中的 `HarnessView` 联合类型中增加枚举，例如 `"canvas" | "console" | "diagnostics" | "hex"`.
2. **在 Sidebar 增加切换按钮**：在 `src/components/Sidebar.tsx` 的 Views 网格中添加按钮。
3. **在 App.tsx 挂载组件**：
```tsx
{viewMode === "hex" && <HexViewer currentTarget={currentSession?.target} />}
```
4. 组件直接调用 `useHarness()` 获取目标文件与日志，完全无需通过 Props 逐层透传。
