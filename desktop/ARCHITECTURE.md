# ReverseLab Desktop Harness — 架构规范说明书 (ARCHITECTURE.md)

本文档定义 `open-reverseLab` 桌面 Harness（AI 逆向工程自动化工作台）的分层解耦架构、数据流转契约与扩展机制。

---

## 1. 架构设计哲学

1. **分层解耦 (Loose Coupling)**：核心状态机与业务逻辑不依赖 React 或 DOM，引擎具备独立在 Node/CLI/Tauri 环境运行的无头 (Headless) 能力。
2. **单一数据源 (Single Source of Truth)**：UI 组件通过 `HarnessContext` 消费与分发状态，禁止跨层 Prop Drilling。
3. **事件驱动 (Event-Driven State)**：工具执行、日志产生、证据捕获均通过强类型的 Event Bus 与 Logger Service 异步派发。
4. **即插即用视图 (Swappable Views)**：拓扑画布 (Graph)、终端日志 (Logs)、全域诊断 (Diagnostics) 作为同级等价视图，随时可横向拓展（如 Disassembly、Hex View）。

---

## 2. 系统拓扑分层

```mermaid
graph TD
    subgraph UI ["表现与交互层 (Presentation Layer)"]
        TB[TitleBar 窗口控制]
        SB[Sidebar 会话与视图]
        PC[PromptConsole 大输入框 / 模式胶囊]
        CG[CanvasGraph 拓扑画板]
        LC[LogConsole 终端日志]
        DP[DiagnosticsPanel 诊断中心]
    end

    subgraph State ["应用状态层 (Application State)"]
        CTX[HarnessContext / useHarness Hook]
    end

    subgraph Services ["业务服务层 (Services Layer)"]
        LOG[LoggerService 发布订阅日志]
        DIAG[DiagnosticService 工具链探针]
    end

    subgraph Engine ["核心引擎层 (Core Engine)"]
        LG[LangGraph.js StateGraph 状态机]
        Triage[Triage 目标初筛 / 容器发现]
        KBRouting[KB 攻击网拓扑路由]
        Planner[AI 任务规划 / 领域回退]
        SubAgents[并行子 Agent 分支]
        Loot[战利品结算 / 脚本执行]
    end

    subgraph Host ["基础设施与工具链 (Infrastructure / Host)"]
        TAURI[Tauri v2 / mcp.rs JSON-RPC stdio]
        NATIVE[native.rs 原生执行桥]
        PY[Python: triage_target.py / 验证脚本]
        MCP[reverse_lab_tools MCP（115 工具）]
        TOOLS[Ghidra / Frida / x64dbg / Python]
        KB[kb/ 204 篇攻击网与技术规范]
    end

    PC -->|executeHarness| CTX
    CTX -->|invoke| LG
    LG --> Triage --> KBRouting --> Planner --> SubAgents --> Loot
    SubAgents -->|invoke mcp_call_tool| TAURI
    Triage -->|hash_file / http_probe| TAURI
    Triage -->|triage_target| NATIVE
    KBRouting -->|kb_router / kb_read_file| TAURI
    SubAgents -->|run_python_code / save_analysis_report| NATIVE
    NATIVE --> PY
    TAURI -->|stdin/stdout| MCP
    MCP --> TOOLS
    MCP --> KB
    LG -->|Node Event / StageDiagnostic| CTX
    LG -->|Structured Log| LOG
    DIAG -->|python_re_tool_status / toolbox_list| TAURI
    DIAG -->|Health Check| MCP
    CTX -->|Steps / State| CG
    CTX -->|Pipeline Diagnostics| DP
    LOG -->|Live Stream| LC
    DIAG -->|Status| DP
```

---

## 3. 四层解耦契约

### 3.1 领域契约层 (`src/core/contracts/`)
* 按领域拆分为 `graph.ts`、`logs.ts`、`diagnostics.ts`、`session.ts`、`view.ts`、`pipeline.ts`，由 `src/core/index.ts` 统一导出。
* 存放不可变接口定义：`GraphStep`、`LogEntry`、`DiagnosticItem`、`SessionItem`、`Deliverables`、`StageDiagnostic`、`HarnessPlan`、`TriageResult`。
* **绝对规则**：禁止引入任何 UI 库（React, Lucide, Tailwind）或外部框架。

### 3.2 业务服务层 (`src/services/`)
* **`loggerService.ts`**：
  * 基于发布-订阅模式（Pub/Sub）的环形缓冲区日志管理。
  * 提供 `info`、`tool`、`evidence`、`warn`、`error` 五大结构化日志通道。
  * 工具调用强制记录 `command` 与 `durationMs`。
* **`diagnosticService.ts`**：
  * 纯业务探针，负责检测 Python、Ghidra、Frida、x64dbg、DiE 及 reverse_lab_tools MCP 服务的连通性。
* **`nativeBridge.ts`**：
  * 封装 `native.rs` 的四个宿主命令：`triage_target`、`run_python_code`、`read_kb_doc`、`save_analysis_report`。
  * 纯浏览器模式下明确返回不可用错误，不伪造结果。

### 3.3 核心引擎层 (`src/engine/`)
* **`harnessGraph.ts`**：
  * 基于 `@langchain/langgraph` 的无头状态机。
  * 通过纯函数形式的 `EventCallback` 发送节点跃迁事件，彻底与 React 渲染解耦。
  * 每个阶段发出 `StageDiagnostic`（耗时、指标、证据、失败原因），由诊断面板消费。
* **`planner.ts`**：
  * LLM 规划器：要求模型输出严格 JSON 计划，按板块白名单校验工具名；失败时回退到确定性的领域计划。
  * 计划中的 Python 验证脚本由 `run_python_code` 真实执行，执行结果进入交付物。

### 3.4 状态与视图层 (`src/state/` & `src/views/`)
* **`state/harness/HarnessContext.tsx`**：
  * 汇总 Sessions、Logs、Steps、Diagnostics、Running State。
  * 提供极简 Action API：`executeHarness()`、`runDiagnostics()`、`clearLogs()`、`setViewMode()`。
* **视图组件**：
  * `CanvasGraph`：纯粹渲染 React Flow 节点树。
  * `LogConsole`：纯粹渲染高频虚拟终端日志与搜索过滤。
  * `DiagnosticsPanel`：纯粹展示环境体检与初筛报告。

---

## 4. 模式切换机制 (Mode Capsule)

Harness 提供一体化双模式无缝切换：
1. **许愿闭环模式 (Wish Mode)**：
   * 面向端到端目标全自主达成。
   * 自动规划：初筛（含容器目录发现）-> 攻击网查表 -> AI 任务规划 -> 并行工具调度 -> 战利品脚本生成与真实执行。
2. **交互诊断模式 (Interactive Mode)**：
   * 面向专家级逐步研判。
   * 支持指令逐步下发、实时日志审查与中间断点干预。
