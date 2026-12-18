---
id: "general/applications/01-electron-asar-ipc"
title: "Electron ASAR 解包与跨进程 IPC 边界逆向"
title_en: "Electron ASAR Unpacking and Inter-Process IPC Boundary Reverse Engineering"
summary: >
  解构 Electron 桌面应用 ASAR 归档结构，静态审计 BrowserWindow 安全策略缺陷、preload 桥接暴露与 ipcMain/ipcRenderer 通信映射。
summary_en: >
  Dissect Electron application ASAR archive format, statically audit BrowserWindow security flags, contextBridge exposures, and ipcMain/ipcRenderer cross-process communication channels.
board: "general"
category: "applications"
signals:
  - "electron"
  - "asar"
  - "app.asar"
  - "ipcMain"
  - "ipcRenderer"
  - "contextBridge"
  - "nodeIntegration"
  - "contextIsolation"
  - "preload"
  - "electron audit"
  - "electron reverse"
mcp_tools:
  - "analyze_electron_app"
  - "inspect_analysis_view"
  - "workspace_read_text"
  - "wasm_info"
keywords:
  - "Electron"
  - "ASAR"
  - "IPC"
  - "contextBridge"
  - "nodeIntegration"
  - "contextIsolation"
  - "reverse engineering"
  - "Chromium"
difficulty: "intermediate"
tags:
  - "electron"
  - "javascript"
  - "application-analysis"
  - "ipc"
language: "zh-CN"
last_updated: "2026-10-13"
related_articles: []
---

# Electron ASAR 解包与跨进程 IPC 边界逆向

大多数现代桌面应用（如 VS Code、Slack、Discord、Notion、各类游戏启动器）均使用 Electron 构建。
Electron 应用的核心逻辑通常被打包在 `resources/app.asar` 文件中。ASAR 是一个未压缩但带有 Chromium Pickle 树状索引的归档格式。
逆向 Electron 应用的核心关注点在于**跨进程边界安全**：
1. **主进程 (Main Process)**：拥有完整的 Node.js 原生 API 与 OS 调用权限。
2. **渲染进程 (Renderer Process)**：运行在 Chromium 浏览器沙箱中，理应被隔离。
3. **预加载脚本 (Preload Script) 与 IPC 桥梁**：如果主进程通过 `ipcMain.handle` 暴露出高危功能（如文件读写、命令执行），且渲染进程未开启 `contextIsolation` 或开启了 `nodeIntegration`，恶意 Web 内容或 XSS 即可直接穿透沙箱实现 RCE。

---

## 1. 分析链与排查工作流

Electron 架构与安全审计分析链分为 4 个关键步骤：

```mermaid
flowchart TD
    A[app.asar 或 应用解包目录] --> B[阶段 1: ASAR 树状解包与入口提取]
    B -->|package.json| C[确定 main 脚本、依赖项与版本]
    B -->|扫描 JS/HTML| D[阶段 2: BrowserWindow WebPreferences 审计]
    D --> E{高危配置检查}
    E -->|nodeIntegration: true| E1[CRITICAL: 渲染层 Node 原生可用]
    E -->|contextIsolation: false| E2[CRITICAL: 原型污染穿透防护]
    E -->|webSecurity: false| E3[HIGH: 跨源限制绕过]
    B --> F[阶段 3: 提取 contextBridge 与 IPC 通道]
    F --> G[阶段 4: 绘制 IPC Main <--> Renderer 通信拓扑]
```

### 1.1 ASAR 文件格式解析
ASAR 文件的开头为 Chromium Pickle 格式头：
- 前 4 字节：Pickle 长度标头（固定为 `4`）。
- 第 4~7 字节：包含整个 Header 的 Payload 长度。
- 第 8~11 字节：Header Pickle 长度。
- 第 12~15 字节：JSON 描述符长度。
- 第 16 字节开始：UTF-8 编码的目录树 JSON 描述符。每个文件记录包含 `size` 和相对数据区的 `offset`。

通过纯 Python 即可直接解析并按需提取内部 JS 代码，无需依赖 Node.js `@electron/asar`。

### 1.2 高危 WebPreferences 配置审计
在逆向代码中定位 `new BrowserWindow({ webPreferences: { ... } })`，重点审计以下开关：
- `nodeIntegration: true`：允许网页中直接调用 `require('child_process')`。
- `contextIsolation: false`：关闭上下文隔离，网页脚本可直接改写 preload 上下文对象。
- `sandbox: false`：显式关闭 Chromium 原生渲染器沙箱。
- `webSecurity: false`：关闭同源策略检查。

### 1.3 跨进程 IPC 映射梳理
- **主进程接收点**：搜索 `ipcMain.on(...)`, `ipcMain.handle(...)`, `ipcMain.once(...)`。
- **渲染进程发送点**：搜索 `ipcRenderer.send(...)`, `ipcRenderer.invoke(...)`。
- **API 暴露点**：搜索 `contextBridge.exposeInMainWorld('apiName', { ... })`。

---

## 2. 判定标准与证据链

| 审计项目 | 危险判定依据 | 严重度评级 |
| :--- | :--- | :--- |
| **Node.js 集成漏洞** | `webPreferences.nodeIntegration == true` 且未开启防护 | **HIGH**：XSS 可直接升格为 RCE |
| **上下文隔离缺失** | `webPreferences.contextIsolation == false` | **HIGH**：无法防护 DOM 原型链污染穿透 |
| **孤立 IPC 接口** | 主进程注册了 `ipcMain.handle("sensitive-action")`，但在官方前端中未见调用 | **INFO**：疑似隐藏/调试残留接口 |
| **外部命令执行** | 主进程 IPC 处理体内包含 `child_process.exec` 或 `shell.openExternal` 且参数来自渲染层 | **HIGH**：命令注入风险点 |

---

## 3. 独立扫描脚本使用

使用本仓库内置的 `scripts/electron/inspect_electron.py`：

```bash
# 直接分析 ASAR 归档并导出文件
python scripts/electron/inspect_electron.py resources/app.asar --extract-to exports/unpacked_app

# 仅输出 JSON 报告
python scripts/electron/inspect_electron.py resources/app.asar --json
```

---

## 4. MCP 工具映射

| 逆向步骤 | 推荐 MCP 工具 | 输入参数 | 产出与下游接线 |
| :--- | :--- | :--- | :--- |
| **一键 Electron 应用分析** | `analyze_electron_app` | `path: "samples/app.asar", extract_to: ""` | 产出 package 元数据、安全项清单、IPC 通道图及 `evidence_id` |
| **分页查看 IPC 通道映射** | `inspect_analysis_view` | `source_ref: "ev_...", facet: "ipc_channels", limit: 20` | 按通道分页阅读主进程与渲染进程调用点 |
| **查看特定 JS 源代码** | `workspace_read_text` | `path: "exports/unpacked_app/main.js", max_chars: 8000` | 对重点 IPC 处理器逻辑进行源码研判 |
| **内嵌 WASM 模块剖析** | `wasm_info` | `path: "exports/unpacked_app/core.wasm"` | 提取 Electron/渲染层携带的 `.wasm` 节区、导入导出表与关键函数 |
