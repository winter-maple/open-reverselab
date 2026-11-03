# MCP Servers

Model Context Protocol 服务器实现。

## 服务器列表

| 服务器 | 用途 | 安装说明 |
|---|---|---|
| GhidraMCP | Ghidra 反编译器 MCP 桥接 | [GhidraMCP/README.md](GhidraMCP/README.md) |
| JSHookLocal | 浏览器 JS Hook/自动化 | [JSHookLocal/README.md](JSHookLocal/README.md) |
| ReverseLabToolsMCP | 逆向实验室通用工具 | [ReverseLabToolsMCP/README.md](ReverseLabToolsMCP/README.md) |
| ExaPoolMCP | Exa 多账号 key 轮换搜索代理 | [ExaPoolMCP/README.md](ExaPoolMCP/README.md) |

## 服务器分工：`rea` vs `reverse_lab_tools`

本机同时挂载通用逆向 MCP `rea` 和仓库自建 `reverse_lab_tools`。两者在 Android ADB、
Frida、PE 初筛、Ghidra/rizin、Electron 上有能力重叠，但定位不同：

- **`reverse_lab_tools`** —— 实验台工作流层。样本生命周期、副本 patch、Procmon、
  IOC/YARA/Sigma、CTF autopilot、KB 路由、Android recipe。仓库源码，路径限制在项目根目录内。
- **`rea`** —— 通用分析引擎。跨格式深挖、xref/调用图、跨版本对比、证据包导出。
  宿主机级依赖，不在本仓库 `.mcp.json` 中。

### 重叠面与默认归属

| 能力 | 重叠工具 | 默认归属 | 理由 |
|---|---|---|---|
| Android ADB | `android_*` / `*_adb_*` | `reverse_lab_tools` | MuMu 端点、recipe、基线流程都在本仓库 |
| Frida | 会话管理 vs 模板库 | 部署/模板用 `reverse_lab_tools`，脚本会话用 `rea` | 前者管 frida-server 与模板，后者管会话生命周期 |
| PE/ELF/Mach-O 初筛 | `triage_pe`/`die_scan` vs `inspect_pe_*` | `reverse_lab_tools` | 产出落在项目工作区，可复现 |
| Ghidra/rizin | headless 摘要 vs 会话反编译 | 批处理用 `reverse_lab_tools`，交互深挖用 `rea` | JSON 摘要 vs 持久会话 |
| Electron | `analyze_electron_app` vs `inspect_electron_*` | 静态架构/IPC 用 `reverse_lab_tools`，运行时页面用 `rea` | 静态 vs 运行时 |
| Go 二进制 | `inspect_go_binary`（同名） | `reverse_lab_tools` | 结果写入项目工作区 |

### 选型规则

1. 深挖单个二进制、追踪 xref/调用图、跨版本对比 → `rea`。
2. 样本入库/哈希/隔离、patch、Procmon、IOC/YARA/Sigma、CTF、Android recipe → `reverse_lab_tools`。
3. Ghidra：需要逐函数交互与命名 → `rea`；需要可重复批处理与 JSON 摘要 →
   `ghidra_headless_analyze` + `ghidra_summary_*`。
4. **同一设备/目标同一时间只允许一边驱动**：不要同时让两个服务器执行 ADB 命令或建立
   Frida 会话；切换前先结束现有会话。
5. 同名工具（如 `inspect_go_binary`）默认用 `reverse_lab_tools` 版本。
6. `rea` 缺失时不阻塞流程，用 `reverse_lab_tools` 独立完成；仓库默认 `.mcp.json`
   只启用后者。
