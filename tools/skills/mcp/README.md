# MCP Servers

Model Context Protocol 服务器实现。

## 服务器列表

| 服务器 | 用途 | 安装说明 |
|---|---|---|
| GhidraMCP | Ghidra 反编译器 MCP 桥接 | [GhidraMCP/README.md](GhidraMCP/README.md) |
| JSHookLocal | 浏览器 JS Hook/自动化 | [JSHookLocal/README.md](JSHookLocal/README.md) |
| ReverseLabToolsMCP | 逆向实验室通用工具 | [ReverseLabToolsMCP/README.md](ReverseLabToolsMCP/README.md) |
| ExaPoolMCP | Exa 多账号 key 轮换搜索代理 | [ExaPoolMCP/README.md](ExaPoolMCP/README.md) |

## 架构定位与使用建议

仓库默认 `.mcp.json` 以自研 **`ReverseLabToolsMCP`（`reverse_lab_tools`）** 为唯一核心 MCP 服务器，无需依赖任何外部逆向 MCP 即可独立完成端到端逆向流程：

- **零依赖原生格式与差分**：`triage_apk`、`triage_elf`、`triage_macho`、`inspect_python_bundle`、`inspect_rust_binary`、`inspect_firmware_image`、`inspect_go_binary`、`analyze_electron_app`、`diff_static_summaries`，结果统一进入 `evidence_ledger` 并通过 `inspect_analysis_view` 分页切片。
- **跨会话反幻觉账本**：`case_state`、`case_attach_evidence`、`case_record_claim`、`case_export_report`，硬性要求已证实结论绑定 `evidence_id`。
- **工作流与设备编排**：样本入库/隔离、副本 patch、Procmon、IOC/YARA/Sigma、CTF autopilot、KB 路由、IDA/Ghidra 无头摘要、Android recipe 与 MuMu/Frida 自动化，所有路径严格收敛在工作区白名单内。
- **按 Profile 裁剪工具面**：可通过 `--profile core|ctf|ops|general|android|pe|android-full|all` 按任务缩减上下文开销（最高缩减 92%+）。
- **第三方扩展**：如需接入自定义分析工具，支持通过 Python `entry_points`（`reverselab.adapters` 与显式 opt-in 的 `reverselab.mcp_tools`）免 fork 扩展，详见 [docs/plugins-and-distribution.md](../../../docs/plugins-and-distribution.md)。

### 可选配套 MCP 服务器

| 场景 | 可选服务器 | 说明 |
|---|---|---|
| Ghidra GUI 交互式逐函数分析 | `GhidraMCP` | 与 `reverse_lab_tools` 的无头批处理摘要互补 |
| 浏览器端 JS Hook / 页面调试 | `JSHookLocal` | 用于 Web/前端混淆动态调试 |
| 联网多 Key 语义搜索 | `ExaPoolMCP` | 独立检索辅助，非逆向分析必需 |

> 约束：若宿主机同时接入多个能操作 Android 设备的外部服务，同一设备同一时间只允许一边执行 ADB/Frida 会话，避免冲突。
