# General AI Usage

跨平台通用安全/逆向分析的 AI 工作约定。

## 板块定位

此板块处理不限于单一平台的通用技术问题。当目标涉及以下领域时，路由到此板块：

| 领域 | 典型信号 |
|------|---------|
| 密码学 | AES/DES/RSA/ECC 算法识别、自定义加密还原、侧信道 |
| 协议分析 | 未知协议逆向、抓包分析、状态机推断 |
| 固件/IoT | binwalk 解包、UBoot/SPL 分析、文件系统提取 |
| 硬件安全 | JTAG/SWD 调试、SPI Flash 读取、UART 日志 |
| 无线电 | BLE 抓包、ZigBee 分析、LoRa 信号解码 |
| 方法论 | 逆向效率优化、命名约定、笔记组织 |
| AI 安全 | Prompt injection、模型越狱、RAG 投毒 |

## MCP 工具

> **Profile 归属**：推荐 `general` profile（47 个工具，覆盖跨平台 IDA/Ghidra 静态后端、`.NET`/`PCAP`/`WASM`/Go/Electron 适配器、密码学求解与二进制补丁）；`python_re_tool_*`、工作区写删与样本库运维归属 `ops` profile（30 个工具），装库或运维时可切 `ops` 或 `all`。

通用板块使用以下 MCP 工具：

| MCP 工具 | 用途 |
|---------|------|
| `kb_router` | 按信号搜索通用知识库（board="general"） |
| `kb_read_file` | 读取通用技术文件 |
| `kb_catalog` | 查看通用知识库目录 |
| `die_scan` / `rizin_*` / `inspect_go_binary` / `analyze_electron_app` | 跨架构/跨语言二进制初筛与解包检查 |
| `static_backend_status` / `static_headless_analyze` / `ida_headless_analyze` / `ghidra_headless_analyze` | IDA-first + Ghidra fallback 多架构无头反编译与同构摘要 |
| `dotnet_metadata` / `dotnet_list_types` / `dotnet_decompile_type` | `.NET` 托管程序集零依赖元数据解析与 `ilspycmd` 反编译 |
| `pcap_summary` / `pcap_extract_http` | PCAP/PCAPNG 协议层次统计与 HTTP 流量提取（`tshark`/`capinfos`） |
| `wasm_info` | WebAssembly 模块节区/导入导出解析与 WAT 预览（`wasm-objdump`/`wasm2wat`） |
| `solve_crypto_from_evidence` / `make_crypto_replay_scaffold` | 密码学证据自动求解与复现脚手架 |
| `python_re_tool_install` | 安装 Python 逆向库（angr/z3/pycryptodome；归属 `ops` / `all` profile） |
| `hash_file` | 文件哈希计算 |

## 分析流程

1. **识别领域** — 根据目标特征选择对应知识库分类
2. **查知识库** — 调用 MCP `kb_router(query="信号", board="general")` 查找技术文件
3. **阅读技术文件** — `kb_read_file` 读取，关注攻击链和 MCP 工具映射
4. **工具选择** — 按技术文件的工具映射表选择 MCP 工具
5. **证据落盘** — 输出 → `exports/general/`，笔记 → `notes/general/`
