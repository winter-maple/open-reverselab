# Static Analysis Backends (IDA-first + Ghidra Fallback)

ReverseLab 支持 **IDA Pro (`idat`/`ida`)** 与 **Ghidra (`analyzeHeadless`)** 两种无头静态分析后端，
导出同构的 JSON 摘要契约（`reverselab-ida-summary-v1` / `reverselab-ghidra-summary-v2`），供下游
`ghidra_summary_*`、`extract_iocs_from_summary`、`make_yara_stub`、`make_sigma_stub`、
`triage_to_notes` 与 `sample_full_workup` 无缝复用。

## 选择策略

- `static_backend_status()`：只读发现本地 IDA 与 Ghidra 可执行文件，不启动任何进程。
- `static_headless_analyze(path, backend="")`：
  - 默认 `backend=""` 读取环境变量 `REVERSELAB_STATIC_BACKEND`（默认 `auto`）。
  - `auto` 按 `["ida", "ghidra"]` 顺序执行：优先调用 IDA；若未安装或执行失败，自动记录失败证据到 `attempts` 并显式回落至 Ghidra（`fallback_used=True`）。
  - 可传 `backend="ida"` 或 `backend="ghidra"` 强制指定单后端。
- `ida_headless_analyze` / `ghidra_headless_analyze`：直接调用指定后端。

## 环境变量（均可选，不写入仓库）

| 变量 | 说明 |
|---|---|
| `REVERSELAB_STATIC_BACKEND` | 默认路由策略：`auto`（默认）/ `ida` / `ghidra` |
| `REVERSELAB_IDA_EXE` | 显式指定 `idat` / `idat64` / `ida` 绝对路径（优先级最高，无效时不静默回落其他安装） |
| `IDA_HOME` | IDA 安装目录（按 `idat` 优先查找） |

## 摘要防串写与隔离保证

- **IDA 每次独立数据库**：样本复制到 `projects/windows/ida-headless/<name>-<run_id>/input/`，不污染原始样本目录；导出至私有目录验证 `run_id` 与目标 `SHA-256` 后再原子发布到 `exports/windows/ida/`。
- **Ghidra 摘要校验**：`ReverseLabExportSummary.java` 接收 `run_id` 与 `target_sha256`，导出前校验 `currentProgram.getExecutableSHA256()`，写入 `analysis_complete`，先写 `.tmp` 再 `ATOMIC_MOVE`；`ghidra_headless_analyze` 再次核对 `run_id` 与 `target_sha256`。
- **统一消费**：`paths.resolve_summary()` 同时认可 `exports/windows/ghidra/` 与 `exports/windows/ida/`，拒绝目录穿越。

## 可选原生格式适配器

除 PE/ELF/Mach-O 静态后端外，仓库提供以下可选格式适配器（缺工具时返回结构化 `missing_engine` 信封）：

- **`.NET`**：`dotnet_metadata`（零依赖 PE/CLI `BSJB` 解析）、`dotnet_list_types`、`dotnet_decompile_type`（`ilspycmd` / `ILSPYCMD_COMMAND`）
- **`PCAP`**：`pcap_summary`、`pcap_extract_http`（`tshark` / `capinfos` / `TSHARK_COMMAND` / `CAPINFOS_COMMAND`）
- **`WASM`**：`wasm_info`（`wasm-objdump` / `wasm2wat` / `WASM_OBJDUMP` / `WASM2WAT`）

可用 `python scripts/misc/verify_engines.py` 一键查看全部后端与可选引擎可用状态。
