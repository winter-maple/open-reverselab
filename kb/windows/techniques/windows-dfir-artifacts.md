---
id: "windows/techniques/windows-dfir-artifacts"
title: "Windows DFIR 二进制取证载体静态解析（Registry regf / EVTX / Prefetch MAM）"
title_en: "Zero-Dependency Windows DFIR Binary Artifact Parsing (Registry regf / EVTX / Prefetch MAM)"
summary: >
  零依赖纯静态解析 Windows 事件响应与主机取证三大核心二进制载体：注册表配置单元
  （regf 持久化键、UserAssist ROT13 解码与运行计数、BAM/DAM、MRU）、Windows 事件日志
  （.evtx 64 KiB 分块、BinXML 模板替换与 7045/4104/4688/1102 高危事件关联）以及 Windows
  Prefetch（原始 SCCA v17–v31 与 Windows 10/11 MAM XPRESS Huffman 纯 Python 解压）。
summary_en: >
  Zero-dependency pure-Python parsing for the three foundational Windows DFIR
  binary artifacts: Registry hives (`regf` persistence keys, ROT13-decoded
  `UserAssist`, `BAM`/`DAM`, `MRU`), Windows Event Logs (`.evtx` chunks, BinXML
  template substitution, and high-signal EventIDs 7045/4104/4688/1102), and
  Windows Prefetch (raw `SCCA` v17-v31 and Windows 10/11 `MAM` XPRESS Huffman).
board: "windows"
category: "windows"
signals:
  - "windows dfir"
  - "regf"
  - "registry hive"
  - "ntuser.dat"
  - "userassist"
  - "evtx"
  - "event log"
  - "binxml"
  - "7045"
  - "4104"
  - "4688"
  - "1102"
  - "prefetch"
  - "scca"
  - "mam xpress huffman"
  - "主机取证"
  - "注册表取证"
  - "事件日志"
  - "预读取"
keywords:
  - "Windows Registry regf hive parser"
  - "UserAssist ROT13 execution forensics"
  - "EVTX BinXML EventID 7045 4104 4688 1102"
  - "Windows 10 11 Prefetch MAM XPRESS Huffman MS-XCA"
  - "DFIR incident response timeline IOC correlation"
mcp_tools:
  - "inspect_windows_dfir"
  - "scan_sample_directory"
  - "re_autopilot_run"
  - "inspect_analysis_view"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["dfir", "windows", "regf", "registry", "evtx", "prefetch", "xpress-huffman", "forensics"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles:
  - "windows/techniques/persistence"
  - "windows/techniques/lnk-shortcut-delivery"
  - "windows/techniques/script-stager-deobfuscation"
---
# Windows DFIR 二进制取证载体静态解析（Registry regf / EVTX / Prefetch MAM）

## 场景

在 Windows 入侵事件响应（IR）与主机取证中，仅分析单一恶意 PE 往往无法还原完整攻击时间线；真正记录「谁持久化了」「谁执行过」「运行了什么命令」的是三类核心二进制载体：

1. **注册表配置单元（`regf`）**：`NTUSER.DAT`、`SOFTWARE`、`SYSTEM` 保存了 `Run`/`RunOnce`/`Services`/`IFEO`/`Winlogon` 持久化项，以及经 ROT13 编码的 `UserAssist`（含运行次数与末次执行时间）、`BAM`/`DAM` 与 `TypedPaths`/`RunMRU` 执行证据。
2. **Windows 事件日志（`.evtx`）**：以 `ElfFile\x00` 文件头 + 64 KiB `ElfChnk\x00` 分块 + BinXML 模板/替换数组存储，关键事件包括 `7045`/`4697`（服务安装）、`4104`（PowerShell 脚本块）、`4688`/Sysmon `1`（进程创建）与 `1102`/`104`（清日志）。
3. **Windows Prefetch（`.pf`）**：记录可执行文件名、Prefetch 哈希、运行次数、最多 8 个末次运行时间及加载的 DLL/脚本路径；Windows 10/11 默认采用 `MAM\x04` 头部封装 `[MS-XCA]` XPRESS Huffman 压缩流。

## 输入信号

| 信号 / 文件魔数 | 载体类型 | 重点提取字段 |
|---|---|---|
| `72 65 67 66`（`regf`） | 注册表配置单元 | `dirty_hive` 序列号检查、`persistence_entries`、`UserAssist` ROT13 解码与 `BAM`/`DAM` |
| `45 6C 66 46 69 6C 65 00`（`ElfFile\x00`） | `.evtx` 事件日志 | `event_id_counts`、`suspicious_events`（7045/4104/4688/1102/Sysmon）、命令与 URL/LOLBin |
| `4D 41 4D 04`（`MAM\x04`）或偏移 `+4` 为 `SCCA` | `.pf` Prefetch 文件 | 纯 Python XPRESS Huffman 解压、`executable_name`、`run_count`、`last_run_times`、`suspicious_paths` |

## 1. 零依赖一键取证解析（CLI 与 Python）

```bash
# 1) 分别解析注册表 Hive、事件日志与 Win10/11 MAM 压缩 Prefetch
open-reverselab inspect samples/NTUSER.hiv --json
open-reverselab inspect samples/Security_and_System.evtx --json
open-reverselab inspect samples/POWERSHELL.EXE-A1B2C3D4.pf --json

# 2) 目录级批量关联（与 LNK / 脚本 / PE 一并关联共享 C2 与可执行路径）
open-reverselab scan samples/ir_triage_dir/ --report reports/ir_campaign.md --case ir-01

# 3) 导出单文件离线交互式 HTML 调查报告
open-reverselab case ir-01 --report-html reports/ir-01.html
```

Python 侧直接调用零依赖取证引擎：

```python
from pathlib import Path
from reverselab_core.adapters.win_dfir import inspect_windows_dfir

for p in ("samples/NTUSER.hiv", "samples/System.evtx", "samples/STAGE.pf"):
    res = inspect_windows_dfir(Path(p))
    print(res["artifact_type"], "risk=", res["risk_level"], "lolbins=", res["lolbins"])
    if res["persistence_entries"]:
        print("  persistence:", res["persistence_entries"][:5])
    if res["execution_artifacts"]:
        print("  execution:", res["execution_artifacts"][:5])
    if res["suspicious_events"]:
        print("  events:", [(e["event_id"], e["category"]) for e in res["suspicious_events"][:5]])
```

## 2. 工作流闭环（多源主机时间线交叉印证）

```text
  Registry (regf) ── Run / Services / IFEO + UserAssist (ROT13) + BAM
        │                                                       │
        ▼ (持久化键名 & 落地路径)                               ▼ (执行时间戳 & 计数)
  EVTX (.evtx)   ── 7045 Service / 4104 ScriptBlock / 4688 Proc / 1102 LogClear
        │                                                       │
        ▼ (命令行 & URL/LOLBin)                                 ▼ (关联二进制/DLL)
  Prefetch (.pf) ── MAM\x04 XPRESS Huffman → exe_name + run_count + suspicious_paths
        │
        └─► case_attach_evidence → case_export_report(include_html=True)
```

## 3. 证据与验证闭环

**观察到的**：

- `regf` 基础头序列号（`sequence1`/`sequence2`/`dirty_hive`）、持久化键值（`key_path`、`value_name`、`value_data`、`last_written`）及 `UserAssist` ROT13 原文与还原路径
- `.evtx` 解析出的 `chunks_parsed`、`total_records`、`event_id_counts` 与高危记录的 `record_id`、`timestamp`、`event_data`
- `.pf` 经 `[MS-XCA]` XPRESS Huffman 解压后的 `version`、`executable_name`、`prefetch_hash`、`run_count`、`last_run_times` 与 `suspicious_paths`

**推断的**（需进一步验证）：

- 若 `regf` 的 `dirty_hive=True`（触发 `regf_dirty` 未知项），说明存在未落盘事务，需结合 `.LOG1`/`.LOG2` 事务日志重放以防遗漏最新改动
- Prefetch 仅记录程序启动后前约 10 秒访问的文件列表，无法单独证明恶意载荷执行成功，需与 EVTX 4688/4104 或内存转储（`minidump`）交叉验证

**验证标准**：

- `UserAssist` 的 `encoded_name` 执行标准 ROT13 逆变换应与 `decoded_target` 逐字符一致，且 `last_run` 时间戳与同主机 `.pf` 的 `last_run_times` 落在一致时间窗口内
- `MAM\x04` 压缩 Prefetch 经 `decompress_xpress_huff()` 解压后偏移 `+4..+8` 必须为 `SCCA` 且 `decompressed_size` 等于文件头声明长度

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| 单载体二进制取证解析 | `inspect_windows_dfir` | 零依赖解析 `regf` / `.evtx` / `.pf`（含 `MAM\x04` 解压）并记入 `evidence_ledger` |
| 多载体目录批量关联 | `scan_sample_directory` | 同时扫描 DFIR 载体与 LNK/脚本/PE 样本，输出共享 IOC 与关联矩阵 |
| 自治闭环编排 | `re_autopilot_run` | 自动识别 DFIR 魔数、路由 Windows KB 并落盘 Case 证据账本 |
| 分页查看取证条目 | `inspect_analysis_view` | 按 `persistence_entries` / `execution_artifacts` / `suspicious_events` / `prefetch` 分面浏览 |
| 证据固化与离线 HTML 报告 | `case_attach_evidence` / `case_export_report` | 绑定已登记 `evidence_id` 并同步导出 Markdown 与单文件离线 HTML 报告 |
