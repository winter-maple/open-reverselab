---
id: "pe-reverse/05-crypto-unpack/06-shellcode-static-analysis-and-api-hashing"
title: "零依赖 Shellcode 与 PIC 裸机器码静态分析（PEB 遍历 / WinAPI 哈希反查 / 解密桩）"
title_en: "Zero-Dependency Raw Shellcode & PIC Static Analysis (PEB Walk, WinAPI Hashing & Decoder Stubs)"
summary: >
  针对从内存转储、Minidump 或投递脚本中雕刻出的裸机器码（x86/x64/ARM64），零执行纯静态识别
  PEB/TEB 遍历（gs:[0x60]/fs:[0x30]）、GetPC（call $+5; pop / FPU fnstenv / jmp-call-pop）、
  直接系统调用（syscall / int 0x80 / svc #0）、WoW64 Heaven's Gate 与蛋猎手，并内置 ROR13
  （含 Metasploit/Cobalt Strike 组合哈希）、DJB2、CRC32 与 FNV-1a WinAPI 哈希反查表与 XOR/ADD
  解密桩自动解码，衔接混淆字符串、IOC 提取与 Case 证据账本。
summary_en: >
  Pure-static, zero-execution analysis of raw x86/x64/ARM64 shellcode and PIC payloads:
  detects PEB/TEB walks (`gs:[0x60]`/`fs:[0x30]`), GetPC stubs, direct syscalls,
  WoW64 Heaven's Gate, and egg-hunters; resolves embedded 32-bit WinAPI hashes across
  ROR13 (bare & Metasploit/Cobalt Strike composite), DJB2, CRC32, and FNV-1a; decodes
  XOR/ADD/SUB stub tails and extracts stack strings and embedded C2 configurations.
board: "pe-reverse"
category: "05-crypto-unpack"
signals:
  - "shellcode"
  - "pic"
  - "position independent code"
  - "peb walk"
  - "gs:[0x60]"
  - "fs:[0x30]"
  - "ror13"
  - "api hashing"
  - "winapi hash"
  - "djb2"
  - "getpc"
  - "decoder stub"
  - "heavens gate"
  - "egghunter"
  - "裸机器码"
  - "哈希反查"
keywords:
  - "raw shellcode static analysis"
  - "x64 PEB walk gs:[0x60] and x86 fs:[0x30]"
  - "Metasploit Stephen Fewer ROR13 WinAPI hash lookup"
  - "DJB2 CRC32 FNV-1a API hash resolution"
  - "XOR decoder stub automatic tail decoding"
mcp_tools:
  - "inspect_shellcode"
  - "extract_obfuscated_strings"
  - "carve_payloads_from_dump"
  - "inspect_analysis_view"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["shellcode", "PIC", "PEB-walk", "ROR13", "API-hashing", "decoder-stub", "static-analysis"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles: []
---
# 零依赖 Shellcode 与 PIC 裸机器码静态分析（PEB 遍历 / WinAPI 哈希反查 / 解密桩）

## 场景

从 Minidump（`open-reverselab carve`）、Reflective Loader、文档宏或 PowerShell Stager 中提取的最终载荷往往不是完整 PE 文件，而是无头、无导入表的位置无关机器码（Shellcode / PIC）。常规 `triage_pe` 或导入表查看器对裸机器码完全失效，必须依靠指令特征与哈希反查快速完成静态研判：

1. **架构与 PIC 原语识别**：识别 x64 `gs:[0x60]` / x86 `fs:[0x30]` PEB 遍历、`call $+5; pop` / FPU `fnstenv` / `jmp-call-pop` GetPC、`mov r10, rcx; mov eax, ssn; syscall` 直接系统调用、ARM64 `svc #0`、WoW64 Heaven's Gate 与蛋猎手。
2. **无导入表 WinAPI 哈希反查**：Cobalt Strike / Metasploit（Stephen Fewer `block_api.asm`）及自定义 Beacon 将目标 API 编码为 32 位立即数（`push imm32`、`mov r10d, imm32`、`cmp reg32, imm32` 或连续 4 字节哈希表）。内置 ROR13（含 `ror13(DLL_UTF16LE_UPPER) + ror13(API_ASCII)` 组合哈希）、DJB2、CRC32 与 FNV-1a 查表可直接还原无明文导入表的 `VirtualAlloc` / `LoadLibraryA` / `WinHttpSendRequest` 等调用。
3. **解密桩识别与尾部自动还原**：检测 `xor/add/sub byte [reg], imm8` 配合向后 `loop`/`jnz`/`jmp` 的自解密循环，自动用立即数密钥还原后续载荷并联动 `strings_extract` 提取栈字符串、C2 URL 与 JSON/KV 配置。

## 输入信号

| 信号 | 指向 |
|---|---|
| `.sc` / `.shellcode` / `.bin` 裸二进制或 `carve` 出的无 PE 头 `MEM_PRIVATE` RWX 缓冲区 | 需要使用 `inspect_shellcode` / `open-reverselab inspect --adapter shellcode` |
| 字节流中出现 `65 48 8B 04 25 60 00 00 00` 或 `64 A1 30 00 00 00` | x64 / x86 PEB 遍历定位 `kernel32.dll` / `ntdll.dll` 导出表 |
| `41 BA <imm32>`（`mov r10d, hash`）或 `68 <imm32>` 紧跟 `call rbp/eax` | Stephen Fewer ROR13 / DJB2 / CRC32 / FNV-1a 动态 WinAPI 哈希解析 |
| `80 30..37 <key>` 紧跟 `E2 <neg>` / `75 <neg>` | 单字节 XOR 解密桩，尾部数据可通过密钥直接静态解码 |

## 1. 零依赖一键静态分析（CLI 与 Python）

```bash
# 1) 零克隆 CLI 直接静态分析裸 Shellcode 并自动挂接 Case 证据账本
open-reverselab inspect samples/stage2.sc --case inc-sc --json

# 2) 无扩展名裸文件显式指定 shellcode 适配器并直出 IOC / YARA / STIX 2.1
open-reverselab inspect samples/rwx_dump.bin --adapter shellcode
open-reverselab ioc samples/stage2.sc --adapter shellcode --yara exports/stage2.yar --verify-yara --stix exports/stage2.stix.json

# 3) 叠加 FLOSS-lite 深度提取栈字符串与循环 XOR 配置
open-reverselab strings samples/stage2.sc --json
```

Python 侧直接调用零依赖引擎：

```python
from pathlib import Path
from reverselab_core.adapters.shellcode import compute_winapi_hash, inspect_shellcode

res = inspect_shellcode(Path("samples/stage2.sc"))
print("Arch:", res["arch"], "Confidence:", res["confidence"], "Risk:", res["risk_level"])
print("Techniques:", res["techniques"])
for hit in res["resolved_apis"]:
    print(f"  [{hit['algorithm']}] {hit['dll']}!{hit['api']} ({hit['hash_hex']}) @ {hit['offset_hex']}")
for stub in res["decoder_stubs"]:
    print(f"  [stub] {stub['operation']} key={stub['key']} loop={stub['loop_instruction']} @ {stub['offset_hex']}")
print("URLs:", res["urls"], "Stack strings:", res["stack_strings"])

# 离线核验单个 API 哈希值（如 Metasploit ROR13 组合哈希）
print("MSF VirtualAlloc:", hex(compute_winapi_hash("VirtualAlloc", "ror13_msf", dll="kernel32.dll")))
```

## 2. 工作流闭环

```text
Minidump / RWX 内存页 / Stager 载荷
  ├─ open-reverselab carve --xor --zlib（剥离外层容器或压缩）
  ├─ open-reverselab inspect <stage.sc> / MCP: inspect_shellcode
  │    ├─ PIC 原语：peb_walk_x64/x86, getpc_call_pop, direct_syscall_x64, heavens_gate
  │    ├─ WinAPI 哈希反查：ror13_msf / ror13 / djb2 / crc32 / fnv1a -> resolved_apis[]
  │    ├─ 解密桩识别：xor/add/sub decoder_stubs[] + 尾部自动静态解码
  │    └─ 栈字符串与 C2 URL/配置提取（FLOSS-lite 集成）
  ├─ open-reverselab ioc --adapter shellcode --yara --verify-yara --stix
  └─ case_attach_evidence → case_export_report(include_html=True, include_sarif=True)
```

## 3. 证据与验证闭环

**观察到的**：

- `evidence_id`（`ev_sc_*`）、推断架构（`arch`）、置信度（`confidence`）、熵值（`overall_entropy`）
- `technique_hits[]` 中每条 PIC 指令的精确文件偏移（`offset_hex`）与原始机器码字节（`bytes_hex`）
- `resolved_apis[]` 中每个命中哈希的算法（`ror13_msf`/`ror13`/`djb2`/`crc32`/`fnv1a`）、32 位十六进制值、指令上下文（如 `mov r10d, imm32`）与映射的 `dll!api`
- `decoder_stubs[]` 命中的运算类型、立即数密钥与循环边界，以及尾部静态解码得到的 `urls`/`recovered_configs`

**推断的**（需进一步验证）：

- 静态分析不仿真多态自解密、自定义随机哈希种子或运行时动态构建的密钥，此类覆盖缺口显式记录在 `unknowns[scope="shellcode_emulation"]`
- 单个孤立 32 位哈希常数偶发碰撞风险需结合上下文（同算法多 API 共现或伴随 PEB 遍历）确认

**验证标准**：

- 使用 `compute_winapi_hash(api, algorithm, dll=dll)` 对 `resolved_apis[]` 中任意条目重算 32 位哈希，应与 `offset_hex` 处小端 DWORD 字节完全一致
- 若存在 `decoder_stubs[]`，在 `loop_end_offset` 之后切片执行对应 `xor`/`add`/`sub` 变换应可独立复现提取的 URL 或第二阶段载荷

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| 裸机器码静态分析与哈希反查 | `inspect_shellcode` | 识别 PIC 原语、反查 WinAPI 哈希、解码 XOR/ADD 桩并记入 `evidence_ledger` |
| 分页查看解析明细 | `inspect_analysis_view` | 按 `resolved_apis` / `technique_hits` / `decoder_stubs` 分面切片查看 |
| 深度字符串与配置提取 | `extract_obfuscated_strings` | 对复杂混淆体补充循环 XOR/ROL/Base64 提取 |
| 从转储提取载荷 | `carve_payloads_from_dump` | 从 Minidump 或进程内存转储中雕刻嵌入载荷 |
| 证据固化与多格式报告 | `case_attach_evidence` / `case_export_report` | 绑定 `evidence_id` 并导出 Markdown / HTML / SARIF 2.1.0 报告 |
