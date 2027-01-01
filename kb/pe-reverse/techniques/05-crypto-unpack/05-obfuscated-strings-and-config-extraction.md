---
id: "pe-reverse/05-crypto-unpack/05-obfuscated-strings-and-config-extraction"
title: "零依赖混淆字符串、栈字符串与嵌入 C2 配置提取（FLOSS-lite）"
title_en: "Zero-Dependency Obfuscated Strings, Stack Strings & Embedded C2 Config Extraction"
summary: >
  零依赖纯静态还原常规 strings 无法发现的隐藏字符串与嵌入配置：解码 x86/x64 栈构造字符串
  （mov [rbp/rsp+disp], imm8/16/32、movabs+mov 与 push imm32）、单字节 XOR/ADD/ROL 与
  2–16 字节循环密钥（rolling XOR）密文字符串、内联 Base64/Hex 片段，并自动解析 JSON/KV
  C2 配置、输出 reverselab-ioc-v1 IOC 与 YARA/Sigma 检测规则草案。
summary_en: >
  Zero-dependency static recovery of strings hidden from plain `strings`: decode
  x86/x64 stack-constructed strings (`mov [rbp/rsp+disp], imm`, `movabs+mov`,
  `push imm32`), single-byte XOR/ADD/ROL and 2-16 byte rolling-key XOR payloads,
  plus inline Base64/Hex blobs, then parse embedded JSON/KV C2 configs and emit
  versioned `reverselab-ioc-v1` IOCs with YARA/Sigma stubs.
board: "pe-reverse"
category: "05-crypto-unpack"
signals:
  - "obfuscated strings"
  - "stack strings"
  - "floss"
  - "rolling xor"
  - "xor strings"
  - "c2 config"
  - "config extraction"
  - "encoded strings"
  - "string deobfuscation"
  - "混淆字符串"
  - "栈字符串"
  - "配置提取"
  - "循环异或"
keywords:
  - "FLOSS-lite stack strings"
  - "x86 x64 immediate stack string decoding"
  - "single-byte and rolling-key XOR string recovery"
  - "embedded C2 JSON config extraction"
  - "reverselab-ioc-v1 obfuscated IOC enrichment"
mcp_tools:
  - "extract_obfuscated_strings"
  - "inspect_analysis_view"
  - "refine_ioc_sources"
  - "make_yara_stub"
  - "make_sigma_stub"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["obfuscated-strings", "stack-strings", "XOR", "rolling-xor", "C2-config", "FLOSS", "IOC"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles: []
---
# 零依赖混淆字符串、栈字符串与嵌入 C2 配置提取（FLOSS-lite）

## 场景

现代恶意软件、Shellcode Loader 与商业保护壳很少直接把 C2 URL、注册表持久化路径、互斥体或 JSON 配置以明文存放在 `.rdata` 中，常见规避静态 `strings` / YARA 的手法包括：

1. **栈构造字符串（Stack Strings）**：在 `.text` 中用连续 `mov byte/word/dword ptr [rbp/rsp + disp], imm`、`movabs rax, imm64; mov [rsp+disp], rax` 或 `push imm32` 将字符串按字节/字/双字拼入栈帧。
2. **轻量级对称变换**：对配置区或单条字符串施加单字节 XOR（`0x01..0xFF`）、单字节加减移位（`ADD`）、位循环（`ROL 1..7`）或 2–16 字节循环密钥 XOR（Rolling XOR）。
3. **二次文本编码**：把 C2 URL 或配置以 Base64 / Hex 嵌入普通配置串或资源块中。

## 输入信号

| 信号 | 指向 |
|---|---|
| `triage_pe` / `rizin_strings` 看不到任何 URL/域名/WinAPI，但代码存在大量立即数写栈指令 | 典型的 x86/x64 栈字符串（ASCII 或 UTF-16LE） |
| `.rdata`/`.data` 存在中低熵密文块或交替重复字节（如每 2 字节出现固定非零字节 `k`） | 单字节 XOR（特别是 UTF-16LE `c^k, k`）或 ADD/ROL 混淆字符串 |
| C2 配置或关键 URL 以短口令循环异或隐藏 | 2–16 字节循环密钥 XOR，可用差分不变量快速定位并恢复密钥 |
| 可见字符串中夹杂 `cfg=<base64>` 或长十六进制文本 | 内联 Base64/Hex 编码配置或第二阶段链接 |

## 1. 零依赖一键提取与 IOC / YARA / Sigma 联动

通过第 15 个零克隆 CLI 子命令 `open-reverselab strings` 或 MCP 工具 `extract_obfuscated_strings` 纯静态完成解码与取证入账：

```bash
# 1) 提取静态、栈字符串、单/多字节 XOR、ADD/ROL、Base64/Hex 与 C2 配置，并直出 IOC/YARA/Sigma
open-reverselab strings samples/implant.exe --ioc exports/obf_iocs.json --yara exports/implant.yar --sigma exports/implant.yml --case inc-obf

# 2) 直接在 open-reverselab ioc 中叠加混淆字符串恢复
open-reverselab ioc samples/implant.exe --obfuscated --yara exports/implant.yar --case inc-obf

# 3) 仅查看 JSON 结构化结果（含 evidence_id、method_counts、recovered_configs 与 extracted_iocs）
open-reverselab strings samples/implant.exe --json
```

Python 侧直接调用零依赖引擎：

```python
from pathlib import Path
from reverselab_core.strings_extract import (
    build_ioc_payload_from_strings_result,
    extract_obfuscated_strings,
)

res = extract_obfuscated_strings(Path("samples/implant.exe"))
print("Counts:", res["counts"], "Methods:", res["method_counts"])
for item in res["stack_strings"][:10]:
    print("[stack]", item["offset_hex"], item["value"])
for item in res["obfuscated_strings"][:10]:
    print(f"[{item['method']}:{item.get('key')}]", item["offset_hex"], item["value"])
for cfg in res["recovered_configs"]:
    print("[config]", cfg["format"], cfg["fields"])

ioc_payload = build_ioc_payload_from_strings_result(res)
print("IOC schema:", ioc_payload["export_schema"], "total:", ioc_payload["counts"]["total_iocs"])
```

## 2. 算法与零误报边界

1. **差分不变量循环 XOR 检索**：对于周期 $p \in [2, 16]$ 的循环密钥与明文 Crib $C$，密文满足 $D[i+j] \oplus D[i+j+p] = C[j] \oplus C[j+p]$，完全消去未知密钥后可用 C 级 `bytes.find` 毫秒级定位并反推出对齐到字符串起点的真实密钥（`key` / `key_ascii`）。
2. **零填充隔离与代理对清洗**：单字节与循环 XOR 向前后扩展时在连续原始 `0x00` 填充处截断，防止 `.rdata` 零填充污染尾部字符；所有输出均对 URL 凭据与 `Authorization` 令牌执行掩码清理，并过滤非法 UTF-16 代理对。
3. **显式覆盖缺口（`unknowns`）**：当样本高熵（$\ge 7.2$）且未检出轻量级混淆字符串时，自动记录 `high_entropy_cipher` 缺口，提示改走 `carve_payloads_from_dump`、Frida/x64dbg 动态解密捕获或 IDA/Ghidra 静态反编译。

## 3. 工作流闭环

```text
样本 PE / ELF / Shellcode / Dump
  ├─ open-reverselab strings / extract_obfuscated_strings
  │    ├─ stack_strings (x86/x64 imm8/16/32, movabs+mov, push imm32)
  │    ├─ obfuscated_strings (xor, xor_rolling, add, rol)
  │    ├─ encoded_strings (base64, hex)
  │    └─ recovered_configs (JSON / key=value) + extracted_iocs
  ├─ inspect_analysis_view(evidence_id, facet="obfuscated_strings")
  ├─ refine_ioc_sources → make_yara_stub / make_sigma_stub
  └─ case_attach_evidence → case_export_report
```

## 4. 证据与验证闭环

**观察到的**：

- `evidence_id`（`ev_str_*`）、文件偏移（`offset_hex`）、解码方法（`stack`/`xor`/`xor_rolling`/`add`/`rol`/`base64`/`hex`）及还原密钥（单字节 `0xHH` 或循环密钥 `key` / `key_ascii`）
- `recovered_configs[]` 解析出的 JSON / `key=value` 字段（C2 URL、sleep、mutex 等）与 `extracted_iocs` 命中的 URL/域名/注册表路径
- `write_ioc_json=True` 或 `--ioc` 生成的 `reverselab-ioc-v1` JSON 及细粒度 `obfuscated_string` 来源记录

**推断的**（需进一步验证）：

- 高熵节区（$\ge 7.2$）若未检出轻量级 XOR/ADD/ROL 或栈字符串（触发 `high_entropy_cipher` 未知项），样本可能采用 AES/RC4/ChaCha20 或多态壳，需通过动态调试或 Frida 捕获解密缓冲区
- 仅凭 C2 URL 字符串无法确认运行时是否实际触发该分支，需结合交叉引用或动态抓包验证

**验证标准**：

- 使用报告给出的 `offset_hex` 与 `key` 对原始样本对应偏移切片做逆向变换，应可 100% 复现还原出的明文字符串与配置
- 通过 `refine_ioc_sources` 分层后，所有混淆还原 IOC 应归入 `static_confirmed` 且不含 PE `RT_VERSION` 版本号误报

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| 混淆/栈字符串与配置提取 | `extract_obfuscated_strings` | 纯静态提取并登记 `evidence_ledger`，`write_ioc_json=True` 时直出 `reverselab-ioc-v1` |
| 分页浏览提取结果 | `inspect_analysis_view` | 按 `obfuscated_strings` / `stack_strings` / `recovered_configs` 分面切片查看 |
| IOC 分层去噪 | `refine_ioc_sources` | 消费 `ioc_json_path` 进行来源置信度分层 |
| 规则生成 | `make_yara_stub` / `make_sigma_stub` | 基于恢复后的 C2 URL/域名/注册表生成检测规则草案 |
| 证据固化与溯源报告 | `case_attach_evidence` / `case_export_report` | 绑定 `evidence_id` 防止未验证结论并导出 Markdown 报告 |
