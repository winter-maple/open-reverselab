---
id: "windows/techniques/script-stager-deobfuscation"
title: "Windows 混淆脚本与多阶段 Stager 静态去混淆逆向"
title_en: "Windows Obfuscated Script and Multi-Stage Stager Static Deobfuscation"
summary: >
  在不执行任何目标脚本的前提下，零依赖静态拆解 PowerShell（-EncodedCommand、
  FromBase64String、GZip/Deflate、反引号/拼接/-f 格式化/字符数组与 XOR）、Batch
  环境变量切片与 ^ 转义、HTA/VBScript（Chr/StrReverse/COM）及 JScript Stager，
  还原多阶段载荷、提取 IOC 并衔接 ScriptBlock 4104 与 AMSI 动态验证闭环。
summary_en: >
  Statically deobfuscate Windows script stagers without executing target code: unwrap
  PowerShell (-EncodedCommand, FromBase64String, GZip/Deflate, backticks, -f format,
  char arrays, XOR), Batch env slicing and caret escapes, HTA/VBScript (Chr/StrReverse/COM),
  and JScript stagers, recover multi-layer payloads/IOCs, and bridge into Event 4104/AMSI verification.
board: "windows"
category: "techniques"
signals:
  - "powershell"
  - "ps1"
  - "batch"
  - "bat"
  - "hta"
  - "vbscript"
  - "vbs"
  - "jscript"
  - "encodedcommand"
  - "amsi"
  - "stager"
  - "去混淆"
  - "脚本逆向"
  - "混淆脚本"
keywords:
  - "PowerShell static deobfuscation"
  - "Batch environment variable slicing"
  - "HTA VBScript Chr StrReverse"
  - "FromBase64String GZipStream"
  - "AMSI ETW bypass"
  - "ScriptBlock Logging 4104"
mcp_tools:
  - "inspect_script_artifact"
  - "inspect_analysis_view"
  - "re_autopilot_run"
  - "triage_pe"
  - "dotnet_metadata"
  - "dotnet_list_types"
  - "procmon_start_capture"
  - "procmon_export_csv"
  - "case_attach_evidence"
  - "case_record_claim"
  - "case_export_report"
difficulty: "intermediate"
tags: ["windows", "powershell", "batch", "hta", "vbscript", "jscript", "deobfuscation", "stager"]
language: "zh-CN"
last_updated: "2026-12-29"
related_articles: []
---
# Windows 混淆脚本与多阶段 Stager 静态去混淆逆向

## 场景

初始投递载体（LNK 快捷方式、Office 宏、ISO/ZIP 附件）落地后，绝大多数第二阶段加载器是经过多层编码与字符串混淆的脚本：PowerShell（`.ps1`/`.psm1`）、Batch（`.bat`/`.cmd`）、HTA/VBScript（`.hta`/`.vbs`/`.wsf`）或 JScript（`.js`）。攻击者常用 Batch 环境变量切片拼出 `powershell -EncodedCommand`，内层再套 `FromBase64String` + `GZipStream` / `DeflateStream` / `-bxor` 与反引号混淆，最终在内存中释放 .NET 程序集或拉取远程载荷。

## 输入信号

| 信号 | 指向 |
|---|---|
| `.bat`/`.cmd` 含大量 `set "x=..."`、`%x:~pos,len%` 与 `^` 字符 | Batch 环境变量切片与转义混淆 |
| `-e` / `-enc` / `-EncodedCommand` 紧跟 Base64 串 | PowerShell UTF-16LE Base64 编码命令 |
| ``I`E`X``、`"{1}{0}" -f ...`、`[char[]]@(...)`、`FromBase64String` + `GZipStream` | PowerShell 多层静态混淆与压缩载荷 |
| `<HTA:APPLICATION ShowInTaskbar="no" WindowState="minimize"/>` | 隐蔽窗口 HTA 脚本宿主载体 |
| `Chr()` / `ChrW()` 拼接、`StrReverse()`、`CreateObject("WScript.Shell")` | VBScript 混淆与 COM 进程拉起 |
| `String.fromCharCode(...)`、`\xHH`/`\uHHHH`、`new ActiveXObject(...)` | JScript (WSH) Stager 载体 |
| `AmsiUtils`/`amsiInitFailed`/`EtwEventWrite`/`VirtualAlloc`/`Reflection.Assembly::Load` | AMSI/ETW 绕过或内存反射注入 |

## 1. 零执行静态多阶段拆包

优先使用 `open-reverselab inspect`、`open-reverselab auto` 或 MCP 工具 `inspect_script_artifact`，全程不调用任何脚本解释器，在有界字节/深度上限内自动展开多层编码与压缩载荷：

```bash
# CLI 一键零执行静态分析与多层去混淆
open-reverselab inspect samples/windows/stage1.bat --json

# 自治闭环：自动落账 Case 证据、提取行为信号并路由 windows/pe-reverse 攻击网
open-reverselab auto samples/windows/stage1.bat --case script-stager-audit
```

在 Python 脚本中直接读取逐层解码结果与内嵌二进制载荷（如 Base64 解码出的 PE `MZ`）：

```python
from pathlib import Path
from reverselab_core.adapters.script_stager import inspect_script_artifact

report = inspect_script_artifact(Path("samples/windows/stage1.bat"))
print("language:", report["language"], "risk:", report["risk_level"])
print("obfuscation:", report["obfuscation_techniques"])
print("behaviors:", report["behavior_categories"])
print("urls:", report["urls"], "ips:", report["ips"])
print("registry_keys:", report["registry_keys"], "lolbins:", report["lolbins"])
for layer in report["decoded_layers"]:
    print(f"  [L{layer['depth']}] {layer['technique']} ({layer['encoding']}): {layer['preview'][:120]}")
```

## 2. 手工复核与高危嵌套载荷提取

遇到静态无法自动展开的自定义解码循环（如多字节 RC4/AES 或依赖环境变量密钥）时，可先按层抽离原始载荷字节并核验哈希：

```python
import base64
import gzip
from pathlib import Path

# 示例：离线手工解码 UTF-16LE -EncodedCommand 与 GZip 压缩层
def decode_ps_encoded_command(b64_text: str) -> str:
    raw = base64.b64decode(b64_text + "=" * (-len(b64_text) % 4))
    return raw.decode("utf-16-le", errors="replace")

def decode_b64_gzip(b64_text: str, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    raw = base64.b64decode(b64_text + "=" * (-len(b64_text) % 4))
    return gzip.decompress(raw)[:max_bytes]
```

如果 `embedded_payloads` 检出 `magic == "pe"`（常见于 `Reflection.Assembly::Load` 反射加载的 .NET 程序集或原生 Shellcode Loader），切出载荷后立即交给 `triage_pe` / `dotnet_metadata` / `dotnet_list_types` 继续静态分析，避免仅停留在外层脚本。

## 3. 攻击链 / 工作流

```text
拿到混淆脚本 (.ps1 / .bat / .vbs / .hta / .js / .sh)
  → inspect_script_artifact / open-reverselab auto（零执行静态去混淆）
      ├─ 还原 Batch 切片 / ^ / PS 反引号 / -f / Chr / StrReverse / fromCharCode
      ├─ 逐层解包 -EncodedCommand / FromBase64String / GZip / Deflate / -bxor
      ├─ 提取 URL / IP / 注册表 / LOLBins / COM 对象与行为分类
      ├─ 若含 embedded_payloads (PE/ELF/ZIP) → 提取后转交 triage_pe / dotnet_metadata
      └─ 若仍存在运行时解密或远程二阶段 → 在隔离沙箱开启 Event 4104 + AMSI/Procmon 采集
```

## 4. 证据与验证闭环

**观察到的**：

- 原始脚本 SHA-256、语言类型、熵值、去混淆技术列表（`obfuscation_techniques`）
- 逐层 `decoded_layers` 的深度、编码链路、SHA-256 与摘要预览
- 抽取的 `urls`、`ips`、`registry_keys`、`file_paths`、`lolbins`、`com_objects` 与 `embedded_payloads`

**推断的**（需进一步验证）：

- 指向外部 URL 的远程二阶段载荷内容（在隔离沙箱单独捕获前登记为 `unknown`）
- 依赖动态变量、运行时解密或 `IEX`/`Eval` 拼接的最终执行体（需借助隔离环境 PowerShell ScriptBlock Logging Event 4104 或 AMSI ETW 实证）

**验证标准**：

- 静态解出的每一层编码均可由给定输入独立复现且 SHA-256 一致
- 若提取出内嵌 PE/.NET 载荷，需通过 `triage_pe` / `dotnet_metadata` 核验其真实元数据并写入同一 Case 证据账本

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 零执行脚本去混淆与拆包 | `inspect_script_artifact` | 多层静态解码并自动记入 Evidence Ledger |
| 分页浏览解码层与内嵌载荷 | `inspect_analysis_view` | `facet="decoded_layers"` / `"embedded_payloads"` |
| 一键自治闭环与 KB 路由 | `re_autopilot_run` | 自动规划 `script_stager`、落账 Case 并路由攻击网 |
| 内嵌 PE/.NET 续接分析 | `triage_pe` / `dotnet_metadata` / `dotnet_list_types` | 解析反射加载的 .NET ECMA-335 表与 P/Invoke |
| 行为监控与隔离验证 | `procmon_start_capture` / `procmon_export_csv` | 在隔离沙箱记录脚本宿主进程树、落地文件与注册表 |
| 反幻觉证据挂账与报告 | `case_attach_evidence` / `case_record_claim` / `case_export_report` | 将静态解码证据与未决远程载荷显式落账 |
