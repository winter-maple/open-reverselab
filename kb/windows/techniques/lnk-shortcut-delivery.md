---
id: "windows/techniques/lnk-shortcut-delivery"
title: "Windows LNK 快捷方式投递载体与 Tracker 溯源逆向"
title_en: "Windows LNK Shortcut Delivery Artifact and Tracker Forensics"
summary: >
  在不点击触发目标快捷方式的前提下，按 MS-SHLLINK 规格静态拆解 .lnk 二进制头、
  LinkInfo、StringData 隐藏命令行参数、EnvironmentVariableDataBlock 与 TrackerDataBlock
  （提取攻击者构建机 NetBIOS 主机名、Droid GUID 与 v1 UUID MAC 地址），识别 LOLBin
  执行链与分段载荷并完成证据闭环。
summary_en: >
  Statically parse Windows .lnk binaries following MS-SHLLINK without executing the
  shortcut: extract LinkFlags, ShowCommand, LinkInfo paths, padded StringData command-line
  arguments, EnvironmentVariableDataBlock hidden targets, and TrackerDataBlock attribution
  (machine_id, Droid GUIDs, UUIDv1 MAC address) alongside LOLBin execution chains.
board: "windows"
category: "techniques"
signals:
  - "lnk"
  - "shortcut"
  - "ms-shllink"
  - "shllink"
  - "trackerdatablock"
  - "machine_id"
  - "sw_showminnoactive"
  - "lolbin"
  - "快捷方式"
  - "LNK 投递"
  - "初始访问"
  - "LNK 取证"
keywords:
  - "MS-SHLLINK binary format"
  - "TrackerDataBlock forensics"
  - "EnvironmentVariableDataBlock"
  - "SW_SHOWMINNOACTIVE"
  - "LNK LOLBin delivery"
  - "Droid VolumeID MAC address"
mcp_tools:
  - "inspect_delivery_artifact"
  - "hash_file"
  - "inspect_analysis_view"
  - "re_autopilot_run"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["windows", "lnk", "initial-access", "lolbin", "forensics", "delivery"]
language: "zh-CN"
last_updated: "2026-12-25"
related_articles: []
---
# Windows LNK 快捷方式投递载体与 Tracker 溯源逆向

## 场景

钓鱼邮件附件、ISO/ZIP 压缩包或 Windows 启动目录中出现伪装成文档图标的 `.lnk` 快捷方式文件。攻击者常用大量前导空格把真实命令行藏在 Windows 属性框可视区之外，利用 `SW_SHOWMINNOACTIVE` 隐藏窗口并经 `powershell` / `mshta` / `cmd` / `rundll32` / `conhost` 拉取第二阶段载荷。同时，在 Windows 上生成的 `.lnk` 往往携带 `TrackerDataBlock`，会泄露构建机的 NetBIOS 名称与网卡 MAC 地址。

## 输入信号

| 信号 | 指向 |
|---|---|
| 前 20 字节为 `4C 00 00 00` + ShellLink CLSID `00021401-0000-0000-C000-000000000046` | 标准 MS-SHLLINK `.lnk` 二进制 |
| `ShowCommand == 7` (`SW_SHOWMINNOACTIVE`) | 刻意最小化/隐蔽窗口执行 |
| `COMMAND_LINE_ARGUMENTS` 长度异常（>180 字符）或含大量空格 | 利用 UI 截断隐藏真实 LOLBin 载荷 |
| `ExtraData` 存在 `0xA0000001` (`EnvironmentVariableDataBlock`) | 通过环境变量块覆盖或隐藏目标路径 |
| `ExtraData` 存在 `0xA0000003` (`TrackerDataBlock`) | 泄露构建机 `machine_id`、Volume/File Droid GUID 与 UUIDv1 MAC |
| 目标或参数含 `powershell` / `mshta` / `rundll32` / `certutil` / `\\host\share` | 典型 LOLBin 投递或 UNC 远程载荷拉取 |

## 1. 零依赖安全静态拆解

使用 `open-reverselab inspect`、自治闭环 `open-reverselab auto` 或 MCP 工具 `inspect_delivery_artifact`，在不触发 `explorer.exe` 预览也不联网的情况下解析完整 MS-SHLLINK 结构：

```bash
# CLI 一键静态分析 .lnk（输出 Target、Arguments、LOLBins、URLs 与 TrackerDataBlock）
open-reverselab inspect samples/windows/invoice.pdf.lnk --json

# 自动写入 Case 调查账本并匹配 windows 板块攻击网
open-reverselab auto samples/windows/invoice.pdf.lnk --case lnk-delivery-audit
```

在 Python 脚本中直接提取关键取证字段：

```python
from pathlib import Path
from reverselab_core.adapters.maldoc import inspect_delivery_artifact

report = inspect_delivery_artifact(Path("samples/windows/invoice.pdf.lnk"))
print("target:", report["target_path"])
print("show_command:", report["show_command"])
print("arguments:", report["arguments"])
print("lolbins:", report["lolbins"])
print("urls:", report["urls"])
print("tracker:", report["tracker"])
print("risk_level:", report["risk_level"], "indicators:", report["indicators"])
```

## 2. TrackerDataBlock 与隐蔽参数人工复核

当需要向溯源报告提供字节级偏移佐证时，可直接按 MS-SHLLINK 块签名定位 `0xA0000003`（`TrackerDataBlock`）并核验 UUIDv1 节点字段：

```python
import struct
from pathlib import Path

blob = Path("samples/windows/invoice.pdf.lnk").read_bytes()
sig = struct.pack("<I", 0xA0000003)
pos = blob.find(sig)
if pos >= 4:
    block_start = pos - 4
    block_size = struct.unpack_from("<I", blob, block_start)[0]
    block = blob[block_start : block_start + block_size]
    machine_id = block[16:32].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
    file_droid = block[48:64]
    ver = (struct.unpack_from("<H", file_droid, 6)[0] >> 12) & 0xF
    mac = ":".join(f"{b:02x}" for b in file_droid[10:16]) if ver == 1 else "non-v1-uuid"
    print(f"TrackerDataBlock @ 0x{block_start:x}: machine_id={machine_id!r} mac={mac}")
```

若 `.lnk` 尾部被拼接了第二阶段脚本或 PE（LNK Polyglot / 自解压载体），检查 `file_size` 与 MS-SHLLINK 结束偏移的差值，按偏移切出尾部载荷后再交由 `triage_pe` 或脚本逆向分析。

## 3. 攻击链 / 工作流

```text
收到可疑 .lnk 快捷方式
  → hash_file 固定原始样本哈希
  → inspect_delivery_artifact / open-reverselab inspect
      ├─ 核对 target_path、environment_target 与 arguments
      ├─ 提取 lolbins、URL/UNC 路径与 PowerShell/Base64 混淆参数
      ├─ 提取 TrackerDataBlock (machine_id / droid_volume_id / mac_address) 做同源归因
      └─ 检查是否含尾部追加载荷（LNK Polyglot）
  → 若存在本地/落地二阶段 PE/DLL → 转交 pe-reverse（triage_pe / static_headless_analyze）
  → case_attach_evidence 固定证据 ID，记录未获取远程载荷为 unknown
```

## 4. 证据与验证闭环

**观察到的**：

- 样本 MD5/SHA-256、文件大小、`LinkFlags` 与 `ShowCommand`
- 完整 `target_path`、`working_dir`、`arguments`、`icon_location` 与 `environment_target`
- `TrackerDataBlock` 偏移、`machine_id`、`droid_volume_id`、`droid_file_id` 与提取的 MAC 地址
- 检出的 LOLBins、URL/UNC 与 `evidence_id`

**推断的**（需进一步验证）：

- 远程 URL 指向的二阶段载荷行为（未在隔离沙箱抓包获取前须标注为 `lnk_staged_payload` unknown）
- `machine_id` 与 MAC 地址是否属于真实攻击者构建机还是虚拟机/公开工具伪造（需结合多样本横向关联）

**验证标准**：

- 提取的命令行参数可直接解码还原出完整下载/执行指令（例如 `-EncodedCommand` UTF-16LE Base64 解码可验证）
- 报告中的 `machine_id` 与字节偏移可通过独立脚本复现

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 固定样本哈希 | `hash_file` | 记录 `.lnk` 原始哈希与大小 |
| 零依赖 LNK 解析 | `inspect_delivery_artifact` | 解析 MS-SHLLINK 头、StringData、LOLBins 与 TrackerDataBlock 并写账本 |
| 分面分页审查 | `inspect_analysis_view` | 传入 `evidence_id` 查看 `indicators` / `tracker` / `string_data` |
| 一键自治闭环 | `re_autopilot_run` | 自动识别 `.lnk`、路由 `windows` 知识库并输出溯源报告 |
| 证据与未知项登记 | `case_attach_evidence` | 绑定 `evidence_id` 并追踪未获取的远端二阶段载荷 |
