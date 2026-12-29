---
id: "pe-reverse/05-crypto-unpack/04-minidump-forensics-and-carving"
title: "Windows Minidump（MDMP）内存取证与多层 XOR/Zlib 载荷提取"
title_en: "Windows Minidump (MDMP) Memory Forensics and Multi-Layer XOR/Zlib Payload Carving"
summary: >
  零依赖静态解析 Windows Minidump（.dmp / .mdmp，魔数 MDMP）的 SystemInfo、MiscInfo、
  ModuleList、ExceptionStream 与 MemoryInfoList，精准定位 RWX（PAGE_EXECUTE_READWRITE）
  及无模块映射的 MEM_PRIVATE 可执行区域，并结合通用二进制提取引擎（open-reverselab carve /
  carve_payloads_from_dump）从内存页或加密缓冲区恢复原始、zlib/gzip 压缩与单字节 XOR 混淆的
  PE/ELF/DEX/Mach-O/ZIP 注入载荷。
summary_en: >
  Zero-dependency static forensics for Windows Minidump (.dmp / .mdmp) captures:
  parse SystemInfo, MiscInfo, loaded/unloaded modules, crash exceptions, and
  MemoryInfoList to flag RWX (PAGE_EXECUTE_READWRITE) and unbacked MEM_PRIVATE
  executable regions, then carve raw, zlib/gzip-compressed, and single-byte XOR
  PE/ELF/DEX/Mach-O/ZIP payloads directly from captured memory.
board: "pe-reverse"
category: "05-crypto-unpack"
signals:
  - "minidump"
  - "mdmp"
  - "rwx"
  - "page_execute_readwrite"
  - "unbacked memory"
  - "mem_private"
  - "memory carving"
  - "xor carve"
  - "zlib carve"
  - "procdump"
  - "reflective dll"
  - "内存转储"
  - "载荷提取"
  - "无文件注入"
keywords:
  - "Windows Minidump MDMP"
  - "MemoryInfoListStream RWX"
  - "unbacked MEM_PRIVATE executable"
  - "single-byte XOR PE carving"
  - "zlib gzip payload extraction"
  - "reflective DLL injection forensics"
mcp_tools:
  - "carve_payloads_from_dump"
  - "re_autopilot_run"
  - "scan_sample_directory"
  - "inspect_analysis_view"
  - "triage_pe"
  - "static_headless_analyze"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["minidump", "MDMP", "memory-forensics", "carving", "XOR", "RWX", "injection"]
language: "zh-CN"
last_updated: "2026-12-29"
related_articles: []
---
# Windows Minidump（MDMP）内存取证与多层 XOR/Zlib 载荷提取

## 场景

在分析反射式 DLL 注入、Process Hollowing、Cobalt Strike / Shellcode Loader 或程序崩溃现场时，常通过 ProcDump、x64dbg、任务管理器或 WER 拿到 `.dmp`（Windows Minidump，`MDMP`）或进程内存 Dump。攻击者不仅会把未落盘的 PE 映射在 **`MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE`（RWX）** 区域，还常在内存缓冲区中以单字节 XOR 或 zlib/gzip 形式暂存第二阶段载荷。

## 输入信号

| 信号 | 指向 |
|---|---|
| 文件魔数为 `4D 44 4D 50`（`MDMP`）或后缀 `.dmp`/`.mdmp` | Windows Minidump，包含系统信息、模块表、异常与内存区段 |
| `MemoryInfoListStream` 检出 `PAGE_EXECUTE_READWRITE`（`0x40`）或无模块归属的 `MEM_PRIVATE` 可执行区 | 典型的 Shellcode / 反射式 DLL 注入 / 动态解密代码页 |
| `ModuleListStream` 出现位于 `\Users\Public\`、`\Temp\`、`\AppData\` 或 UNC 路径的 DLL | 异常侧载或临时目录加载的恶意模块 |
| 捕获内存区或解密缓冲区中藏有原始、zlib/gzip 压缩或单字节 XOR 混淆的 PE/ELF/DEX | 需使用通用 Carving 引擎还原并开展二次静态分析 |

## 1. 零依赖解析 Minidump 与自动内存载荷提取

通过第 15 个内置适配器 `minidump` 与第 14 个零克隆 CLI 子命令 `open-reverselab carve` 一步完成静态取证与多层提取：

```bash
# 1) 解析 Minidump：系统架构、PID、异常地址、可疑模块、RWX/无模块可执行区及内存自动 Carve
open-reverselab inspect samples/incident.dmp --json

# 2) 使用通用 Carve 引擎提取原始 + zlib/gzip + 单字节 XOR（0x01..0xFF）载荷，写入目录并自动初筛
open-reverselab carve samples/incident.dmp --xor --zlib --out-dir exports/carved --inspect --case inc-dmp

# 3) 一键自治逆向闭环（自动识别 MDMP、路由 KB、写入 Case Ledger 并导出 Markdown 溯源报告）
open-reverselab auto samples/incident.dmp --case inc-dmp
```

Python 侧直接调用零依赖 `inspect_minidump` 与 `carve_payloads_file`：

```python
from pathlib import Path
from reverselab_core.adapters.minidump import inspect_minidump
from reverselab_core.carve import carve_payloads_file

md = inspect_minidump(Path("samples/incident.dmp"))
print("OS/Arch/PID:", md["system_info"], md["misc_info"])
print("Exception:", md["exception"])
print("RWX regions:", md["rwx_regions"])
print("Unbacked exec:", md["unbacked_exec_regions"])
print("Suspicious modules:", [m["path"] for m in md["suspicious_modules"]])

carved = carve_payloads_file(
    Path("samples/incident.dmp"),
    decode_xor=True,
    decompress_zlib=True,
    output_dir=Path("exports/carved"),
    auto_inspect=True,
)
for item in carved["candidates"]:
    print(item["kind"], item["encoding"], item["xor_key"], item["offset_hex"], item["sha256"][:16])
```

## 2. 单字节 XOR 与压缩流 Carve 的零误报原理

1. **PE 单字节 XOR 关联校验**：对 `k ∈ [0x01, 0xFF]` 先用 C 级 `bytes.find` 定位 `"PE\x00\x00" ^ k`，再向前 `[0x40, 0x400]` 窗口匹配 `"MZ" ^ k` 并校验解密后的 `e_lfanew` 精确指向该 `PE\x00\x00` 偏移，最后用完整 PE 头部与节区表验证结构合法性，避免随机字节误报。
2. **zlib / gzip 防炸弹解压**：限定单流最大解压上限（16 MB），解压后仅保留首字节命中完整合法 `PE`、`ELF`、`DEX`、`Mach-O` 或 `ZIP` 结构的真实载荷。
3. **模块归属回溯**：在 Minidump 中将每个 Carve 命中的 `memory_va` 与 `ModuleListStream` 区间交叉比对，未落入任何已知模块基址范围的载荷自动标记为 `is_unbacked_injection = true`。

## 3. 攻击链 / 工作流

```text
拿到 .dmp（Minidump）或内存 Dump / 解密缓冲区
  → inspect_minidump / re_autopilot_run
      ├─ SystemInfo + MiscInfo + ExceptionStream → 定位架构、PID 与崩溃异常地址
      ├─ ModuleList / UnloadedModules → 筛出 Temp/Users\Public/AppData 可疑模块
      └─ MemoryInfoList → 定位 RWX (0x40) 与无模块 MEM_PRIVATE 可执行页
  → carve_payloads_from_dump / open-reverselab carve --xor --zlib --inspect
      ├─ 还原原始、zlib/gzip 压缩与单字节 XOR 混淆的 PE/ELF/DEX/Mach-O/ZIP
      └─ 将还原后的载荷导入 samples/unpacked/ → triage_pe / static_headless_analyze
  → open-reverselab ioc / case_attach_evidence → 输出取证溯源报告
```

## 4. 证据与验证闭环

**观察到的**：

- `system_info`（架构与 OS 版本）、`misc_info.pid`、`exception`（异常码与故障地址）
- `suspicious_modules[]` 中非常规路径加载的模块基址、大小与路径
- `rwx_regions[]` 与 `unbacked_exec_regions[]` 的虚拟基址、页保护属性与分配类型
- `carve` 产出的 `evidence_id`（`ev_carve_*`）、文件偏移/虚拟地址、编码方式（`raw`/`zlib`/`gzip`/`xor_single_byte`）、XOR 密钥与还原后载荷 SHA-256

**推断的**（需进一步验证）：

- 进程若未以 `MiniDumpWithFullMemory`（`0x00000002`）采集，部分私密堆与注入页可能缺失（工具会显式记录 `minidump_partial_memory` 未知项）
- 无 PE 头的纯位置无关 Shellcode（PIC）不会命中 PE Carve，需按 `unbacked_exec_regions` 的虚拟地址切片后交由 IDA/Ghidra/Rizin 反汇编确认

**验证标准**：

- 还原出的 XOR/zlib 载荷可独立通过 `inspect_pe` / `inspect_elf` / `inspect_dex` 完整解析头部、节区与导入表
- 若从内存镜像区还原 PE，导入表修复与对齐差异需在静态分析阶段明确标注

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 多层载荷提取与 Minidump 联合取证 | `carve_payloads_from_dump` | 支持 `decode_xor=True` / `decompress_zlib=True`，自动解析 `MDMP` 并返回 `evidence_id` |
| 一键 Minidump 自治逆向闭环 | `re_autopilot_run` | 自动调度 `minidump` 适配器、路由本指南并挂载 Case 账本 |
| 目录级批量关联 | `scan_sample_directory` | 将 `.dmp` 与同目录 PE/LNK/Script/PCAP 指标关联聚类 |
| 分页查看提取清单 | `inspect_analysis_view` | 读取 `carve_payloads_from_dump` 的 `manifest_path` 避免输出过长 |
| 对提取的 PE 二次初筛与反编译 | `triage_pe` / `static_headless_analyze` | 对还原落盘的 PE 载荷做完整初筛或 IDA/Ghidra 无头反编译摘要 |
| 证据挂载与报告导出 | `case_attach_evidence` / `case_export_report` | 绑定 `ev_carve_*` 与 `minidump` 证据并生成溯源报告 |
