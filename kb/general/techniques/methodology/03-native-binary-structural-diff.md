---
id: "general/methodology/03-native-binary-structural-diff"
title: "零依赖原生二进制直接结构差分与补丁/变种溯源"
title_en: "Zero-Dependency Native Binary Structural Diff & Variant Attribution"
summary: >
  无需 IDA Pro 或 Ghidra 预导出摘要，直接对比任意两个原生二进制或载体样本（PE/.NET/资源/
  Authenticode、ELF、APK/XAPK、Mach-O/IPA、JAR、Minidump、Maldoc 与脚本 Stager），输出节区熵变、
  导入/P-Invoke 增删、Checksec 安全退化、Android 权限/导出组件扩张、签名剥离与 IOC 增量，
  并按风险评分排序高危变更项。
summary_en: >
  Compare any two raw binaries or delivery artifacts directly without IDA Pro or
  Ghidra pre-exports (PE/.NET/resources/Authenticode, ELF, APK/XAPK, Mach-O/IPA,
  JAR, Minidump, maldocs, and script stagers). Surfaces section entropy jumps,
  import/P-Invoke deltas, ELF checksec regressions, Android permission/exported
  surface expansion, signature stripping, and normalized IOC deltas with ranked
  risk highlights.
board: "general"
category: "methodology"
signals:
  - "binary diff"
  - "structural diff"
  - "variant diff"
  - "patch diff"
  - "trojanized binary"
  - "supply chain diff"
  - "checksec regression"
  - "imphash diff"
  - "二进制差分"
  - "结构对比"
  - "变种对比"
  - "补丁对比"
  - "供应链投毒"
keywords:
  - "zero-dependency native binary structural diff"
  - "PE ELF APK Mach-O variant comparison"
  - "security posture regression detection"
  - "normalized IOC delta and risk scoring"
  - "open-reverselab diff binary mode"
mcp_tools:
  - "diff_binary_artifacts"
  - "diff_static_summaries"
  - "inspect_analysis_view"
  - "case_attach_evidence"
  - "case_export_report"
  - "workspace_read_text"
difficulty: "intermediate"
tags: ["binary-diff", "patch-diff", "variant-analysis", "supply-chain", "checksec", "PE", "ELF", "APK"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles: []
---
# 零依赖原生二进制直接结构差分与补丁/变种溯源

## 场景

在安全补丁分析、供应链投毒排查、恶意软件家族版本演进对比或移动 App 升级审计中，通常先拿到新旧两份原始样本（`v1` vs `v2`），在启动重型反编译器做逐函数伪代码差分之前，需要秒级判断：

- **PE / .NET**：是否新增 RWX 节区或高熵节、新增注入/网络 WinAPI 或 `.NET` P/Invoke、伪装 `RT_VERSION` / 开启 `autoElevate`、剥离 Authenticode 签名或塞入证书表尾部填充（`cert_table_padding_bloat`）。
- **ELF**：是否存在 `checksec` 安全退化（如 `RELRO`/`Canary`/`NX`/`PIE` 被关闭）或新增危险 `libc` 导入。
- **APK / XAPK**：是否新增高危权限、暴露新的导出组件、开启 `android:debuggable=true` 或引入新加固壳。
- **Mach-O / JAR / Minidump / Maldoc / Script**：危险 Entitlements、高危 JVM Sink、新增 RWX 内存页/无映射注入或新 LOLBins / C2 IOC。

## 输入信号

| 信号 | 指向 |
|---|---|
| 同一程序的两个版本哈希不一致，需快速排查是否被投毒或植入后门 | 先跑原生结构 Diff（`open-reverselab diff` / `diff_binary_artifacts`）锁定变化面 |
| 新旧版本为不同架构或未导 IDA/Ghidra 摘要，想秒级对比结构与 IOC 增量 | 零依赖原生 Diff 自动调度对应适配器并给出 `risk_delta` 与 `highlights` |
| 原生结构 Diff 仅看到代码节小幅变动，需下钻到具体函数伪代码补丁 | 再导出 IDA/Ghidra 同构摘要，使用 `diff_static_summaries` 定位函数级变更 |

## 1. 零依赖 CLI 与 Python 直接对比

`open-reverselab diff` 自动识别输入为 IDA/Ghidra 静态摘要 JSON（`summary` 模式）还是原始二进制样本（`binary` 模式）：

```bash
# 1) 自动模式直接对比两个 PE / ELF / APK / JAR / 脚本样本，导出 Markdown 报告并记入 Case 账本
open-reverselab diff samples/app_v1.exe samples/app_v2.exe --report reports/app_diff.md --case inc-diff

# 2) 强制指定二进制结构差分模式并输出 JSON（含 evidence_id、risk_delta、highlights 与 ioc_diff）
open-reverselab diff samples/v1.elf samples/v2.elf --mode binary --json

# 3) 对比 IDA/Ghidra 导出的同构静态摘要（逐函数级安全补丁差分）
open-reverselab diff exports/v1_summary.json exports/v2_summary.json --mode summary --case inc-diff
```

Python 侧直接调用零依赖核心：

```python
from pathlib import Path
from reverselab_core.binary_diff import diff_binary_artifacts, render_binary_diff_markdown

diff = diff_binary_artifacts(Path("samples/app_v1.exe"), Path("samples/app_v2.exe"))
print("Evidence:", diff["evidence_id"], "Risk delta:", diff["risk_delta"])
for h in diff["highlights"]:
    print(f"[{h['severity']}] {h['category']}: {h['summary']}")
print("Added IOCs:", diff["ioc_diff"]["added_by_category"])
md_report = render_binary_diff_markdown(diff)
```

## 2. 两级差分协同策略

1. **第一级（毫秒级零依赖结构与 IOC 差分）**：调用 `diff_binary_artifacts` 覆盖 15 类内置适配器，自动给出 `risk_delta`（`unchanged` / `changed` / `increased`）、安全退化告警与归一化 IOC 增删，并显式记录 `function_body_diff` 覆盖边界（防止漏判纯代码逻辑微调）。
2. **第二级（函数与伪代码级深度差分）**：若第一级显示仅代码节变更或需精确确认漏洞修复逻辑，再使用 `static_headless_analyze`（IDA 优先、Ghidra 回落）导出两版摘要，调用 `diff_static_summaries` 排序安全相关修改函数。

## 3. 工作流闭环

```text
v1 样本 + v2 样本
  ├─ diff_binary_artifacts (零依赖秒级结构/安全姿态/IOC 差分)
  │    ├─ highlights (RWX / 危险导入 / checksec 退化 / 签名剥离 / 新 IOC)
  │    ├─ structural_diff (按格式定制) + ioc_diff
  │    └─ unknowns (function_body_diff 提示下钻边界)
  ├─ [可选深挖] static_headless_analyze × 2 → diff_static_summaries
  └─ case_attach_evidence → case_export_report
```

## 4. 证据与验证闭环

**观察到的**：

- `evidence_id`（`ev_bdiff_*`）、双侧文件大小、SHA-256、匹配适配器、`identical_bytes`、`size_delta` 与 `risk_delta`
- `highlights[]` 按严重度排序的具体变更项（如 `section_rwx`、`suspicious_imports`、`version_masquerade`、`uac_auto_elevate`、`authenticode_anomaly`、`checksec_regression`、`android_permissions`）
- `structural_diff` 中的节区/导入/资源/签名/Checksec 精确前后值与 `ioc_diff` 中的增删 IOC 列表

**推断的**（需进一步验证）：

- 零依赖结构差分不反汇编函数体，工具会显式记录 `function_body_diff` 未知项；当两版本仅存在代码逻辑微调（如单字节条件跳转补丁）时，需进一步导出 IDA/Ghidra 摘要运行 `diff_static_summaries`
- 跨格式对比（`cross_adapter_comparison`）仅反映文件级与归一化 IOC 差异，不代表同构代码演进

**验证标准**：

- 针对 `highlights[]` 标出的每一项高危变化，分别对 `before` 与 `after` 运行 `open-reverselab inspect` 或 `diff_static_summaries` 可独立复核其前后字段值
- 导出的 Markdown 报告（`--report` / `write_report=True`）及挂载的 `ev_bdiff_*` 可直接支撑 Case 调查账本的 `confirmed` 结论

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| 原生二进制直接结构差分 | `diff_binary_artifacts` | 零依赖对比两个原始样本，支持 `write_report=True` 导出 Markdown 报告并写入 `evidence_ledger` |
| 分页浏览差分结果 | `inspect_analysis_view` | 按 `highlights` / `structural_diff` / `ioc_diff` 分面切片查看 |
| 读取落盘报告 | `workspace_read_text` | 读取 `diff_binary_artifacts` 生成的 Markdown 差分报告 |
| 函数级补丁深挖 | `diff_static_summaries` | 对比 IDA/Ghidra 导出的同构静态摘要 JSON，定位安全补丁函数 |
| 证据固化与溯源报告 | `case_attach_evidence` / `case_export_report` | 将差分 `evidence_id` 绑定到 Case 调查账本并导出报告 |
