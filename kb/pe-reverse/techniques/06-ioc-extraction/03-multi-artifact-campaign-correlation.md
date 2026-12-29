---
id: "pe-reverse/06-ioc-extraction/03-multi-artifact-campaign-correlation"
title: "多载体批量初筛与跨样本 IOC 关联聚类"
title_en: "Multi-Artifact Batch Triage and Cross-Sample IOC Campaign Correlation"
summary: >
  面对事件响应目录中的多阶段落地文件（LNK、Office 宏、混淆脚本、PE/.NET 程序集与 PCAP 抓包），
  通过防 NTFS Junction 穿透的零依赖目录批量扫描引擎一次性完成 14 类格式静态初筛、统一
  reverselab-ioc-v1 提取与跨文件共享基础设施聚类，串联活动级 YARA/Sigma 规则生成与证据账本闭环。
summary_en: >
  Triage multi-stage incident directories containing LNK shortcuts, Office macros,
  obfuscated scripts, PE/.NET assemblies, and PCAP captures with a junction-safe
  zero-dependency batch scanner: extract unified reverselab-ioc-v1 indicators,
  correlate shared domains/IPs/LOLBins/P-Invoke/imphash across files, and synthesize
  campaign-level YARA/Sigma stubs and Case Ledger reports.
board: "pe-reverse"
category: "06-ioc-extraction"
signals:
  - "campaign correlation"
  - "batch scan"
  - "multi-artifact"
  - "shared infrastructure"
  - "ioc correlation"
  - "imphash cluster"
  - "多样本关联"
  - "批量初筛"
  - "IOC 关联"
  - "攻击活动聚类"
keywords:
  - "multi-artifact triage"
  - "cross-sample IOC correlation"
  - "junction-safe directory scan"
  - "reverselab-ioc-v1"
  - "campaign YARA Sigma"
  - "imphash clustering"
mcp_tools:
  - "scan_sample_directory"
  - "inspect_analysis_view"
  - "refine_ioc_sources"
  - "make_yara_stub"
  - "make_sigma_stub"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["IOC", "campaign", "correlation", "batch-triage", "yara", "sigma"]
language: "zh-CN"
last_updated: "2026-12-29"
related_articles: []
---
# 多载体批量初筛与跨样本 IOC 关联聚类

## 场景

实战应急响应或钓鱼样本投递目录中，攻击链往往由多个异构文件共同构成：例如 `invoice.lnk`（投递载体）→ `stage1.bat`（混淆脚本）→ `agent.exe`（.NET / 原生 PE）→ `capture.pcapng`（外联抓包）。逐个孤立分析容易遗漏跨文件的共享域名、IP、注册表持久化键、`LOLBin` 链路、P/Invoke API 或 `imphash` 聚类。

## 输入信号

| 信号 | 指向 |
|---|---|
| 目录内混合存在 `.lnk` / `.docm` / `.bat` / `.ps1` / `.exe` / `.dll` / `.pcapng` | 多阶段攻击链，需要统一初筛与跨文件关联 |
| 多个样本共享同一 C2 域名、IPv4、`CurrentVersion\Run` 路径或 `imphash` | 同一攻击活动（Campaign）或家族变体 |
| 目标目录下存在符号链接或 Windows NTFS Junction | 必须使用防穿透遍历器避免越界扫描 |
| 需快速产出覆盖全链路的 YARA / Sigma 检测草案 | 需要将多文件 IOC 合并为统一的 `reverselab-ioc-v1` |

## 1. 防 Junction 穿透的目录级批量初筛

使用零依赖 CLI `open-reverselab scan` 或 MCP 工具 `scan_sample_directory`，在严格跳过符号链接与 NTFS Junction 的前提下自动识别 14 类格式、抽取每份样本的 `reverselab-ioc-v1` 并计算跨文件共享指标：

```bash
# CLI 一键目录批量初筛 + 合并 IOC + 生成活动级 YARA/Sigma 与 Markdown 关联报告
open-reverselab scan samples/incident_dir \
  --campaign demo-campaign \
  -o exports/iocs/demo_campaign_iocs.json \
  --yara exports/yara/demo_campaign.yar \
  --sigma exports/sigma/demo_campaign.yml \
  --report reports/general/demo_campaign.md \
  --case demo-campaign

# 对单个任意原始样本（无需 IDA/Ghidra）直接提取 reverselab-ioc-v1 与规则草案
open-reverselab ioc samples/incident_dir/agent.exe --yara exports/yara/agent.yar --sigma exports/sigma/agent.yml
```

在 Python 脚本中直接调用批量扫描与跨文件聚类 API：

```python
from pathlib import Path
from reverselab_core.batch_scan import render_campaign_markdown, scan_directory

result = scan_directory(Path("samples/incident_dir"), campaign_name="demo-campaign")
print("evidence_id:", result["evidence_id"])
print("counts:", result["counts"])
for item in result["shared_indicators"]:
    print(f"  [{item['category']}] {item['value']} -> {item['files']}")
for pair in result["related_file_pairs"]:
    print(f"  LINK {pair['file_a']} <-> {pair['file_b']} ({pair['shared_count']} shared)")
```

## 2. 衔接统一 IOC 分层与规则生成

`scan_sample_directory` 落盘的 `ioc_json_path` 遵循版本化 `reverselab-ioc-v1` 契约，可直接向下游串联：

1. 调用 `refine_ioc_sources(ioc_json_path=...)` 按来源置信度过滤常见噪音。
2. 调用 `make_yara_stub(ioc_json_path=...)` 与 `make_sigma_stub(ioc_json_path=...)` 产出活动级检测草案（自动区分 PE、脚本、LNK、PCAP 与活动级条件）。
3. 若单文件存在大量细节，使用 `inspect_analysis_view(source_ref=evidence_id, facet="artifacts")` 分页查看，避免上下文膨胀。

## 3. 攻击链 / 工作流

```text
拿到事件响应多文件样本目录
  → scan_sample_directory / open-reverselab scan（防 Junction 穿透）
      ├─ 自动分派 14 个零依赖原生适配器完成单文件静态解析
      ├─ 统一归一化为单文件 & 活动级 reverselab-ioc-v1
      ├─ 交叉计算 shared_indicators 与 related_file_pairs（还原阶段跳转链）
      ├─ 串联 refine_ioc_sources → make_yara_stub / make_sigma_stub
      └─ case_attach_evidence → case_export_report 输出跨样本证据溯源报告
```

## 4. 证据与验证闭环

**观察到的**：

- 目录级确定性 `evidence_id`（`ev_scan_*`）、每份文件的 SHA-256、识别适配器、风险级别与 IOC 计数
- `shared_indicators[]` 中命中的跨文件共享域名、IPv4、URL、注册表键、LOLBins、`imphash` 或 P/Invoke 对
- `related_file_pairs[]` 给出的文件两两关联证据与合并后的 `reverselab-ioc-v1` JSON

**推断的**（需进一步验证）：

- 共享通用 LOLBin（如 `powershell`）或常见 WinAPI 不足以单独归因同一团伙，需结合独特域名、IP、证书或自定义载荷佐证
- 若扫描触发 `skipped_reparse_points` 或 `scan_file_limit` 未知项，需明确评估跳过目录范围

**验证标准**：

- 关联结论中每一条共享指标均可回溯至至少 2 份真实文件的哈希与提取路径
- 产出的活动级 YARA/Sigma 规则在验证环境语法无误且不命中常规系统白名单文件

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 目录级批量初筛与跨文件关联 | `scan_sample_directory` | 防 Junction 穿透，输出 `evidence_id` 与 `ioc_json_path` |
| 分页浏览批量结果与关联图 | `inspect_analysis_view` | `facet="artifacts"` / `"shared_indicators"` / `"related_file_pairs"` |
| 合并 IOC 置信度分层 | `refine_ioc_sources` | 消费 `reverselab-ioc-v1` 并过滤低信号噪音 |
| 活动级 YARA 规则草案 | `make_yara_stub` | 基于合并 IOC 生成多特征 YARA 草案 |
| 活动级 Sigma 规则草案 | `make_sigma_stub` | 基于网络/注册表/LOLBin 证据生成多文档 Sigma YAML |
| 证据挂载与报告导出 | `case_attach_evidence` / `case_export_report` | 将 `ev_scan_*` 与未知项写入 Case 账本并导出溯源报告 |
