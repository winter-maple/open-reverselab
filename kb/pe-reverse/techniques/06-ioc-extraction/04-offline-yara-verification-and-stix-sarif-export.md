---
id: "pe-reverse/06-ioc-extraction/04-offline-yara-verification-and-stix-sarif-export"
title: "零依赖离线 YARA 规则自验与 STIX 2.1 / SARIF 2.1.0 标准导出闭环"
title_en: "Zero-Dependency Offline YARA Self-Verification & STIX 2.1 / SARIF 2.1.0 Standard Export"
summary: >
  打通检测工程与情报交付的最后闭环：在不依赖本地 libyara 编译扩展的前提下，使用纯 Python YARA-lite
  引擎对新生成的 .yar 规则执行语法校验、单样本自验与防 Junction 穿透目录扫描（支持文本修饰符、
  含通配符/跳跃的 Hex 字节模式、正则、条件表达式与基于零依赖 PE 解析器的 pe.imports()），并将 IOC
  与 Case 调查账本一键导出为工业标准 STIX 2.1 Bundle（对接 OpenCTI/MISP）与 SARIF 2.1.0
  （对接 GitHub Security / CI）。
summary_en: >
  Closes the offline detection-engineering and threat-intelligence delivery loop without
  native `libyara`: validates and matches `.yar` rules (text modifiers, wildcard/jump hex
  patterns, regexes, condition expressions, and native `pe.imports()`) against single samples
  or junction-safe directories, and exports IOCs and Case ledgers into deterministic STIX 2.1
  Bundles and SARIF 2.1.0 logs.
board: "pe-reverse"
category: "06-ioc-extraction"
signals:
  - "yara verify"
  - "yara self-verify"
  - "yara matcher"
  - "offline yara"
  - "stix"
  - "stix 2.1"
  - "stix bundle"
  - "sarif"
  - "sarif 2.1.0"
  - "opencti"
  - "misp"
  - "规则自验"
  - "离线匹配"
  - "标准导出"
keywords:
  - "offline pure-Python YARA matcher and self-verifier"
  - "YARA pe.imports verification without libyara"
  - "STIX 2.1 Bundle IOC export for OpenCTI MISP"
  - "SARIF 2.1.0 case investigation ledger export"
mcp_tools:
  - "verify_yara_rule"
  - "make_yara_stub"
  - "scan_sample_directory"
  - "case_export_report"
  - "inspect_analysis_view"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["YARA", "rule-verification", "STIX-2.1", "SARIF-2.1.0", "detection-engineering", "IOC"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles: []
---
# 零依赖离线 YARA 规则自验与 STIX 2.1 / SARIF 2.1.0 标准导出闭环

## 场景

生成检测规则与分析报告后，实战中最容易出现两类「半闭环」问题：

1. **盲写 YARA 规则未自验**：规则草案生成后因大小写修饰、UTF-16LE（`wide`）、魔数或 `pe.imports()` 名称偏差导致实际无法命中目标样本，或条件过宽误报良性文件，而在轻量化环境/CI 中往往未安装 `yara-python` / `libyara`。
2. **情报与缺陷格式孤岛**：分析结论与 IOC 仅停留在自定义 JSON/Markdown，无法直接导入 OpenCTI / MISP（需要 **STIX 2.1 Bundle**）或 GitHub Code Scanning / IDE 问题面板（需要 **SARIF 2.1.0**）。

Open-ReverseLab 提供纯 Python 零依赖离线闭环：**提取 IOC → 生成 YARA → 离线自验命中（正样本命中 + 负样本不误报）→ 一键导出 STIX 2.1 与 SARIF 2.1.0**。

## 输入信号

| 信号 | 指向 |
|---|---|
| 刚通过 `open-reverselab ioc --yara` 或 `make_yara_stub` 生成 `.yar` 规则草案 | 立即调用 `open-reverselab yara` 或 `verify_yara_rule` 执行离线正/负样本自验 |
| 需向 CTI 平台（OpenCTI / MISP / TAXII）交付跨样本 IOC 关系图 | 使用 `--stix <bundle.json>` 或 `scan_sample_directory(write_stix=True)` 导出 STIX 2.1 Bundle |
| 需将 Case 调查账本（已证实发现、反幻觉隔离告警与未解缺口）接入 CI / GitHub Security | 使用 `case <slug> --report-sarif-out <out.sarif.json>` 或 `case_export_report(include_sarif=True)` |

## 1. 离线 YARA 规则自验与目录扫描（CLI 与 Python）

```bash
# 1) 提取 IOC、生成 YARA 规则、立即离线自验命中并同步导出 STIX 2.1 Bundle
open-reverselab ioc samples/implant.exe --yara exports/implant.yar --verify-yara --stix exports/implant.stix.json --case inc-det

# 2) 使用第 16 个零克隆 CLI 子命令对单样本或目录离线扫描验证（防 NTFS Junction 穿透）
open-reverselab yara exports/implant.yar samples/implant.exe --case inc-det --json
open-reverselab yara exports/implant.yar samples/incident_dir/ --json

# 3) 多样本目录关联并同时产出 STIX 2.1 Bundle
open-reverselab scan samples/incident_dir/ --stix exports/campaign.stix.json --yara exports/campaign.yar

# 4) 从 Case 账本导出 SARIF 2.1.0（对接 GitHub Security / IDE）与交互式 HTML 报告
open-reverselab case inc-det --report-sarif-out reports/inc-det.sarif.json --json
```

Python 侧直接调用零依赖校验与导出接口：

```python
from pathlib import Path
from reverselab_core.ioc import extract_iocs_from_artifact, render_yara_stub
from reverselab_core.standards_export import export_sarif_log, export_stix_bundle
from reverselab_core.yara_eval import evaluate_yara_bytes, verify_yara_rule_file

sample = Path("samples/implant.exe")
ioc_payload = extract_iocs_from_artifact(sample)
yara_text = render_yara_stub(ioc_payload)

# 1) 零依赖离线自验（支持 ascii/wide/nocase/fullword/xor、Hex 通配符/跳跃、pe.imports()）
eval_res = evaluate_yara_bytes(yara_text, sample.read_bytes(), filename=sample.name)
assert eval_res["syntax_valid"] and eval_res["matched"]

# 2) STIX 2.1 Bundle（identity + malware + indicator + indicates relationship + note）
stix_bundle = export_stix_bundle(ioc_payload)
print("STIX objects:", len(stix_bundle["objects"]), "bundle_id:", stix_bundle["id"])

# 3) 针对整个规则文件与目录做离线验证
dir_res = verify_yara_rule_file(Path("exports/implant.yar"), Path("samples/incident_dir"))
print("Matched targets:", dir_res["matched_targets"], "/", dir_res["targets_scanned"])
```

## 2. 工作流闭环

```text
样本 / 活动目录 / Case 调查账本
  ├─ open-reverselab ioc --yara --verify-yara --stix
  │    ├─ 提取 reverselab-ioc-v1（过滤 note_only 与本地回环地址）
  │    ├─ 生成格式感知 YARA 规则草案（.yar）
  │    ├─ 零依赖离线自验（open-reverselab yara / MCP: verify_yara_rule）
  │    └─ 导出标准 STIX 2.1 Bundle（identity + malware + indicator + indicates relationship）
  ├─ open-reverselab yara <rule.yar> <dir/>（防 Junction 穿透目录扫描，产出 ev_yara_*）
  └─ open-reverselab case <slug> --report-sarif-out / MCP: case_export_report(include_sarif=True)
       └─ 导出标准 SARIF 2.1.0（已证实发现 + 反幻觉隔离告警 + 未解缺口，剥离宿主机绝对路径）
```

## 3. 离线匹配边界与标准规范保障

1. **零 `eval()` 递归下降求值器**：`reverselab_core/yara_eval.py` 采用词法分析 + 递归下降 AST 求值，限定规则体积（1 MiB）、单目标大小（32 MiB）、Hex 跳跃上限（4096 字节）与表达式深度（64 层）；若规则导入未实现的外部 YARA 模块（如 `cuckoo`/`dotnet`），显式写入 `unknowns[scope="yara_unsupported_module"]` 而不静默放行。
2. **STIX 2.1 噪声过滤与确定性 UUIDv5**：自动剔除 `note_only` 未证实条目与 RFC1918/回环本地地址，按规范转义 STIX Patterning 字符串字面量，并基于内容生成确定性 UUIDv5，便于重复导入 OpenCTI/MISP 去重。
3. **SARIF 2.1.0 隐私边界与反幻觉映射**：将已证实发现映射为 `RLAB-HYP-CONFIRMED`、被反幻觉守卫隔离的伪造声明映射为高危错误 `RLAB-CLAIM-QUARANTINED`、未解覆盖缺口映射为 `RLAB-UNK-OPEN`，并剥离宿主机绝对路径以防路径泄露。

## 4. 证据与验证闭环

**观察到的**：

- `evidence_id`（`ev_yara_*`）、`syntax_valid`、`matched`、`matched_rules[]`、每条命中字符串的偏移列表（`offsets_hex`）以及 `evaluated_pe_imports[]`
- STIX 2.1 Bundle 中 `type == "bundle"`、每个 `indicator` 的 `pattern_type == "stix"` 与指向 `malware` 对象的 `indicates` `relationship`
- SARIF 2.1.0 日志中 `version == "2.1.0"`、`runs[0].invocations[0].executionSuccessful` 与每条 `result.properties.evidence_ids`

**推断的**（需进一步验证）：

- 离线 YARA-lite 覆盖标准文本/Hex/正则与 `pe` 模块核心函数，但复杂自定义模块或全量企业级内存回溯扫描仍应在生产部署前使用原生 `libyara` / `yara-x` 复核性能与兼容性

**验证标准**：

- 正样本自验返回 `matched == True` 且 `matched_rules` 包含目标规则名，对无关良性文件/空白二进制返回 `matched == False`
- 导出的 STIX 2.1 JSON 与 SARIF 2.1.0 JSON 可被标准 JSON 解析器无错读取，且 SARIF `artifactLocation.uri` 不含宿主机绝对路径

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| 生成 YARA 规则草案 | `make_yara_stub` | 输出 `.yar` 规则路径（接线直连 `verify_yara_rule`） |
| 离线 YARA 语法校验与规则自验 | `verify_yara_rule` | 校验并匹配单样本或防 Junction 目录，产出 `ev_yara_*` 记入证据账本 |
| 分页查看匹配详情 | `inspect_analysis_view` | 按 `rules` 分面切片查看各字符串命中偏移与 `pe.imports()` 求值明细 |
| 目录扫描并导出 STIX 2.1 | `scan_sample_directory` | 设置 `write_stix=True` 同步产出活动级 STIX 2.1 Bundle JSON |
| 导出多格式 Case 报告 | `case_export_report` | 设置 `include_sarif=True`（及 `include_html=True`）同步产出 SARIF 2.1.0 与离线 HTML 报告 |
| 证据固化 | `case_attach_evidence` | 将规则自验 `evidence_id` 绑定至 Case 调查账本 |
