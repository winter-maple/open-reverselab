---
id: "windows/techniques/office-ole-ooxml-maldoc"
title: "Office OOXML/OLE2 恶意文档、MSI 与 PDF 静态逆向初筛"
title_en: "Office OOXML/OLE2 Malicious Document, MSI and PDF Static Triage"
summary: >
  在不打开 Office/PDF 阅读器、不触发远程模板或宏代码的前提下，静态拆解 OOXML
  （远程模板注入 TargetMode=External、vbaProject.bin、DDE、ActiveX）、MS-CFB OLE2/MSI
  复合文档目录流与 VBA 自动执行钩子，以及 PDF 危险动作（/JavaScript、/OpenAction、
  /Launch、/EmbeddedFile、/URI），形成可追溯的初始访问研判闭环。
summary_en: >
  Statically triage Office OOXML (external template/relationship injection, embedded
  vbaProject.bin, DDE, ActiveX), MS-CFB OLE2/MSI compound streams and VBA autoexec hooks,
  and PDF high-risk actions (/JavaScript, /OpenAction, /Launch, /EmbeddedFile, /URI)
  without opening documents or fetching remote payloads.
board: "windows"
category: "techniques"
signals:
  - "office"
  - "ooxml"
  - "ole2"
  - "vba"
  - "macro"
  - "docm"
  - "xlsm"
  - "docx"
  - "msi"
  - "pdf"
  - "remote template"
  - "template injection"
  - "dde"
  - "ms-msdt"
  - "恶意文档"
  - "宏病毒"
  - "模板注入"
  - "PDF 逆向"
keywords:
  - "OOXML external relationship"
  - "MS-CFB OLE2 directory stream"
  - "vbaProject.bin AutoOpen"
  - "Remote Template Injection"
  - "MSI CustomAction"
  - "PDF OpenAction JavaScript Launch"
mcp_tools:
  - "inspect_delivery_artifact"
  - "hash_file"
  - "inspect_analysis_view"
  - "re_autopilot_run"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["windows", "maldoc", "ooxml", "ole2", "vba", "msi", "pdf", "delivery"]
language: "zh-CN"
last_updated: "2026-12-25"
related_articles: []
---
# Office OOXML/OLE2 恶意文档、MSI 与 PDF 静态逆向初筛

## 场景

面对钓鱼投递的 Office 文档（`.docx`/`.docm`/`.xlsx`/`.xlsm`/`.doc`/`.xls`）、Windows 安装包（`.msi`）或可疑 `.pdf` 文档，需要在**零执行、不联网、不触发自动预览**的前提下，快速判定是否存在 VBA 宏、远程模板/外部 OLE 关系注入（如 `TargetMode="External"` 或 `ms-msdt:`）、DDE 字段命令、ActiveX/嵌入对象、MSI `CustomAction` 或 PDF `/JavaScript` / `/OpenAction` / `/Launch` 恶意动作。

## 输入信号

| 信号 | 指向 |
|---|---|
| ZIP 内含 `[Content_Types].xml` 且 `*.rels` 存在 `TargetMode="External"` | OOXML 远程模板注入 / 外部 OLE / Follina (`ms-msdt:`) 投递 |
| OOXML 内含 `vbaProject.bin` 或 OLE2 目录存在 `Macros` / `VBA` / `_VBA_PROJECT_CUR` | 内嵌 VBA 宏代码，重点核查 `AutoOpen` / `Workbook_Open` / `Shell` |
| `word/document.xml` 等 XML 含 `DDEAUTO` 或 `DDE` 字段 | 无宏 DDE 命令执行投递 |
| 魔数 `D0 CF 11 E0 A1 B1 1A E1`（MS-CFB）且含 `CustomAction` 或 `.msi` 后缀 | Windows Installer MSI 安装包，可能含内嵌 CAB 与脚本/DLL CustomAction |
| `%PDF-` 文档含 `/JavaScript`、`/JS`、`/OpenAction`、`/AA`、`/Launch`、`/EmbeddedFile` | PDF 自动触发脚本、外部命令启动或内嵌二阶段载荷 |

## 1. 零依赖统一静态初筛

直接使用 `open-reverselab inspect`、自治闭环 `open-reverselab auto` 或 MCP 工具 `inspect_delivery_artifact`，一次覆盖 OOXML、OLE2/MSI 与 PDF 四类投递载体：

```bash
# CLI 一键静态分析 Office/OLE2/MSI/PDF 文档
open-reverselab inspect samples/windows/report.docm --json
open-reverselab inspect samples/windows/statement.pdf --json

# 自动纳入 Case 调查账本并路由 windows 攻击网
open-reverselab auto samples/windows/report.docm --case maldoc-triage
```

在 Python 中直接提取外部关系、VBA 关键词、OLE 流与 PDF 动作：

```python
from pathlib import Path
from reverselab_core.adapters.maldoc import inspect_delivery_artifact

report = inspect_delivery_artifact(Path("samples/windows/report.docm"))
print("format:", report["format"], "risk:", report["risk_level"])
print("has_macros:", report["has_macros"])
print("external_relations:", report["external_relations"])
print("ole_streams:", report["ole_streams"][:10])
print("lolbins:", report["lolbins"], "urls:", report["urls"])
print("unknowns:", report["unknowns"])
```

## 2. 深度提取与解压缩（配合专业工具）

零依赖初筛定位高风险信号后，按文档格式进入定向提取阶段：

```bash
# 1. 提取 OOXML 外部关系与嵌入对象（零执行纯 Python）
python -c "import zipfile; z=zipfile.ZipFile('samples/windows/report.docm'); print([n for n in z.namelist() if n.endswith('.rels') or 'embeddings' in n or 'vbaProject' in n])"

# 2. 对检出 has_macros=True 的文档解压完整 VBA 源码与 p-code
olevba samples/windows/report.docm
pcodedmp samples/windows/report.docm

# 3. 对检出 /ObjStm 或 FlateDecode 流的 PDF 做流解压与 JS 提取
qpdf --qdf --object-streams=disable samples/windows/statement.pdf exports/windows/statement_unpacked.pdf
```

处理常见对抗手法时的注意点：

- **VBA Stomping**：源码被清空但保留编译后的 p-code，必须同时检查 `pcodedmp` 而不能只看 `olevba` 源码输出。
- **远程模板注入**：初始 `.docx` 本身不含任何宏（绕过多数静态宏查杀），真正的 `.dotm` 宏载荷托管在 `word/_rels/settings.xml.rels` 的 `attachedTemplate` 外部 URL 上。
- **MSI 载荷**：`CustomAction` 常调用内嵌 `Binary` 表中的 DLL 或 JScript/VBScript，提取出的 PE/DLL 应立即转入 `pe-reverse` 静态分析流程。

## 3. 攻击链 / 工作流

```text
拿到可疑 Office / MSI / PDF 文档
  → hash_file 记录原始哈希
  → inspect_delivery_artifact / open-reverselab inspect
      ├─ OOXML → 查 external_relations (TargetMode=External)、vbaProject.bin、DDE、embeddings
      ├─ OLE2 / MSI → 查 ole_streams、VBA 宏与自动执行关键词、CustomAction 与内嵌对象
      └─ PDF → 查 /OpenAction / /AA / /JavaScript / /Launch / /EmbeddedFile / /URI
  → inspect_analysis_view(source_ref=evidence_id, facet='external_relations') 切片核对
  → 提取落地载荷（VBA 脚本 / 嵌入 PE / MSI Binary / PDF EmbeddedFile）
      └─ 转交 pe-reverse（triage_pe / static_headless_analyze / make_yara_stub）
  → case_attach_evidence 固定证据 ID 并保留未解压缩流/远端载荷为 unknown
```

## 4. 证据与验证闭环

**观察到的**：

- 文档 MD5/SHA-256、容器格式（`ooxml` / `ole2` / `msi` / `pdf`）与风险分级
- 全部 `TargetMode="External"` 外部关系来源文件、关系类型与目标 URL
- MS-CFB 目录树中的存储/流名称、检出的 `vba_autoexec` / `vba_suspicious_apis`、LOLBins 与 PDF 动作计数
- `evidence_id` 与伴随 `unknowns`（如 `maldoc_vba_decompression`、`maldoc_external_payload`、`pdf_stream_decoding`）

**推断的**（需进一步验证）：

- 仅凭宏关键词或 `/OpenAction` 存在无法单独证明最终 C2 行为，需解压完整 VBA/JS 代码或获取远端模板后确认
- 加密 PDF（`/Encrypt`）或压缩对象流（`/ObjStm`）内的隐藏脚本在解压前须保持 `unknown` 状态

**验证标准**：

- 检出的每条外部模板 URL、宏自动执行入口或 PDF 动作均可在原始 `.rels` / OLE2 流 / PDF 对象编号中复现定位
- 落地二阶段载荷的哈希与分析结论已关联至同一 Case 账本

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 固定样本哈希 | `hash_file` | 记录原始文档完整性与大小 |
| 零依赖文档初筛 | `inspect_delivery_artifact` | 解析 OOXML/OLE2/MSI/PDF 结构、外部关系、VBA 线索与 PDF 动作并写账本 |
| 分面分页审查 | `inspect_analysis_view` | 传入 `evidence_id` 分页查看 `external_relations` / `ole_streams` / `indicators` |
| 一键自治闭环 | `re_autopilot_run` | 自动识别投递载体、路由 `windows` 攻击网并导出溯源报告 |
| 证据与未知项登记 | `case_attach_evidence` | 绑定 `evidence_id` 与未解压宏/远端载荷等 `unknowns` |
