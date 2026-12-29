---
id: "pe-reverse/02-pe-structure/03-pe-resources-authenticode"
title: "PE 资源目录（.rsrc）与 Authenticode PKCS#7 签名取证分析"
title_en: "PE Resource Directory (.rsrc) and Authenticode PKCS#7 Signature Forensics"
summary: >
  零依赖纯静态解析 PE DataDirectory[2]（RT_VERSION 版本元数据、RT_MANIFEST UAC 提权声明、
  RT_RCDATA/自定义高熵与内嵌载荷资源）与 DataDirectory[4]（WIN_CERTIFICATE + ASN.1 DER PKCS#7
  X.509 签名者链与证书表尾部填充膨胀异常），精准识别文件名伪装（OriginalFilename 失配）、
  隐蔽资源载荷及 CVE-2013-3900 类签名填充绕过。
summary_en: >
  Zero-dependency static analysis of PE DataDirectory[2] (RT_VERSION metadata,
  RT_MANIFEST UAC privilege escalation flags, RT_RCDATA high-entropy or embedded
  payloads) and DataDirectory[4] (WIN_CERTIFICATE + ASN.1 DER PKCS#7 X.509 signer
  chains and certificate-table trailing padding bloat anomalies).
board: "pe-reverse"
category: "02-pe-structure"
signals:
  - "pe resources"
  - "rt_version"
  - "rt_manifest"
  - "rt_rcdata"
  - "vs_versioninfo"
  - "originalfilename"
  - "masquerade"
  - "authenticode"
  - "win_certificate"
  - "pkcs7"
  - "cert_table_padding_bloat"
  - "autoelevate"
  - "资源目录"
  - "数字签名"
  - "证书填充"
keywords:
  - "PE resource directory"
  - "RT_VERSION masquerading"
  - "RT_MANIFEST requireAdministrator autoElevate"
  - "Authenticode PKCS#7 ASN.1 DER"
  - "WIN_CERTIFICATE padding bloat"
  - "embedded RCDATA payload"
mcp_tools:
  - "triage_pe"
  - "re_autopilot_run"
  - "carve_payloads_from_dump"
  - "scan_sample_directory"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["PE", "resources", "authenticode", "PKCS7", "masquerading", "forensics"]
language: "zh-CN"
last_updated: "2026-12-29"
related_articles: []
---
# PE 资源目录（.rsrc）与 Authenticode PKCS#7 签名取证分析

## 场景

Windows 恶意样本、伪装系统进程（Masquerading）与 Dropper 频繁滥用 PE 的两个辅助数据目录：
1. **`DataDirectory[2]`（`.rsrc` 资源目录）**：伪造微软/厂商 `RT_VERSION`（`VS_VERSIONINFO`）欺骗人工初筛，或在 `RT_MANIFEST` 中声明 `requireAdministrator` / `autoElevate` 触发 UAC 提权，或将加密/压缩的第二阶段 PE 藏入 `RT_RCDATA` 与自定义命名资源。
2. **`DataDirectory[4]`（`Security Directory` / `WIN_CERTIFICATE`）**：注意该目录记录的是**文件偏移**而非 RVA；攻击者常伪造自签名证书、沿用弱 SHA-1 摘要，或在 PKCS#7 DER 结构尾部追加大量未参与哈希校验的填充字节（Cert-Table Bloat / CVE-2013-3900 变体）以隐藏配置或绕过沙箱体积阈值。

## 输入信号

| 信号 | 指向 |
|---|---|
| `RT_VERSION` 中的 `OriginalFilename` 与磁盘文件名不一致（如 `mimikatz.exe` 伪装为 `svchost.exe`） | 明确的文件名伪装（Masquerading）线索 |
| `RT_MANIFEST` 含 `requireAdministrator`、`uiAccess="true"` 或 `<autoElevate>true</autoElevate>` | UAC 提权请求或 UAC Bypass 劫持面 |
| `RT_RCDATA` 或自定义资源熵值 ≥ 7.0 或头字节命中 `MZ`/`PK`/`7z`/`zlib` | 资源内嵌加密载荷或第二阶段 Dropper |
| `DataDirectory[4]` 存在但 `trailing_padding_bytes > 16` 或 `malformed_der` / `non_pkcs7` | 证书表膨胀免杀、载荷藏匿或签名结构篡改 |

## 1. 零依赖提取 `.rsrc` 与 Authenticode ASN.1 DER 结构

无需外部 OpenSSL 或 `cryptography` 依赖，直接通过 `open-reverselab inspect` 或 Python 核心 API 提取完整结构：

```bash
# 零依赖检查 PE 资源表（RT_VERSION/RT_MANIFEST/RT_RCDATA）与 Authenticode PKCS#7 异常
open-reverselab inspect samples/suspect.exe --json

# 跳过外层 PE 头（--skip-self），直接从 .rsrc / Overlay / 证书尾部提取原始、zlib 或单字节 XOR 载荷
open-reverselab carve samples/suspect.exe --skip-self --xor --zlib --out-dir exports/carved --inspect
```

Python 侧直接调用零依赖解析器核验伪装与签名链：

```python
from pathlib import Path
from reverselab_core.adapters.pe import inspect_pe

info = inspect_pe(Path("samples/suspect.exe"))
rsrc = info["resources"]
auth = info["authenticode"]

print("VersionInfo:", rsrc["version_info"].get("OriginalFilename"), "Masquerade:", rsrc["masquerade_suspected"])
print("UAC Manifest:", rsrc["manifest"])
print("Suspicious Resources:", rsrc["suspicious_resources"])
print("Authenticode:", auth["signer_cn"], auth["digest_algorithms"], "Padding:", auth["trailing_padding_bytes"], "Anomalies:", auth["anomalies"])
```

## 2. 深入核验资源载荷与证书链完整性

1. **资源提取与脱壳**：针对 `suspicious_resources[]` 中标注 `embedded_pe` / `embedded_zip` 或 `high_entropy` 的条目，依据 `offset_hex` 与 `size` 切片，或直接使用 `open-reverselab carve --skip-self --xor --zlib` 自动提取并触发二次适配分析。
2. **证书链与填充核验**：静态 DER 解析仅恢复证书字段与结构异常（不会联网吊销校验证书信任链），若发现 `cert_table_padding_bloat` 应直接检查 `authenticode.offset + authenticode.size - trailing_padding_bytes` 起的尾部字节是否包含配置或加密载荷；在线/离线验签可在隔离 Windows 主机用 `signtool verify /pa /v` 或 PowerShell `Get-AuthenticodeSignature` 复核。

## 3. 攻击链 / 工作流

```text
拿到可疑 PE 样本
  → inspect_pe / triage_pe / re_autopilot_run
      ├─ DataDirectory[2] (.rsrc)
      │   ├─ RT_VERSION → 比对 OriginalFilename 与磁盘文件名（Masquerading）
      │   ├─ RT_MANIFEST → 检查 requireAdministrator / uiAccess / autoElevate
      │   └─ RT_RCDATA / 高熵资源 → open-reverselab carve --skip-self --xor --zlib
      └─ DataDirectory[4] (Authenticode)
          ├─ WIN_CERTIFICATE + ASN.1 DER → 提取叶子证书 CN/O、摘要算法与时间戳
          └─ 检出 cert_table_padding_bloat / malformed_der → 切片检查隐藏尾部载荷
  → 提取 IOC / YARA / Sigma 并挂载至 Case Ledger 导出溯源报告
```

## 4. 证据与验证闭环

**观察到的**：

- `resources.version_info` 中的 `OriginalFilename`、`CompanyName`、`ProductName` 及 `masquerade_suspected` 判定依据
- `resources.manifest` 中的 `execution_level`、`ui_access`、`auto_elevate`
- `resources.suspicious_resources[]` 中每个资源的文件偏移、大小、SHA-256、熵值与内嵌魔数
- `authenticode` 的 `signer_cn`、`digest_algorithms`、`has_timestamp`、`trailing_padding_bytes` 与 `anomalies[]`

**推断的**（需进一步验证）：

- 静态 DER 中存在合法厂商名称并不代表密码学签名有效（可能被篡改或复用自签名证书），需在隔离环境使用 WinVerifyTrust / `signtool` 核验证书链与 Authenticode 哈希
- 仅文件名与 `OriginalFilename` 不同有时见于合法重命名封装器，需结合签名状态、导入表与行为证据综合定性

**验证标准**：

- 疑似隐藏载荷经 `carve` 提取后具备有效魔数、独立 SHA-256 并能被对应适配器解析
- 所有伪装与签名异常结论均绑定已登记的 `evidence_id`

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 零依赖 PE 资源与 Authenticode 初筛 | `triage_pe` / `re_autopilot_run` | 自动解析 `.rsrc`、`RT_VERSION`、`RT_MANIFEST` 与 `WIN_CERTIFICATE` DER 异常 |
| 提取 `.rsrc` / Overlay / 尾部隐藏载荷 | `carve_payloads_from_dump` | 支持原始、zlib/gzip 与单字节 XOR PE/ELF/DEX/Mach-O/ZIP 载荷提取 |
| 批量活动关联 | `scan_sample_directory` | 将伪装标签、签名异常与同目录其他样本共享指标聚类 |
| 案件账本与报告 | `case_attach_evidence` / `case_export_report` | 绑定证据 ID 与未知项，输出带溯源表的 Markdown 报告 |
