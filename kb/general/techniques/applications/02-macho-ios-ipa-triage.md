---
id: "general/applications/02-macho-ios-ipa-triage"
title: "Mach-O 与 iOS IPA 静态初筛：FairPlay 与 Entitlements"
title_en: "Mach-O and iOS IPA Static Triage: FairPlay and Entitlements"
summary: >
  零依赖静态解析 Mach-O 32/64、Universal Fat 二进制与 iOS .ipa 安装包：检查架构切片、
  PIE/栈执行加固标志、LC_ENCRYPTION_INFO FairPlay 加密状态（cryptid）、ObjC/Swift
  元数据节与代码签名 XML Entitlements 高危权限。
summary_en: >
  Zero-dependency static analysis of Mach-O 32/64, Universal Fat binaries, and iOS .ipa
  archives: inspect architecture slices, PIE/stack hardening flags, FairPlay encryption
  (cryptid), ObjC/Swift sections, and embedded code-signature XML entitlements.
board: "general"
category: "applications"
signals:
  - "mach-o"
  - "macho"
  - "ipa"
  - "ios"
  - "entitlements"
  - "fairplay"
  - "cryptid"
  - "lc_encryption_info"
  - "universal fat"
  - "objc"
  - "swift"
  - "frida-ios-dump"
  - "iOS 逆向"
  - "签名权限"
keywords:
  - "Mach-O 64"
  - "Universal Fat binary"
  - "iOS IPA Info.plist"
  - "FairPlay cryptid"
  - "LC_CODE_SIGNATURE"
  - "Entitlements plist"
  - "ObjC metadata"
  - "Swift metadata"
mcp_tools:
  - "triage_macho"
  - "hash_file"
  - "inspect_analysis_view"
  - "static_headless_analyze"
  - "re_autopilot_run"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["macho", "ios", "ipa", "fairplay", "entitlements"]
language: "zh-CN"
last_updated: "2026-12-23"
related_articles: []
---
# Mach-O 与 iOS IPA 静态初筛：FairPlay 与 Entitlements

## 场景

拿到 macOS 可执行文件、动态库（`.dylib`）、Universal Fat 多架构二进制或 iOS `.ipa` 安装包。在进入 IDA/Ghidra 或真机 Frida Hook 前，需要快速确定架构切片、是否开启 FairPlay 加密（`cryptid != 0`）、是否包含 ObjC/Swift 运行时节、加载了哪些动态库，以及代码签名里是否携带高危 Entitlements。

## 输入信号

| 信号 | 指向 |
|---|---|
| 魔数为 `0xFEEDFACE` / `0xFEEDFACF` 或大小端反转 | 单架构 Mach-O 32/64 |
| 魔数为 `0xCAFEBABE` / `0xCAFEBABF`（且切片数合理） | Universal Fat 多架构镜像 |
| ZIP 内包含 `Payload/*.app/Info.plist` | iOS `.ipa` 应用包 |
| `LC_ENCRYPTION_INFO(_64)` 中 `cryptid != 0` | App Store FairPlay 加密，需先砸壳 |
| 签名 SuperBlob 中出现 `get-task-allow` / `allow-jit` / `disable-library-validation` | 可调试或放宽签名约束的高危 Entitlements |
| 存在 `__objc_classlist` 或 `__swift5_types` 节 | ObjC / Swift 语言运行时 |

## 1. 零依赖静态初筛

无需 macOS 宿主机或 `otool`/`codesign`，直接通过 CLI 或 MCP 调用 `triage_macho`：

```bash
# 直接分析 Mach-O / Universal Fat / iOS .ipa
open-reverselab inspect samples/general/app.ipa --json

# 自动写入 Case 证据账本并路由攻击网
open-reverselab auto samples/general/app.ipa --case ios-triage-demo
```

Python 脚本快速抽取 FairPlay 与 Entitlements 摘要：

```python
from pathlib import Path
from reverselab_core.macho_inspect import inspect_macho

res = inspect_macho(Path("samples/general/app.ipa"))
primary = res["primary"]
print("format:", res["format"], "archs:", res["archs"])
print("hardening:", primary["hardening"])
print("fairplay:", primary["encryption"])
print("dangerous_entitlements:", primary["dangerous_entitlements"])
```

## 2. FairPlay 砸壳与后续分析

当 `primary["encryption"]["encrypted"]` 为 `True`（即 `cryptid != 0`）时，静态反汇编 `__TEXT` 代码段会看到高熵密文，必须先在测试设备解密后回灌静态后端：

```bash
# 1. 真机砸壳（frida-ios-dump）
python3 dump.py -o decrypted.ipa com.example.target

# 2. 对砸壳后的主二进制复核 cryptid == 0
open-reverselab inspect decrypted_main_bin --json
```

对于未加密的 macOS/iOS Mach-O：

- **ObjC**：优先关注 `__objc_classname`、`__objc_methname` 与 `class-dump` / IDA ObjC 类型信息
- **Swift**：结合 `swift-demangle` 与 `__swift5_types` 恢复类型结构
- **动态注入**：若存在 `com.apple.security.cs.disable-library-validation` 或 `get-task-allow`，重点核查 dylib 加载与 `LC_RPATH` 搜索路径

## 3. 攻击链 / 工作流

```text
拿到 Mach-O / dylib / IPA
  → hash_file 固定哈希
  → triage_macho 解析架构切片、PIE/签名、FairPlay 与 Entitlements
      ├─ cryptid != 0 → 标记 unknown → 真机 frida-ios-dump 砸壳 → 重新初筛
      └─ cryptid == 0 → 查 ObjC/Swift 节与危险 Entitlements
            → inspect_analysis_view 分页查看 slices / segments / dylibs
            → static_headless_analyze 反编译关键鉴权与加密函数
  → case_attach_evidence 记录证据 ID 与结论边界
```

## 4. 证据与验证闭环

**观察到的**：

- 文件 SHA-256、容器类型（`macho` / `fat` / `ipa`）与全部 CPU 架构切片
- `PIE`、`allow_stack_exec`、`code_signed` 等头部标志
- `LC_ENCRYPTION_INFO(_64)` 的 `cryptoff`、`cryptsize`、`cryptid`
- 代码签名 XML Entitlements 键值列表与命中高危项
- 关联的 `evidence_id`

**推断的**（需进一步验证）：

- 仅凭 `dangerous_entitlements` 判断实际可利用性（需结合运行环境、TCC 与沙箱策略核实）
- 加密切片内部的业务逻辑（砸壳前记为 `unknown`）

**验证标准**：

- 砸壳后 `triage_macho` 报告 `cryptid == 0` 且 `encryption.encrypted == False`
- 关键 ObjC/Swift 方法名与静态反编译地址一致

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 记录样本哈希 | `hash_file` | 固定原始 Mach-O / IPA 完整性 |
| 静态初筛 | `triage_macho` | 解析头结构、Load Commands、FairPlay 与 Entitlements |
| 切片分页浏览 | `inspect_analysis_view` | 传入 `evidence_id` 按 `slices` / `segments` / `dylibs` 查看 |
| 深度反编译 | `static_headless_analyze` | 未加密切片进入 IDA / Ghidra 摘要分析 |
| 一键自治闭环 | `re_autopilot_run` | 串联适配、KB 路由、Case 落盘与报告导出 |
| 证据挂载 | `case_attach_evidence` | 登记 `evidence_id` 与未解 `unknowns` |
