---
id: "apk-reverse/02-native/08-il2cpp-global-metadata-and-flutter-snapshot"
title: "Unity IL2CPP global-metadata.dat 与 Flutter Dart AOT Snapshot 零依赖静态分析"
title_en: "Zero-Dependency Unity IL2CPP global-metadata.dat & Flutter Dart AOT Snapshot Analysis"
summary: >
  零依赖纯静态解析移动端跨平台核心元数据：支持 Unity IL2CPP global-metadata.dat
  （v16–v31 魔数 0xFAB11BAF 校验、加密/自定义头检测、字符串字面量表、程序集/类型/方法定义表
  自适应步长恢复与可疑安全/网络方法筛查）与 Flutter libapp.so/App Dart VM AOT Snapshot
  （0xF5F5DCDC 版本哈希、特性标志、用户 Dart 包 URI 与 BoringSSL TLS 校验线索）。
summary_en: >
  Zero-dependency static analysis for cross-platform mobile runtime metadata:
  Unity IL2CPP `global-metadata.dat` (v16-v31 `0xFAB11BAF` validation,
  encrypted-header detection, string literals, assemblies, types, methods with
  validated stride probing) and Flutter `libapp.so`/`App` Dart VM AOT snapshots
  (`0xF5F5DCDC` version hash, build features, app `package:` URIs, and BoringSSL hints).
board: "apk-reverse"
category: "02-native"
signals:
  - "global-metadata.dat"
  - "il2cpp metadata"
  - "0xFAB11BAF"
  - "Unity IL2CPP"
  - "Assembly-CSharp.dll"
  - "libil2cpp.so"
  - "MetadataLoader"
  - "dart snapshot"
  - "0xF5F5DCDC"
  - "flutter snapshot"
  - "libapp.so"
  - "product mode"
  - "IL2CPP 元数据"
  - "Flutter 快照"
keywords:
  - "Unity IL2CPP global-metadata.dat parser"
  - "Il2CppStringLiteral Il2CppTypeDefinition Il2CppMethodDefinition"
  - "encrypted global-metadata.dat detection"
  - "Flutter Dart VM AOT snapshot 0xF5F5DCDC"
  - "APK XAPK IPA mobile runtime triage"
mcp_tools:
  - "inspect_il2cpp_metadata"
  - "triage_apk"
  - "triage_macho"
  - "re_autopilot_run"
  - "inspect_analysis_view"
  - "case_attach_evidence"
  - "case_export_report"
difficulty: "intermediate"
tags: ["il2cpp", "global-metadata", "unity", "flutter", "dart-aot", "apk", "ipa"]
language: "zh-CN"
last_updated: "2027-01-02"
related_articles:
  - "apk-reverse/02-native/01-il2cpp-offset-discovery"
  - "apk-reverse/02-native/07-flutter-dart-aot-reverse"
---
# Unity IL2CPP global-metadata.dat 与 Flutter Dart AOT Snapshot 零依赖静态分析

## 场景

大量 Android APK/XAPK 与 iOS IPA 游戏及跨平台应用采用 **Unity IL2CPP** 或 **Flutter Dart AOT** 编译：

1. **Unity IL2CPP**：C# 逻辑编译进 `libil2cpp.so`（iOS 为 `UnityFramework`），而所有程序集名（如 `Assembly-CSharp.dll`）、命名空间、类、方法名与明文字符串字面量集中保存在 `assets/bin/Data/Managed/Metadata/global-metadata.dat`（iOS 在 `Data/Managed/Metadata/global-metadata.dat`）。
2. **Flutter Dart AOT**：Dart 代码提前编译到 `lib/<abi>/libapp.so`（iOS 为 `Frameworks/App.framework/App`），其中包含 `_kDartVmSnapshotData` / `_kDartIsolateSnapshotData` 快照头（魔数 `0xF5F5DCDC`）、32 位十六进制引擎版本哈希、构建特性标志及嵌入的 `package:<app>/...dart` 源码路径。

在不部署 Unity / Il2CppDumper / blutter 或真机环境的前提下，可通过零依赖静态解析在数秒内完成结构化初筛与目标方法定位。

## 输入信号

| 信号 | 指向 |
|---|---|
| APK/IPA 中存在 `global-metadata.dat` 且前 4 字节为 `af 1b b1 fa`（`0xFAB11BAF`） | 标准明文 Unity IL2CPP 元数据（v16–v31），可直接恢复程序集、类型、方法与字面量 |
| 存在 `global-metadata.dat` 但前 4 字节非 `0xFAB11BAF` 且熵值偏高 | 加密或自定义魔数/XOR 保护的 IL2CPP 元数据，需动态在 `MetadataLoader::LoadMetadataFile` 处 dump |
| `libapp.so` 或 `App` 含 `f5 f5 dc dc`（`0xF5F5DCDC`）与 32 位十六进制哈希 | Flutter Dart VM AOT Snapshot，可提取 `version_hash`、构建模式（`product`/`null-safety`/`compressed-pointers`）及用户 `package:` URI |

## 1. 零依赖一键解析（CLI 与 Python）

```bash
# 1) 直接解析独立 global-metadata.dat 或 libapp.so / Dart Snapshot
open-reverselab inspect samples/global-metadata.dat --json
open-reverselab inspect samples/libapp.so --adapter il2cpp --json

# 2) 解析完整 APK/XAPK 或 iOS IPA（自动内嵌解析 global-metadata.dat 与 libapp.so）
open-reverselab inspect samples/game.apk --json
open-reverselab auto samples/global-metadata.dat --case unity-audit
```

Python 侧直接调用零依赖解析引擎：

```python
from pathlib import Path
from reverselab_core.adapters.il2cpp import inspect_il2cpp_metadata

res = inspect_il2cpp_metadata(Path("samples/global-metadata.dat"))
if res["is_il2cpp_metadata"]:
    print("IL2CPP version:", res["metadata_version"], "user assemblies:", res["user_assemblies"])
    print("Suspicious methods:", res["suspicious_methods"][:10])
    print("URLs:", res["urls"])
elif res["encrypted_or_obfuscated"]:
    print("Encrypted metadata! header:", res["header_magic_hex"], "entropy:", res["entropy"])
elif res["is_flutter_snapshot"]:
    snap = res["flutter_snapshot"]
    print("Dart snapshot hash:", snap["primary_version_hash"], "app packages:", snap["app_packages"])
```

## 2. 加密 `global-metadata.dat` 的 Frida 内存提取模板

当静态解析返回 `encrypted_or_obfuscated=true` 与 `il2cpp_metadata` 未知项时，可在真机/模拟器拦截 `MetadataLoader::LoadMetadataFile` 或搜索已解密的 `0xFAB11BAF` 内存页：

```javascript
// Frida: 扫描已加载内存中的明文 IL2CPP global-metadata.dat (0xFAB11BAF)
Process.enumerateRanges('r--').forEach(function (range) {
  if (range.size < 0x10000) return;
  Memory.scan(range.base, range.size, 'af 1b b1 fa', {
    onMatch: function (address) {
      const ver = address.add(4).readU32();
      if (ver >= 16 && ver <= 35) {
        console.log('[+] Decrypted global-metadata.dat candidate @ ' + address + ' (v' + ver + ')');
      }
    },
    onComplete: function () {}
  });
});
```

## 3. 工作流闭环

```text
APK / XAPK / IPA / global-metadata.dat / libapp.so
  ├─ inspect_il2cpp_metadata (或 triage_apk / triage_macho 自动触发)
  │    ├─ 明文 IL2CPP → user_assemblies + type_definitions + method_definitions + suspicious_methods + string_literals
  │    ├─ 加密 IL2CPP → encrypted_or_obfuscated=true + unknowns(il2cpp_metadata) → Frida dump MetadataLoader
  │    └─ Flutter AOT → version_hash + features(product/null-safety) + app_packages + app_dart_uris + TLS hints
  ├─ inspect_analysis_view(evidence_id, facet="method_definitions")
  └─ case_attach_evidence → case_export_report(include_html=True)
```

## 4. 证据与验证闭环

**观察到的**：

- `global-metadata.dat` 的魔数（`0xFAB11BAF`）、元数据版本号（`metadata_version`）、自适应验证通过的表步长（`table_strides`）、用户程序集（`user_assemblies`）、全限定方法名（`Namespace.Type::Method`）与字符串字面量 URL/密钥
- Flutter `libapp.so` 快照偏移、32 字节 `version_hash`、`kind`（`FullAOT`）、特性列表（如 `product`、`compressed-pointers`）及分离后的用户 `app_packages` / `app_dart_uris`
- 当文件头不匹配标准魔数时输出的 `header_magic_hex`、`entropy` 及 `unknowns[scope="il2cpp_metadata"]`

**推断的**（需进一步验证）：

- `global-metadata.dat` 仅保存符号与字符串元数据，不含机器码实现；定位高风险方法（如 `AuthClient::DecryptConfig`）后仍需结合 `libil2cpp.so` 函数 RVA 与反编译结果确认具体逻辑
- Flutter `product` 模式会剥离 Dart VM Service 与符号表，仅凭 `app_dart_uris` 不能直接推断运行时加密细节，需使用 `blutter` 或 BoringSSL Hook 实测验证

**验证标准**：

- 使用 `table_strides` 与头偏移手动核验 `#string` 池与 `Il2CppStringLiteral` 偏移切片，应与报告恢复的 `user_assemblies`、`suspicious_methods` 和 `urls` 完全一致
- 对加密元数据样本执行 Frida dump 后，将 dump 产物再次送入 `open-reverselab inspect` 应从 `encrypted_or_obfuscated=true` 转为 `is_il2cpp_metadata=true`

## MCP 工具映射

| 步骤 | MCP 工具 | 说明 |
|---|---|---|
| IL2CPP / Flutter 元数据初筛 | `inspect_il2cpp_metadata` | 零依赖静态解析 `global-metadata.dat` 或 `libapp.so` 并写入 `evidence_ledger` |
| 移动端整包联动分析 | `triage_apk` / `triage_macho` | 解析 APK/XAPK/IPA 时自动提取内嵌 IL2CPP 元数据与 Flutter 快照 |
| 自治闭环编排 | `re_autopilot_run` | 自动识别 `global-metadata.dat` / `libapp.so`，路由 KB 并落盘 Case 账本 |
| 分页浏览符号与字面量 | `inspect_analysis_view` | 按 `type_definitions` / `method_definitions` / `string_literals` / `flutter_snapshot` 切片查看 |
| 证据固化与离线报告 | `case_attach_evidence` / `case_export_report` | 绑定 `evidence_id` 并导出 Markdown 与离线交互式 HTML 调查报告 |
