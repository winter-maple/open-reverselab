---
id: "apk-reverse/02-native/07-flutter-dart-aot-reverse"
title: "Flutter / Dart AOT 逆向与 BoringSSL Unpinning"
title_en: "Flutter / Dart AOT Reverse Engineering and BoringSSL Unpinning"
summary: >
  Android Flutter 应用逆向实战卡片：覆盖 libflutter.so / libapp.so AOT 快照定位、blutter 还原 Dart 对象池与伪代码、MethodChannel 追踪及 BoringSSL ssl_verify_peer_cert 动态 Unpinning。
summary_en: >
  Field guide for reverse engineering Android Flutter apps: locating libflutter.so and libapp.so AOT snapshots, recovering Dart object pools and assembly with blutter, tracing MethodChannel bridges, and dynamically unpinning BoringSSL.
board: "apk-reverse"
category: "02-native"
signals:
  - "Flutter"
  - "Dart"
  - "blutter"
  - "libapp.so"
  - "libflutter.so"
  - "flutter_assets"
  - "_kDartIsolateSnapshotInstructions"
  - "ssl_verify_peer_cert"
  - "session_verify_cert_chain"
  - "reFlutter"
  - "Dart AOT"
mcp_tools:
  - "triage_apk"
  - "triage_elf"
  - "static_headless_analyze"
  - "android_frida_run_script"
  - "android_http_observation_recipe"
  - "kb_router"
keywords:
  - "Flutter"
  - "Dart"
  - "AOT"
  - "blutter"
  - "libapp.so"
  - "libflutter.so"
  - "BoringSSL"
  - "Frida"
  - "unpinning"
difficulty: "advanced"
tags:
  - "apk"
  - "native"
  - "flutter"
  - "dart"
  - "frida"
  - "tls"
language: "zh-CN"
last_updated: "2026-12-24"
related_articles:
  - "apk-reverse/05-network/03-tls-pinning-unpinning"
  - "apk-reverse/02-native/06-jni-register-natives-tracing"
---
# Flutter / Dart AOT 逆向与 BoringSSL Unpinning

## 1. 入口信号

当 APK 满足以下特征时，优先切入 Flutter / Dart AOT 分析路径：

```text
APK 结构: lib/arm64-v8a/libflutter.so + lib/arm64-v8a/libapp.so
资源目录: assets/flutter_assets/kernel_blob.bin 或 assets/flutter_assets/AssetManifest.json
符号特征: _kDartIsolateSnapshotData / _kDartIsolateSnapshotInstructions
抓包现象: 已安装系统/用户 CA 但代理无请求（Dart HttpClient 忽略系统代理且内置 BoringSSL）
```

Flutter Release 构建将 Dart 业务逻辑以 AOT 方式编译进 `libapp.so`，而引擎与 BoringSSL TLS 栈打包在 `libflutter.so` 中。Java 层通常仅保留启动壳与 `MethodChannel` 插件桥接，因此直接用 `jadx` 往往看不到核心签名与网络逻辑。

## 2. 静态还原（blutter 与 ELF 符号定位）

首先解压 APK 并确认 ABI、Dart 快照符号与 BoringSSL 特征：

```powershell
apktool d samples/app.apk -o exports/android/app-apktool
llvm-readelf -Ws exports/android/app-apktool/lib/arm64-v8a/libapp.so | rg "_kDart.*Snapshot"
llvm-readelf -h exports/android/app-apktool/lib/arm64-v8a/libflutter.so
strings exports/android/app-apktool/lib/arm64-v8a/libflutter.so | rg -i "ssl_client|boringssl|third_party/dart"
```

使用 `blutter` 自动识别 Dart SDK 版本、构建对应 snapshot 解析器并导出可读符号与对象池：

```bash
python3 blutter.py exports/android/app-apktool/lib/arm64-v8a exports/android/flutter_out
ls -la exports/android/flutter_out
# 关键输出：
#   pp.txt        - 全局 Object Pool（API URL、密钥常量、路由路径）
#   objs.txt      - 类层级与字段偏移
#   asm/          - 带函数名/常量注释的 ARM64 Dart AOT 反汇编
#   ida_script/   - 可导入 IDA Pro 恢复函数名与注释的脚本
```

若 `libapp.so` 被自定义加载器或加固保护，先走脱壳路径 dump 运行时内存中的 `libapp.so` 后再喂给 `blutter`。

## 3. 动态 TLS Unpinning 与代理重定向

Flutter 使用 `libflutter.so` 内嵌的 BoringSSL（通常为 stripped 符号），常规 Java 层 `OkHttp`/`TrustManager` unpin 脚本对其无效。可在 ARM64 上按特征字节扫描 `ssl_verify_peer_cert` / `session_verify_cert_chain` 并替换返回值：

```javascript
function hookFlutterBoringSSL() {
  const mod = Process.findModuleByName("libflutter.so");
  if (!mod) {
    console.log("[flutter] libflutter.so not loaded yet");
    return false;
  }
  console.log("[flutter] libflutter.so base=" + mod.base + " size=0x" + mod.size.toString(16));

  // 常见 ARM64 BoringSSL ssl_verify_peer_cert 序言特征（不同 Dart/Flutter 版本需结合 Ghidra/IDA 核对）
  const patterns = [
    "FF 03 05 D1 FC 6F 0F A9 F8 5F 10 A9 F6 57 11 A9 F4 4F 12 A9 FD 7B 13 A9 FD C3 04 91",
    "FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91"
  ];
  for (const pat of patterns) {
    const matches = Memory.scanSync(mod.base, mod.size, pat);
    if (matches.length === 0) continue;
    for (const m of matches) {
      console.log("[flutter] candidate ssl_verify_peer_cert @ " + m.address);
      Interceptor.attach(m.address, {
        onLeave(retval) {
          retval.replace(0x1); // SSL_VERIFY_OK / ssl_verify_ok
        }
      });
    }
    return true;
  }
  console.log("[flutter] pattern miss: locate ssl_verify_peer_cert via 'ssl_client' xref in Ghidra/IDA");
  return false;
}

const timer = setInterval(() => {
  if (hookFlutterBoringSSL()) clearInterval(timer);
}, 500);
```

代理流量重定向提示：

- Dart `HttpClient` 不走 Android Wi-Fi 系统代理，需使用 `ProxyDroid` / `iptables` REDIRECT / `VPNService` 透明代理，或用 `reFlutter` 重打包修补 `libflutter.so` 强制流量转发到测试机。
- 若特征扫描未命中，在 `libflutter.so` 中搜索字符串 `ssl_client` 或 `handshake.cc`，沿交叉引用定位 `ssl_crypto_x509_session_verify_cert_chain` 的固定偏移后直接 `Interceptor.attach(mod.base.add(offset), ...)`。

## 4. Dart 业务逻辑与 MethodChannel 追踪

对于设备指纹、加密 SDK、生物识别或原生插件调用，Dart 侧常通过 `MethodChannel` 与 Java/Kotlin 侧交互，可直接用 Frida 快速定位入参和返回值：

```javascript
Java.perform(function () {
  try {
    const MethodChannel = Java.use("io.flutter.plugin.common.MethodChannel");
    MethodChannel.invokeMethod.overload(
      "java.lang.String",
      "java.lang.Object",
      "io.flutter.plugin.common.MethodChannel$Result"
    ).implementation = function (method, args, result) {
      console.log("[flutter-mc] invoke method=" + method + " args=" + args);
      return this.invokeMethod(method, args, result);
    };
  } catch (e) {
    console.log("[flutter-mc] MethodChannel hook skipped: " + e);
  }
});
```

## 5. 路径分叉

| 入口 | 打点动作 | 下一跳 |
|---|---|---|
| `libapp.so` 存在且未加壳 | 运行 `blutter` 导出 `pp.txt` / `asm/` | 搜索 API 路径、加密密钥与签名函数 |
| `libflutter.so` 抓包失败 | 透明代理 + BoringSSL 偏移 Hook 或 `reFlutter` | 抓取明文 HTTP/HTTPS 请求并提取参数 |
| 插件调用原生 SDK | Hook `MethodChannel.invokeMethod` | 跳转到对应 Java 类或 JNI `.so` |
| `libapp.so` 加壳/混淆 | 先用 Frida dump 内存中的快照 | 重新运行 `blutter` 与静态反汇编 |

## 6. 攻击链 / 工作流

```text
triage_apk 命中 Flutter (libflutter.so / libapp.so)
  → triage_elf 检查 libapp.so 与 libflutter.so 架构、节区与导出符号
  → blutter 导出 pp.txt / objs.txt / asm/ 定位接口、密钥与业务函数
  → Ghidra/IDA (static_headless_analyze) 搜索 "ssl_client" 确认 BoringSSL verify 偏移
  → 透明代理 + Frida Hook ssl_verify_peer_cert / MethodChannel 抓包与观察入参
  → 汇总签名算法、接口参数与证据链，必要时转入原生 SO 分析
```

## 7. Evidence

| 项 | 记录内容 |
|---|---|
| 框架指纹 | ABI、`libflutter.so`/`libapp.so` SHA256、Flutter/Dart Engine 版本特征 |
| 静态输出 | `blutter` 导出的 `pp.txt` 关键常量、`asm/` 目标函数地址与偏移 |
| TLS 校验定位 | `ssl_verify_peer_cert` / `session_verify_cert_chain` RVA 与特征命中结果 |
| 动态输出 | Frida Hook 日志、`MethodChannel` 方法名与参数、透明代理抓包 URL/响应 |
| 下一跳 | 签名算法还原、API 重放脚本或原生 `.so` 深度分析 |

## 8. MCP 工具映射

| 步骤 | MCP 工具 | 用途 |
|---|---|---|
| APK 初筛 | `triage_apk` | 识别 Flutter 框架指纹（`libflutter.so` / `libapp.so`）与 ABI 列表 |
| SO 初筛 | `triage_elf` | 检查 `libapp.so` / `libflutter.so` 的 checksec、节区、导出与高熵特征 |
| 静态分析 | `static_headless_analyze` | 对 `libflutter.so` 或插件 `.so` 生成函数、字符串与引用摘要 |
| 动态脚本 | `android_frida_run_script` | 运行 BoringSSL unpinning 与 `MethodChannel` 追踪脚本 |
| 网络观察 | `android_http_observation_recipe` | 结合透明代理观测 Flutter 应用 HTTP/HTTPS 流量 |
| 知识路由 | `kb_router` | 按 BoringSSL、JNI 或 TLS pinning 信号跳转下一篇技术文档 |
