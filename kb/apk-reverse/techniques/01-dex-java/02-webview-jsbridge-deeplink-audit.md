---
id: "apk-reverse/01-dex-java/02-webview-jsbridge-deeplink-audit"
title: "WebView、JSBridge 与 DeepLink 攻击面分析"
title_en: "Android WebView, JSBridge, and DeepLink Attack Surface Analysis"
summary: >
  Android 混合应用 WebView、@JavascriptInterface JSBridge 与导出 DeepLink 攻击面分析卡片：覆盖静态敏感 API 检索、Frida 动态 Hook 与强制开启 Chrome DevTools 调试、以及 adb Intent 触发验证流程。
summary_en: >
  Field guide for analyzing Android WebView configurations, @JavascriptInterface JSBridge exposures, and exported DeepLink intent handlers using jadx/rg, Frida hooks, Chrome DevTools debugging, and adb am start checks.
board: "apk-reverse"
category: "01-dex-java"
signals:
  - "WebView"
  - "JSBridge"
  - "addJavascriptInterface"
  - "JavascriptInterface"
  - "shouldOverrideUrlLoading"
  - "setAllowFileAccessFromFileURLs"
  - "setAllowUniversalAccessFromFileURLs"
  - "onReceivedSslError"
  - "DeepLink"
  - "setWebContentsDebuggingEnabled"
  - "WebView 漏洞"
  - "WebView JSBridge"
mcp_tools:
  - "triage_apk"
  - "android_app_baseline"
  - "android_frida_run_script"
  - "android_http_observation_recipe"
  - "kb_router"
keywords:
  - "WebView"
  - "JSBridge"
  - "addJavascriptInterface"
  - "DeepLink"
  - "Android"
  - "Frida"
  - "FileProvider"
  - "XSS"
difficulty: "intermediate"
tags:
  - "apk"
  - "dex"
  - "webview"
  - "jsbridge"
  - "deeplink"
  - "frida"
language: "zh-CN"
last_updated: "2026-12-24"
related_articles:
  - "apk-reverse/03-manifest/01-entry-point-tracing"
  - "apk-reverse/05-network/03-tls-pinning-unpinning"
---
# WebView、JSBridge 与 DeepLink 攻击面分析

## 1. 入口信号

在 APK 静态初筛或动态观察中看到以下信号时，切入 WebView / JSBridge / DeepLink 分析路径：

```text
Manifest: 导出 Activity 含 android.intent.category.BROWSABLE 与自定义 scheme/http host
DEX/源码: android.webkit.WebView、addJavascriptInterface、@JavascriptInterface
危险配置: setJavaScriptEnabled(true)、setAllowFileAccessFromFileURLs(true)、setAllowUniversalAccessFromFileURLs(true)
SSL 绕过: onReceivedSslError 中调用 handler.proceed()
路由控制: shouldOverrideUrlLoading 仅做脆弱字符串前缀/contains 校验
混合框架: assets/www/cordova.js、assets/capacitor.config.json 或内嵌 H5 资源包
```

这类问题常见于“外部 DeepLink / 二维码 → 导出 Activity 未校验 URL 白名单 → WebView 加载任意域 → 调用 `@JavascriptInterface` 泄露 Token 或读写本地文件”的组合链路。

## 2. 静态定位

先用 `jadx` 反编译并用 `rg` 快速收敛高价值调用点：

```powershell
jadx -d exports/android/app-jadx samples/app.apk
rg -n "addJavascriptInterface|JavascriptInterface|loadUrl|evaluateJavascript" exports/android/app-jadx
rg -n "setAllowFileAccess|setAllowUniversalAccess|setJavaScriptEnabled|setMixedContentMode|setWebContentsDebuggingEnabled" exports/android/app-jadx
rg -n "shouldOverrideUrlLoading|onReceivedSslError|handler\.proceed" exports/android/app-jadx
rg -n "getIntent\(\)|getData\(\)|getQueryParameter" exports/android/app-jadx
```

同步排查 `AndroidManifest.xml` 中 `exported="true"` 且包含 `<data android:scheme=...>` 的组件与 `FileProvider` 配置（`res/xml/*` 中的 `root-path` / `external-path`）。

## 3. Frida 动态 Hook 与 Chrome DevTools 开启

在测试设备上挂载 Frida，实时记录 `loadUrl`、JSBridge 注册、URL 拦截逻辑，并强制开启 WebView 远程调试以便连接 `chrome://inspect`：

```javascript
Java.perform(function () {
  const WebView = Java.use("android.webkit.WebView");
  // 强制开启 DevTools 远程调试（便于 chrome://inspect 调试 H5 与 JSBridge）
  WebView.setWebContentsDebuggingEnabled.overload("boolean").implementation = function (_enabled) {
    console.log("[webview] forcing setWebContentsDebuggingEnabled(true)");
    return this.setWebContentsDebuggingEnabled(true);
  };
  try {
    Java.scheduleOnMainThread(function () {
      WebView.setWebContentsDebuggingEnabled(true);
    });
  } catch (e) {}

  WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
    console.log("[webview] loadUrl: " + url);
    return this.loadUrl(url);
  };

  WebView.loadUrl.overload("java.lang.String", "java.util.Map").implementation = function (url, headers) {
    console.log("[webview] loadUrl+hdr: " + url + " headers=" + headers);
    return this.loadUrl(url, headers);
  };

  WebView.addJavascriptInterface.implementation = function (obj, name) {
    console.log("[jsbridge] register name=" + name + " class=" + obj.$className);
    return this.addJavascriptInterface(obj, name);
  };

  WebView.evaluateJavascript.implementation = function (script, cb) {
    console.log("[webview] evaluateJavascript: " + String(script).slice(0, 200));
    return this.evaluateJavascript(script, cb);
  };

  const WebViewClient = Java.use("android.webkit.WebViewClient");
  WebViewClient.shouldOverrideUrlLoading.overload(
    "android.webkit.WebView",
    "android.webkit.WebResourceRequest"
  ).implementation = function (view, req) {
    console.log("[webview] shouldOverrideUrlLoading: " + req.getUrl().toString());
    return this.shouldOverrideUrlLoading(view, req);
  };
});
```

## 4. DeepLink 与 Intent 触发验证

利用 `adb shell am start` 在本地测试机触发导出 Activity 的自定义 scheme 或 Universal Link，观察 WebView 是否按预期校验域名白名单并记录 Frida 输出：

```powershell
# 示例：触发携带 url 参数的导出 DeepLink Activity
adb shell am start -W -a android.intent.action.VIEW `
  -d "myapp://webview?url=https://example.invalid/poc" `
  com.example.target/.WebViewActivity

# 示例：检查本地文件域访问隔离（file:// / content://）
adb shell am start -W -a android.intent.action.VIEW `
  -d "myapp://webview?url=file:///data/data/com.example.target/shared_prefs/" `
  com.example.target/.WebViewActivity
```

成功判定标志：Frida 日志打印目标 URL 进入 `WebView.loadUrl` 且未被白名单拦截；在 `chrome://inspect` 控制台中可见注册的 `window.<bridgeName>` 对象及其可调用方法。

## 5. 路径分叉

| 入口 | 打点动作 | 下一跳 |
|---|---|---|
| `addJavascriptInterface` | 枚举 `@JavascriptInterface` 方法与参数校验 | 追踪敏感 Token、文件读写、命令执行或原生路由 |
| DeepLink `BROWSABLE` | `adb am start` 传入测试 URL / scheme | 验证白名单绕过（`@`、`\`、子域前缀） |
| `setAllowUniversalAccessFromFileURLs` | 构造受控本地 HTML 验证跨域读文件 | 结合 `FileProvider` 权限核验影响面 |
| `onReceivedSslError` -> `proceed()` | 代理抓包观测中间人风险 | 转入 `05-network` 检查其他网络栈 |
| 内嵌 H5 / Cordova 资源 | 提取 `assets/www/` JS 代码分析签名 | 与 Java Bridge 方法对齐调用链 |

## 6. 攻击链 / 工作流

```text
triage_apk / android_app_baseline 发现 exported DeepLink 或混合框架/WebView 特征
  → jadx + rg 定位 WebView 配置、@JavascriptInterface 与 Intent 参数流
  → Frida Hook loadUrl/addJavascriptInterface 并强制开启 WebContentsDebuggingEnabled
  → adb am start 触发 DeepLink 测试白名单与 scheme 校验
  → chrome://inspect 验证 JSBridge 方法可达性与返回值
  → 汇总证据链（Component → URL 校验缺陷 → Bridge 敏感能力）
```

## 7. Evidence

| 项 | 记录内容 |
|---|---|
| Manifest 入口 | 导出 Activity/IntentFilter、`android:scheme`/`host`、权限声明 |
| WebView 配置 | 危险 `WebSettings` 开关、`onReceivedSslError`、`shouldOverrideUrlLoading` 代码位置 |
| JSBridge 清单 | `addJavascriptInterface` 绑定名、实现类名及暴露的 `@JavascriptInterface` 方法 |
| 动态证据 | `adb am start` 命令、Frida `loadUrl`/Bridge 日志、`chrome://inspect` 调用结果 |
| 下一跳 | 网络协议分析、签名参数提取或原生 `.so` 分析 |

## 8. MCP 工具映射

| 步骤 | MCP 工具 | 用途 |
|---|---|---|
| APK 初筛 | `triage_apk` | 提取 exported 组件、框架指纹（Cordova/React Native）与 DEX 中的 WebView 线索 |
| 基线采集 | `android_app_baseline` | 收集设备上的包信息、组件与当前运行基线 |
| 动态插桩 | `android_frida_run_script` | 运行 WebView / JSBridge Hook 与 DevTools 开启脚本 |
| 网络观察 | `android_http_observation_recipe` | 观测 WebView 加载的 HTTP/HTTPS 接口请求与代理响应 |
| 知识路由 | `kb_router` | 按 DeepLink、TLS Pinning 或 Manifest 导出组件跳转下一篇技术文档 |
