---
id: "apk-reverse/06-dynamic/04-root-magisk-zygisk-detection"
title: "Root / Magisk / Zygisk / SELinux 检测与绕过"
title_en: "Root, Magisk, Zygisk and SELinux Detection and Bypass"
summary: >
  Android 应用判定运行环境是否为 root 的四类证据来源（su 与路径、Magisk 挂载与隐藏、
  Zygisk 注入痕迹、SELinux 上下文），以及每一类在 Frida / Magisk DenyList / Zygisk 模块
  下的绕过与复验方法。核心是区分「观察到的」与「推断的」—— 静态字符串命中不等于运行时
  真的执行了该检测。
summary_en: >
  Four evidence families an Android app uses to decide whether the device is rooted:
  su binaries and paths, Magisk mounts and hiding, Zygisk injection traces, and SELinux
  contexts, plus the bypass and re-verification path for each under Frida, Magisk DenyList,
  and Zygisk modules. The key discipline is separating observed facts from inference —
  a static string hit does not prove the check actually runs.
board: "apk-reverse"
category: "06-dynamic"
signals:
  - "root detection"
  - "magisk"
  - "zygisk"
  - "selinux"
  - "su binary"
  - "safetynet"
  - "play integrity"
  - "denylist"
  - "mount detection"
  - "proc mounts"
  - "build tags"
  - "test-keys"
  - "ro.debuggable"
  - "detectRoot"
  - "RootBeer"
  - "isDeviceRooted"
keywords:
  - "root detection bypass"
  - "Magisk hide"
  - "DenyList"
  - "Zygisk"
  - "SELinux permissive"
  - "Play Integrity"
  - "SafetyNet"
  - "RootBeer"
  - "su path enumeration"
  - "mount namespace"
mcp_tools:
  - android_app_baseline
  - android_frida_run_script
  - android_frida_render_template
  - android_package_fs_recipe
  - android_logcat_dump
  - kb_router
difficulty: "advanced"
tags: ["root-detection", "magisk", "zygisk", "selinux", "frida", "play-integrity", "anti-tamper"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# Root / Magisk / Zygisk / SELinux 检测与绕过

## 场景

目标 APK 在启动或进入关键页面前判定设备环境，命中后走降级、闪退或服务端拒绝。判定来源不止一种，且不同应用的组合方式差别很大。先定位它**实际读了什么**，再决定绕哪一层 —— 直接上通用 Magisk 隐藏脚本经常无效，因为对方查的是 SELinux 上下文或挂载表，而不是 `su` 是否存在。

## 输入信号

| 信号 | 含义 |
|---|---|
| 启动即闪退，logcat 有 `SecurityException` / 自定义异常 | 检测在 Application 或首个 Activity |
| `libc: access("/system/bin/su")` 类 logcat 行 | 路径枚举型检测 |
| 反编译出现 `RootBeer` / `isDeviceRooted` / `detectRoot` | 通用库型检测 |
| `/proc/self/mounts` 读取 | 挂载表检测（Magisk 隐藏的关键对抗面） |
| `getprop ro.build.tags` / `ro.debuggable` | 构建属性检测 |
| `SELinux.isSELinuxEnforced()` 或读取 `/sys/fs/selinux/enforce` | SELinux 状态检测 |
| 网络请求带 `attestation` / `integrity` 字段 | 服务端判定（Play Integrity / 自建） |

## 1. 定位检测点

### 静态：先找调用点

```bash
# 反编译后搜常见检测符号
jadx -d out app.apk
grep -rn "isDeviceRooted\|detectRoot\|RootBeer\|checkRoot\|su -c\|/system/bin/su" out/sources/
grep -rn "getprop\|ro.debuggable\|ro.build.tags\|test-keys" out/sources/
grep -rn "mounts\|/proc/self/mount\|magisk\|zygisk" out/sources/
grep -rn "SELinux\|selinux/enforce\|isSELinuxEnforced" out/sources/
```

字符串命中只说明**代码里存在这个检查**，不说明它会被执行。下一步必须动态确认。

### 动态：确认哪条真的跑了

```javascript
// 覆盖四类证据源，先只观察不拦截
Java.perform(function () {
    var File = Java.use("java.io.File");
    File.exists.implementation = function () {
        var p = this.getAbsolutePath();
        var r = this.exists();
        if (/su|magisk|busybox|superuser/i.test(p)) {
            console.log("[file.exists] " + p + " -> " + r);
        }
        return r;
    };

    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
        if (/su|mount|getprop|selinux/i.test(cmd)) {
            console.log("[Runtime.exec] " + cmd);
        }
        return this.exec(cmd);
    };
});
```

```bash
# 同时看系统层调用
adb shell "logcat -c"
adb shell "am start -n com.target/.MainActivity"
adb shell "logcat -d" | grep -Ei "su|magisk|zygisk|selinux|mount|denied"
```

## 2. 四类检测与各自绕过

### 2.1 su 路径枚举

**观察到的**：应用枚举一组固定路径。

```javascript
// 常见路径集合（应用侧实现大同小异）
var SU_PATHS = [
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
    "/system/sd/xbin/su", "/system/bin/failsafe/su", "/data/local/su",
    "/data/local/bin/su", "/data/local/xbin/su"
];
```

**绕过**：Magisk DenyList 会把目标进程的挂载命名空间里的 Magisk 路径摘掉，`su` 在目标进程视角不可见。

```bash
# 配置 DenyList（Magisk 24+ 内置，不再需要单独的 MagiskHide）
adb shell "magisk --denylist add com.target"
adb shell "magisk --denylist ls"
# 强制模式：DenyList 对未主动申请 root 的进程也生效
adb shell "magisk --sqlite \"UPDATE settings SET value=1 WHERE key='denylist_enforce'\""
```

**复验**：在目标进程里跑一遍同样的路径枚举，确认全部返回 false。

```javascript
Java.perform(function () {
    var File = Java.use("java.io.File");
    SU_PATHS.forEach(function (p) {
        console.log(p + " exists=" + File.$new(p).exists());
    });
});
```

### 2.2 挂载表 / 文件系统检测

**观察到的**：应用读 `/proc/self/mounts` 或 `/proc/self/mountinfo`，找 `magisk`、`overlay`、异常的 `tmpfs` 挂载点。

```javascript
// 观察谁在读 mount 表
var FileInputStream = Java.use("java.io.FileInputStream");
FileInputStream.$init.overload("java.lang.String").implementation = function (path) {
    if (/mount/.test(path)) console.log("[open] " + path);
    return this.$init(path);
};
```

**绕过**：这是 DenyList 最核心的能力 —— 它在目标进程的 mount namespace 里卸载 Magisk 相关挂载。若目标还检查 `/proc/1/mounts`（init 进程的挂载表），DenyList 不覆盖，需要 Zygisk 模块在进程内 hook `open`/`read`。

```javascript
// native 层拦截 openat 对 /proc/*/mounts 的访问
var openat = Module.findExportByName("libc.so", "openat");
Interceptor.attach(openat, {
    onEnter: function (args) {
        var path = args[1].readCString();
        this.suspect = path && /\/proc\/.*\/mounts?$/.test(path);
        if (this.suspect) console.log("[openat] " + path);
    },
    onLeave: function (retval) {
        if (this.suspect && retval.toInt32() >= 0) {
            console.log("  -> fd " + retval.toInt32() + " (内容仍需过滤)");
        }
    }
});
```

只拦 `openat` 不够 —— 调用方仍能读到真实内容。要么在 `read` 层改写 buffer，要么用 Zygisk 模块在更早的阶段做路径重定向。

### 2.3 构建属性检测

**观察到的**：`getprop ro.build.tags` 含 `test-keys`、`ro.debuggable=1`、`ro.secure=0`。

```bash
# 当前值
adb shell getprop ro.build.tags
adb shell getprop ro.debuggable
adb shell getprop ro.secure
```

**绕过**：这些属性在 `system.prop` 或 `build.prop` 里，改真机需要重挂载 system 分区（有风险且易被完整性校验发现）。更稳的是在目标进程内 hook `SystemProperties.get`：

```javascript
Java.perform(function () {
    var SP = Java.use("android.os.SystemProperties");
    var FAKE = {
        "ro.build.tags": "release-keys",
        "ro.debuggable": "0",
        "ro.secure": "1",
        "ro.build.type": "user"
    };
    SP.get.overload("java.lang.String").implementation = function (key) {
        if (FAKE[key] !== undefined) {
            console.log("[getprop] " + key + " -> " + FAKE[key] + " (was " + this.get(key) + ")");
            return FAKE[key];
        }
        return this.get(key);
    };
    SP.get.overload("java.lang.String", "java.lang.String").implementation = function (key, def) {
        if (FAKE[key] !== undefined) return FAKE[key];
        return this.get(key, def);
    };
});
```

注意有些 native 库直接调 `__system_property_get`，Java 层 hook 拦不住，需要在 native 层挂。

### 2.4 Magisk / Zygisk 自身痕迹

**观察到的**：应用主动搜索 Magisk 包名、Zygisk 注入特征、`magisk` 相关 socket 或目录。

```bash
# 应用可能查的包名
adb shell pm list packages | grep -Ei "magisk|superuser|supersu|kernelsu|apatch"
# 常见检测点
adb shell "ls -d /data/adb/magisk /data/adb/modules 2>/dev/null"
adb shell "cat /proc/net/unix | grep -i magisk"
```

**绕过**：Magisk 自身会随机化包名（设置里「隐藏 Magisk 应用」），DenyList 覆盖 `/data/adb` 可见性。Zygisk 注入痕迹则取决于模块实现 —— 用官方 Zygisk API 的模块比自实现注入更难被枚举。

### 2.5 SELinux 状态

**观察到的**：应用读 `/sys/fs/selinux/enforce` 或调 `SELinux.isSELinuxEnforced()`，判定是否为 permissive。

```javascript
// 观察 SELinux 查询
Java.perform(function () {
    try {
        var SELinux = Java.use("android.os.SELinux");
        SELinux.isSELinuxEnforced.implementation = function () {
            var r = this.isSELinuxEnforced();
            console.log("[selinux] isSELinuxEnforced -> " + r);
            return r;
        };
    } catch (e) {
        console.log("SELinux class not reachable: " + e);
    }
});
```

**绕过**：不要真的把设备设成 permissive（会削弱整个系统，且 `getenforce` 全局可见）。在目标进程内让查询返回 enforcing：

```javascript
Java.perform(function () {
    var SELinux = Java.use("android.os.SELinux");
    SELinux.isSELinuxEnforced.implementation = function () {
        console.log("[selinux] forced -> true");
        return true;
    };
});
```

若应用读的是文件而不是 API，需要 hook `FileInputStream` / `open` 层返回 `1\n`。

### 2.6 服务端判定：Play Integrity / SafetyNet

**观察到的**：应用把 attestation token 发给服务端，本地绕过无效。

```bash
# 抓包看请求体是否含 integrity / attestation
# 典型字段：integrityToken、safetyNetResponse、MEETS_DEVICE_INTEGRITY
```

**边界**：`MEETS_DEVICE_INTEGRITY` 可以用 PIF（Play Integrity Fix）+ 有效指纹绕过；`MEETS_STRONG_INTEGRITY` 依赖硬件 attestation，**没有 leaked keybox 就绕不过**。这不是 Frida 能解决的问题 —— 别在这条路上浪费时间。

## 3. 攻击链 / 工作流

```text
静态扫符号（jadx + grep）
  → 列出候选检测点（su 路径 / mounts / getprop / selinux / 包名）
  → 动态确认哪条真的执行（File.exists / Runtime.exec / SystemProperties / FileInputStream 观察）
  → 按证据类型选绕过层：
       Java API 调用        → Java.perform hook
       文件/属性读取        → Java 层 hook 或 native open/read hook
       /proc/1/mounts 等    → Zygisk 模块（进程内，早于 Java 层）
       服务端 attestation   → PIF / keybox，或承认不可绕
  → 复验：在目标进程内重跑同一组检测，全部返回「干净」
  → 记录：哪些检测被绕过、哪些没覆盖
```

## 4. 证据与验证闭环

**观察到的**（可直接引用）：

- jadx 反编译出的检测函数路径与行号
- Frida 观察日志：`[file.exists] /system/bin/su -> false`、`[Runtime.exec] getprop ro.build.tags`
- logcat 里的 `avc: denied` 行（说明 SELinux 真的在拦）
- `magisk --denylist ls` 输出确认目标包在列表里

**推断的**（需标注待验证）：

- 「应用会读 `/proc/self/mounts`」—— 只在观察到 `FileInputStream` 打开该路径时才成立
- 「这是 RootBeer 库」—— 字符串命中不代表库被调用

**未覆盖的**：

- native 层直接调 `__system_property_get` 或裸 syscall 的检测
- 服务端 attestation 的完整判定逻辑（只能看请求/响应）
- 应用内嵌的完整性自校验（APK 签名、DEX 校验和）—— 与本篇主题相邻但不同

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 装包并收集基线（Activity、package info、logcat） | `android_app_baseline` | 启动即闪退时先看这里 |
| 注入观察脚本 | `android_frida_run_script` | 传 spawn 模式，早于 Application 初始化 |
| 渲染 hook 模板 | `android_frida_render_template` | 常用 hook 骨架 |
| 拉取应用私有目录 | `android_package_fs_recipe` | 看应用自己落盘的检测结果/缓存 |
| 导出 logcat | `android_logcat_dump` | 找 `avc: denied`、自定义异常 |
| 知识库路由 | `kb_router` | `board="apk-reverse"`，信号 `root detection` / `magisk` |

## 6. 常见误判

| 误判 | 实际 |
|---|---|
| 字符串里有 `su` 就认为有 root 检测 | 可能只是日志文案或死代码 |
| 装了 Magisk DenyList 就万事大吉 | 检查 `/proc/1/mounts` 或 native 属性的检测不受 DenyList 影响 |
| 把设备改成 permissive 来绕过 SELinux 检测 | 全局可见，且引入新的检测信号 |
| 认为 Play Integrity STRONG 也能绕过 | 硬件 attestation，无 keybox 不可绕 |
| Frida 注入成功就认为绕过完成 | 应用可能检测 Frida 本身（端口、`/proc/self/maps` 里的 `frida-agent`） |
