---
id: "windows/techniques/browser-native-messaging"
title: "浏览器 Native Messaging：宿主清单与扩展桥接"
title_en: "Browser Native Messaging: Host Manifests and Extension Bridges"
summary: >
  浏览器扩展通过 Native Messaging 调用本地可执行程序的机制、清单文件位置与
  注册方式、以及由此产生的攻击面：宿主清单替换、扩展 ID 冒用、清单目录写权限。
  含 Chrome / Edge / Firefox 的差异与验证方法。
summary_en: >
  How browser extensions call local executables through Native Messaging: manifest
  locations and registration, and the resulting attack surface — host manifest
  replacement, extension ID impersonation, and manifest directory write access.
  Covers Chrome, Edge and Firefox differences with verification steps.
board: "windows"
category: "techniques"
signals:
  - "native messaging"
  - "browser extension"
  - "chrome extension"
  - "edge extension"
  - "host manifest"
  - "浏览器扩展"
  - "原生消息"
  - "native host"
  - "extension id"
keywords:
  - "Native Messaging"
  - "nativeMessagingHosts"
  - "host manifest"
  - "chrome extension"
  - "edge extension"
  - "firefox native host"
  - "allowed_origins"
  - "extension ID"
  - "browser bridge"
mcp_tools:
  - "workspace_write_text"
  - "kb_router"
difficulty: "intermediate"
tags: ["browser", "extension", "native-messaging", "windows", "chrome", "firefox"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# 浏览器 Native Messaging：宿主清单与扩展桥接

## 场景

一个浏览器扩展需要和本地程序通信（下载器、密码管理器、企业代理、输入法）。走的是 Native Messaging。要回答的是：这个桥接能不能被替换、谁能写清单、扩展 ID 怎么校验。

**先明确边界**：Native Messaging 本身是正当机制。风险在于**清单文件的写权限**和**扩展 ID 的绑定方式**。

## 输入信号

| 信号 | 指向 |
|---|---|
| 扩展 manifest 里有 `nativeMessaging` 权限 | 该扩展会调用本地程序 |
| `HKCU\Software\Google\Chrome\NativeMessagingHosts\<name>` | Chrome 宿主注册 |
| `%LOCALAPPDATA%\...\NativeMessagingHosts\` 有 JSON | 清单文件 |
| 清单里 `allowed_origins` 是通配符或空 | 校验宽松 |
| 清单 `path` 指向用户可写目录 | 可替换 |

## 1. 机制

```text
扩展 (JS)
  → chrome.runtime.connectNative("com.example.host")
  → 浏览器查找宿主清单
  → 按清单里的 path 启动本地程序
  → 通过 stdin/stdout 交换 JSON（每条消息前 4 字节长度，小端）
```

扩展不能直接执行任意程序 —— 必须有一个已注册的宿主清单指向它。

## 2. 清单位置

### Windows

```text
# Chrome（用户级）
HKCU\Software\Google\Chrome\NativeMessagingHosts\<host_name>
  默认值 = 清单 JSON 的完整路径

# Chrome（系统级）
HKLM\Software\Google\Chrome\NativeMessagingHosts\<host_name>

# Edge
HKCU\Software\Microsoft\Edge\NativeMessagingHosts\<host_name>
HKLM\Software\Microsoft\Edge\NativeMessagingHosts\<host_name>

# Firefox
HKCU\Software\Mozilla\NativeMessagingHosts\<host_name>
# 或放在
%APPDATA%\Mozilla\NativeMessagingHosts\<host_name>.json
```

### 清单内容

```json
{
  "name": "com.example.host",
  "description": "Example native host",
  "path": "C:\\Program Files\\Example\\host.exe",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
  ]
}
```

### 关键字段

| 字段 | 作用 | 风险点 |
|---|---|---|
| `path` | 本地程序路径 | 若可写 → 替换程序 |
| `allowed_origins` | 允许调用的扩展 ID | 通配符或缺失 → 任意扩展可调 |
| `type` | `stdio`（唯一支持） | — |

## 3. 攻击面

### 3.1 清单替换

如果清单文件或它所在的目录对当前用户可写，可以直接改 `path` 指向自己的程序。

```powershell
# 找清单文件
$hosts = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts",
    "HKCU:\Software\Mozilla\NativeMessagingHosts"
)
foreach ($h in $hosts) {
    if (Test-Path $h) {
        Get-ChildItem $h | ForEach-Object {
            $path = (Get-ItemProperty $_.PSPath).'(default)'
            Write-Host "$($_.PSChildName) -> $path"
            if (Test-Path $path) {
                Get-Content $path | ConvertFrom-Json |
                  Select-Object name, path, allowed_origins
            }
        }
    }
}
```

```powershell
# 检查清单是否可写（实测，不是猜）
$manifest = "C:\path\to\com.example.host.json"
try {
    $backup = Get-Content $manifest -Raw
    Set-Content $manifest $backup -ErrorAction Stop
    Write-Host "WRITABLE: $manifest"
} catch { Write-Host "not writable: $manifest" }
```

### 3.2 扩展 ID 冒用

`allowed_origins` 绑定的是扩展 ID。如果：

- 清单里 `allowed_origins` 用了 `chrome-extension://*/*` 或缺失
- 或者攻击者能加载一个 ID 相同的未打包扩展

则任意扩展都能调用该宿主。

```powershell
# 看当前加载的扩展 ID
# chrome://extensions（开发者模式）
# 或读配置文件
Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions" |
  Select-Object Name
```

### 3.3 宿主程序本身

清单指向的程序若从可写目录加载 DLL，或本身在可写目录，则回到组件劫持路径（见 [`component-hijack`](component-hijack.md)）。

### 3.4 消息通道

宿主程序的 stdin/stdout 是 JSON 通道。若宿主程序对输入校验不足：

```text
- 命令注入（宿主把消息内容拼进命令行）
- 路径穿越（消息里带 ../）
- 反序列化（宿主解析复杂 JSON 结构）
```

这类问题在宿主程序侧，需要转 `pe-reverse` 分析。

## 4. 验证方法

### 确认桥接存在

```powershell
# 1. 看扩展权限
# chrome://extensions → 详细信息 → 站点访问权限 / 权限

# 2. 看宿主注册
reg query "HKCU\Software\Google\Chrome\NativeMessagingHosts" /s
reg query "HKLM\Software\Google\Chrome\NativeMessagingHosts" /s

# 3. 看运行中的宿主进程
Get-Process | Where-Object { $_.Path -like "*host.exe*" }
```

### 验证替换

```powershell
# 备份原清单
Copy-Item $manifest "$manifest.bak"

# 改 path 指向测试程序（该程序写一个标记文件）
$json = Get-Content $manifest -Raw | ConvertFrom-Json
$json.path = "C:\path\to\marker.exe"
$json | ConvertTo-Json -Depth 5 | Set-Content $manifest

# 重启浏览器，触发扩展调用
# 检查标记文件是否生成

# 恢复
Move-Item "$manifest.bak" $manifest -Force
```

**判据**：标记文件生成 = 替换成功。浏览器启动但没有触发扩展调用不算。

## 5. 攻击链 / 工作流

```text
枚举
  → 扩展权限里有 nativeMessaging？
  → 注册表里有哪些宿主？
  → 清单的 path / allowed_origins 是什么？

验证三条件
  1. 清单可写？（实测写权限）
  2. allowed_origins 是否绑定到具体 ID？
  3. 宿主程序是否在高权限上下文运行？

  全满足 → 可替换
  部分满足 → 记录为候选，写清楚缺哪条

清理
  → 恢复清单备份
  → 确认注册表项未改动
```

## 6. 证据与验证闭环

**观察到的**：

- 扩展的 manifest.json 与 permissions
- 注册表导出的宿主项
- 清单 JSON 原文（`path`、`allowed_origins`）
- 写权限实测结果
- 替换后标记文件/进程的证据

**推断的**（标注待验证）：

- 「这个宿主可被替换」—— 需要实际改清单并触发调用
- 「扩展 ID 可冒用」—— 需要确认浏览器的扩展加载策略
- 「宿主程序有命令注入」—— 需要看宿主二进制，属于推断

**未覆盖的**：

- 企业策略（ExtensionInstallForcelist / NativeMessagingBlocklist）会阻断
- Chrome 的 `--disable-extensions-except` 等启动参数
- 宿主程序自身的漏洞 —— 转 `pe-reverse`
- macOS/Linux 的清单位置差异

## 7. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 证据落盘 | `workspace_write_text` | 清单原文、注册表导出、写权限结果 |
| 知识库路由 | `kb_router` | `board="windows"`，信号 `native messaging` |
| 宿主程序分析 | 转 `pe-reverse` | 消息处理逻辑、输入校验 |

## 8. 常见误判

| 误判 | 实际 |
|---|---|
| 有 nativeMessaging 权限就是漏洞 | 这是正当机制，要看清单写权限和 ID 绑定 |
| 改清单后浏览器没反应就是失败 | 需要扩展主动调用 `connectNative` 才触发 |
| `allowed_origins` 缺失等于任意扩展可调 | Chrome 会拒绝加载缺少该字段的清单 |
| 清单在 Program Files 就安全 | 还要看宿主程序从哪加载 DLL |
| 替换宿主等于提权 | 宿主以浏览器进程的权限运行，通常就是当前用户 |
| 扩展 ID 可以随便伪造 | 未打包扩展可以，打包的受签名与商店校验限制 |
