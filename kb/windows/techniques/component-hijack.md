---
id: "windows/techniques/component-hijack"
title: "组件劫持：COM、DLL 搜索顺序与未加引号服务路径"
title_en: "Component Hijacking: COM, DLL Search Order and Unquoted Service Paths"
summary: >
  四类 Windows 组件劫持的判定与验证：COM CLSID 劫持（HKCU 覆盖 HKLM）、
  DLL 搜索顺序劫持、未加引号服务路径、PATH 目录优先。每类给出发现方法、
  最小验证步骤、以及为什么「目录可写」不等于「能被加载」。
summary_en: >
  Four Windows component-hijacking classes with detection and verification: COM CLSID
  hijack (HKCU overriding HKLM), DLL search-order hijack, unquoted service paths, and
  PATH directory precedence. Each covers discovery, a minimal verification step, and
  why "the directory is writable" does not mean "the library will load".
board: "windows"
category: "techniques"
signals:
  - "com hijack"
  - "clsid"
  - "dll hijack"
  - "dll search order"
  - "unquoted service path"
  - "path hijack"
  - "phantom dll"
  - "com 劫持"
  - "dll 劫持"
  - "未加引号服务路径"
  - "组件劫持"
  - "search order hijack"
keywords:
  - "COM hijacking"
  - "CLSID"
  - "HKCU Software Classes"
  - "DLL search order"
  - "unquoted service path"
  - "phantom DLL"
  - "PATH hijack"
  - "procmon Path filter"
  - "LoadLibrary"
mcp_tools:
  - "procmon_start_capture"
  - "procmon_stop_capture"
  - "procmon_export_csv"
  - "workspace_write_text"
  - "kb_router"
difficulty: "intermediate"
tags: ["com-hijack", "dll-hijack", "search-order", "service", "windows", "privilege"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# 组件劫持：COM、DLL 搜索顺序与未加引号服务路径

## 场景

一个程序以高权限运行，但它加载的某个组件路径可控。目标是验证「能否让它在启动时加载我的代码」。

**共同前提**：劫持成立需要三个条件同时满足 —— 路径可控、加载发生在高权限上下文、没有完整性校验。缺一个就不成立。**「目录可写」只是第一个条件。**

## 输入信号

| 信号 | 指向 |
|---|---|
| `HKCU\Software\Classes\CLSID\{...}` 有项但 `HKLM` 也有 | COM 劫持候选 |
| Procmon 里 `NAME NOT FOUND` 指向可写目录 | DLL 搜索顺序劫持候选 |
| `sc qc <svc>` 的 `BINARY_PATH_NAME` 含空格且无引号 | 未加引号服务路径 |
| 服务以 SYSTEM 运行且路径在某用户可写目录下 | 高价值目标 |
| PATH 环境变量里有用户可写目录 | PATH 劫持候选 |

## 1. COM CLSID 劫持

### 原理

Windows 解析 COM 类时，`HKCU\Software\Classes\CLSID` 的优先级高于 `HKLM\Software\Classes\CLSID`。普通用户可在 HKCU 下写入，从而覆盖系统注册的 COM 对象。

### 发现

```powershell
# 找一个系统已注册、但 HKCU 下不存在的 CLSID
$clsid = "{0002DF01-0000-0000-C000-000000000046}"   # 示例：IE
reg query "HKLM\Software\Classes\CLSID\$clsid\InprocServer32"
reg query "HKCU\Software\Classes\CLSID\$clsid\InprocServer32" 2>$null
```

若 HKLM 有、HKCU 无，则该 CLSID 可被 HKCU 覆盖。

### 落地

```powershell
# 在 HKCU 下创建同名 CLSID，指向自己的 DLL
$base = "HKCU:\Software\Classes\CLSID\$clsid"
New-Item -Path $base -Force | Out-Null
New-Item -Path "$base\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path "$base\InprocServer32" -Name "(Default)" -Value "C:\path\to\payload.dll"
Set-ItemProperty -Path "$base\InprocServer32" -Name "ThreadingModel" -Value "Both"
```

### 验证

```powershell
# 触发该 COM 对象的创建（不同 CLSID 触发方式不同）
# 例：用 PowerShell 实例化
$obj = New-Object -ComObject Some.Application
```

**判据**：payload DLL 被加载（Procmon 看到 `LoadImage`，或 DLL 里写文件/起进程做标记）。

### 关键限制

- 只对**当前用户**生效（HKCU）
- 目标进程必须以该用户身份运行
- 若进程以 SYSTEM 运行，HKCU 劫持无效 —— 需要 HKLM 写权限
- 部分 CLSID 有 `TreatAs` / `AppID` 重定向，覆盖行为不同

### 检测点

- Sysmon Event ID 12/13（`HKCU\Software\Classes\CLSID` 写入）
- Autoruns 的 COM 标签会标出 HKCU 覆盖

## 2. DLL 搜索顺序劫持

### 原理

`LoadLibrary("foo.dll")` 不带路径时，Windows 按固定顺序搜索。若某个靠前的目录可写，就能放同名 DLL。

### 搜索顺序（简化）

```text
1. 应用目录（EXE 所在目录）
2. 系统目录（System32）
3. 16 位系统目录
4. Windows 目录
5. 当前工作目录（CWD，受 SafeDllSearchMode 影响）
6. PATH 环境变量中的目录
```

**应用目录排第一** —— 这是最常见的劫持点：程序安装在可写目录，或从可写目录启动。

### 发现

```bash
# Procmon 过滤：Path 含 .dll，Result 为 NAME NOT FOUND
procmon_start_capture
# 过滤条件：
#   Operation is Load Image
#   Path ends with .dll
#   Result is NAME NOT FOUND
```

```powershell
# 或看进程加载了哪些不在系统目录的 DLL
Get-Process -Name target | Select-Object -ExpandProperty Modules |
  Where-Object { $_.FileName -notlike "C:\Windows\*" }
```

`NAME NOT FOUND` 说明程序**尝试**加载但没找到 —— 这个路径就是可劫持点（如果目录可写）。

### 验证

```powershell
# 放一个同名 DLL（导出符号要与调用方期望的一致）
Copy-Item payload.dll "C:\writable\dir\missing.dll"

# 重启目标程序，看 payload 是否被执行
```

**判据**：目标进程启动后 payload 生效。仅有文件存在不算。

### 关键限制

- DLL 必须导出调用方需要的符号，否则加载失败或崩溃
- 部分程序用 `SetDefaultDllDirectories` / `AddDllDirectory` 收紧搜索路径
- 签名验证（如 `WinVerifyTrust`）会拒绝未签名 DLL
- 64/32 位不匹配会静默失败

## 3. 未加引号服务路径

### 原理

服务的 `BINARY_PATH_NAME` 若含空格且未加引号：

```text
C:\Program Files\My App\service.exe
```

Windows 会按以下顺序尝试：

```text
C:\Program.exe
C:\Program Files\My.exe
C:\Program Files\My App\service.exe
```

若 `C:\` 或中间目录可写，就能放 `Program.exe`。

### 发现

```powershell
# 列出所有未加引号且有空格的服务路径
Get-WmiObject win32_service | Where-Object {
    $_.PathName -notmatch '^"' -and $_.PathName -match ' '
} | Select-Object Name, PathName, StartName
```

```cmd
sc qc <service_name>
```

### 验证

```powershell
# 检查中间路径是否可写
$paths = "C:\Program.exe", "C:\Program Files\My.exe"
foreach ($p in $paths) {
    $dir = Split-Path $p
    # 尝试创建文件验证写权限
    try {
        $test = Join-Path $dir ".writetest"
        New-Item -Path $test -ItemType File -Force -ErrorAction Stop | Out-Null
        Remove-Item $test -Force
        Write-Host "WRITABLE: $dir"
    } catch { Write-Host "not writable: $dir" }
}
```

**判据**：中间路径可写 + 服务以高权限运行 + 重启服务后 payload 执行。

### 关键限制

- 现代 Windows 上 `C:\` 默认不可写（需要管理员）
- 多数服务安装在 `C:\Program Files\`，该目录默认只有管理员可写
- 所以这类问题在实际环境里比教科书上少得多 —— 别看到未加引号就报漏洞

## 4. PATH 目录优先

### 原理

PATH 里靠前的目录若可写，且程序调用不带路径的可执行文件/ DLL，就会被劫持。

### 发现

```powershell
$env:PATH -split ';' | ForEach-Object {
    if (Test-Path $_) {
        try {
            $t = Join-Path $_ ".wt"
            New-Item $t -ItemType File -Force -ErrorAction Stop | Out-Null
            Remove-Item $t -Force
            Write-Host "WRITABLE: $_"
        } catch {}
    }
}
```

### 关键限制

- 需要目标程序调用不带路径的命令
- Windows 的 `CreateProcess` 搜索顺序包含应用目录和系统目录，PATH 排在后面
- 实际可利用性取决于具体程序

## 5. 攻击链 / 工作流

```text
枚举候选
  ├─ COM：HKLM 有 / HKCU 无的 CLSID
  ├─ DLL：Procmon 的 NAME NOT FOUND + 目录可写
  ├─ 服务：未加引号 + 中间路径可写
  └─ PATH：可写目录 + 程序调用裸命令

逐个验证三条件
  1. 路径可控？（写权限实测，不是猜）
  2. 加载发生在高权限上下文？（看进程 token / 服务账户）
  3. 无完整性校验？（签名、哈希、路径白名单）

三步全满足才写「可利用」，否则写「候选，未验证」
```

## 6. 证据与验证闭环

**观察到的**：

- `reg query` 的 CLSID 键值
- Procmon 的 `NAME NOT FOUND` 事件（含进程名、路径、时间）
- `sc qc` 的 `BINARY_PATH_NAME` 原文
- 写权限实测结果（创建/删除测试文件）
- payload 执行证据（落地文件、进程、网络连接）

**推断的**（标注待验证）：

- 「这个 DLL 可被劫持」—— 需要实际放入并观察到加载
- 「这个服务可被劫持」—— 需要中间路径真的可写
- 「这个 COM 对象会被高权限进程使用」—— 需要确认调用方身份

**未覆盖的**：

- 应用白名单（AppLocker / WDAC）会阻断
- 部分 EDR 监控 `HKCU\Software\Classes` 写入
- 驱动签名强制（内核组件）
- 应用自身的完整性校验

## 7. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 捕获 DLL 加载失败 | `procmon_start_capture` / `procmon_stop_capture` | 过滤 `NAME NOT FOUND` |
| 导出行为日志 | `procmon_export_csv` | 分析候选路径 |
| 证据落盘 | `workspace_write_text` | 注册表导出、服务配置、写权限测试 |
| 知识库路由 | `kb_router` | `board="windows"`，信号 `dll hijack` / `com hijack` |
| payload 二进制分析 | 转 `pe-reverse` | 确认导出符号 |

## 8. 常见误判

| 误判 | 实际 |
|---|---|
| 目录可写就是 DLL 劫持成功 | 还要 DLL 导出符号匹配、位数匹配、无签名校验 |
| 未加引号服务路径就是漏洞 | `C:\Program Files` 默认管理员可写，普通用户利用不了 |
| HKCU COM 劫持能影响 SYSTEM 进程 | HKCU 只对当前用户生效 |
| Procmon 看到 NAME NOT FOUND 就可利用 | 该路径可能不可写，或加载有备用路径 |
| PATH 劫持总是有效 | Windows 搜索顺序里 PATH 排在应用目录和系统目录之后 |
| 劫持成功 = 提权 | 取决于目标进程的权限，同权限劫持只是代码执行 |
