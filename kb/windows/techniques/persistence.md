---
id: "windows/techniques/persistence"
title: "Windows 持久化：注册表、服务、计划任务与 WMI"
title_en: "Windows Persistence: Registry, Services, Scheduled Tasks and WMI"
summary: >
  Windows 上五类持久化机制的落地方式、验证方法与检测点：Run/RunOnce 注册表键、
  启动目录、服务创建、计划任务、WMI 事件订阅。每类给出写入命令、重启复验流程、
  以及从防御侧看应该记录什么。强调「写入成功 ≠ 持久化成立」——必须重启验证。
summary_en: >
  Five Windows persistence mechanisms with their implementation, verification and
  detection points: Run/RunOnce registry keys, startup folders, service creation,
  scheduled tasks, and WMI event subscriptions. Each includes the write command,
  the reboot-and-verify flow, and what a defender should log. The discipline is
  that a successful write does not prove persistence — only a reboot does.
board: "windows"
category: "techniques"
signals:
  - "persistence"
  - "run key"
  - "runonce"
  - "startup folder"
  - "scheduled task"
  - "schtasks"
  - "service creation"
  - "sc create"
  - "wmi subscription"
  - "autostart"
  - "持久化"
  - "自启动"
  - "计划任务"
  - "服务创建"
  - "注册表自启"
  - "启动目录"
keywords:
  - "Windows persistence"
  - "Run registry key"
  - "startup folder"
  - "sc create"
  - "schtasks"
  - "WMI event subscription"
  - "autoruns"
  - "persistence verification"
  - "reboot persistence"
mcp_tools:
  - "workspace_write_text"
  - "kb_router"
difficulty: "intermediate"
tags: ["persistence", "registry", "service", "scheduled-task", "wmi", "windows"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# Windows 持久化：注册表、服务、计划任务与 WMI

## 场景

需要在 Windows 上验证「某个程序能否在重启后自动运行」，或者分析一个样本用了哪几类持久化。目标是**可复现、可验证、可清理**，不是堆技术名词。

**核心纪律：写入成功不等于持久化成立。** 必须重启（或注销重登）后复验，才算验证完成。很多「持久化」在实际环境里因为权限、路径、策略而失效。

## 输入信号

| 信号 | 指向 |
|---|---|
| 注册表里有 `...\CurrentVersion\Run` 项 | Run 键持久化 |
| `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` 有文件 | 启动目录 |
| `sc query` 出现陌生服务 | 服务持久化 |
| `schtasks /query` 出现陌生任务 | 计划任务 |
| WMI 有 `__EventFilter` / `CommandLineEventConsumer` | WMI 订阅 |
| Autoruns 里出现红色条目 | 未签名/路径可疑的自启项 |

## 1. Run / RunOnce 注册表键

最简单，用户级权限即可。

```powershell
# 写入（当前用户）
New-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" `
  -Name "MyApp" -Value "C:\path\to\app.exe" -PropertyType String -Force

# 写入（所有用户，需要管理员）
New-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" `
  -Name "MyApp" -Value "C:\path\to\app.exe" -PropertyType String -Force

# 验证
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
```

### 变体位置

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run   (32 位视图)
HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders
```

### 复验

```powershell
# 注销重登（Run 是登录时执行，不是开机）
shutdown /l

# 或重启
shutdown /r /t 0
```

重登后检查进程：

```powershell
Get-Process | Where-Object { $_.Path -like "*app.exe*" }
```

**判据**：进程存在且路径匹配。仅仅注册表项存在不算。

### 检测点

- 注册表审计（`HKLM\...\Run` 的写入事件，Event ID 4657）
- Autoruns 的 Logon 标签
- Sysmon Event ID 13（注册表值设置）

## 2. 启动目录

```powershell
# 当前用户
$startup = [Environment]::GetFolderPath("Startup")
Copy-Item "C:\path\to\app.exe" -Destination $startup

# 所有用户
$commonStartup = [Environment]::GetFolderPath("CommonStartup")
Copy-Item "C:\path\to\app.exe" -Destination $commonStartup

# 验证
Get-ChildItem $startup, $commonStartup
```

实际路径：

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup
```

**注意**：启动目录里的 `.lnk` 快捷方式同样有效，且更隐蔽（目标路径藏在 LNK 里）。

### 复验

注销重登，检查进程。启动目录在用户登录时执行。

## 3. 服务创建

需要管理员权限。服务是系统级持久化，开机即启动。

```powershell
# 创建服务
sc.exe create MyService binPath= "C:\path\to\app.exe" start= auto

# 或
New-Service -Name "MyService" -BinaryPathName "C:\path\to\app.exe" `
  -StartupType Automatic

# 启动
sc.exe start MyService

# 验证
sc.exe query MyService
Get-Service MyService | Format-List *
```

### 常见变体

```text
binPath 指向 LOLBin：
  sc create X binPath= "cmd.exe /c C:\path\script.bat"
  sc create X binPath= "rundll32.exe C:\path\payload.dll,EntryPoint"
  sc create X binPath= "powershell.exe -enc <base64>"

服务 DLL：
  svchost 托管，需要 ServiceDll 注册表项
```

### 复验

```powershell
# 重启
shutdown /r /t 0

# 重启后
sc.exe query MyService
Get-Process -Name app
```

**判据**：服务状态 `RUNNING` 且进程存在。

### 检测点

- 安全日志 Event ID 7045（新服务安装）
- Sysmon Event ID 1（进程创建，父进程 services.exe）
- 服务可执行文件的路径与签名

### 清理

```powershell
sc.exe stop MyService
sc.exe delete MyService
```

## 4. 计划任务

灵活度最高：可设触发器、权限、隐藏。

```powershell
# 创建（登录时触发）
schtasks /create /tn "MyTask" /tr "C:\path\to\app.exe" /sc onlogon /ru "%USERNAME%"

# 创建（开机时触发，需要管理员）
schtasks /create /tn "MyTask" /tr "C:\path\to\app.exe" /sc onstart /ru SYSTEM

# 创建（定时）
schtasks /create /tn "MyTask" /tr "C:\path\to\app.exe" /sc minute /mo 30

# 验证
schtasks /query /tn "MyTask" /v /fo LIST
```

### PowerShell 方式（更细的控制）

```powershell
$action = New-ScheduledTaskAction -Execute "C:\path\to\app.exe"
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERNAME" -LogonType Interactive
Register-ScheduledTask -TaskName "MyTask" -Action $action -Trigger $trigger -Principal $principal
```

### 隐藏与规避

```text
- 任务名使用系统样式的 GUID
- 放在 \Microsoft\Windows\ 子目录下，混在系统任务里
- 触发器设为「空闲时」或「事件触发」，降低可见性
- 用 SYSTEM 权限 + 无窗口程序
```

### 复验

```powershell
# 手动触发，不必等触发器
schtasks /run /tn "MyTask"

# 或重启验证 onstart / onlogon
shutdown /r /t 0
```

**判据**：手动运行能拉起进程；重启后按触发器条件能自动运行。

### 检测点

- 安全日志 Event ID 4698（任务创建）
- `C:\Windows\System32\Tasks\` 下的任务 XML 文件
- Sysmon Event ID 1 的父进程 `taskeng.exe` / `svchost.exe`

### 清理

```powershell
schtasks /delete /tn "MyTask" /f
```

## 5. WMI 事件订阅

最隐蔽的一类：不写文件、不建服务，靠 WMI 仓库里的三个对象联动。

### 三个组件

```text
__EventFilter           触发器（什么事件）
CommandLineEventConsumer 动作（执行什么）
__FilterToConsumerBinding 绑定（把前两者连起来）
```

### 落地

```powershell
# 1. 事件过滤器（系统启动后 5 分钟触发）
$filter = Set-WmiInstance -Class __EventFilter -Namespace "root\subscription" -Arguments @{
    Name = "MyFilter"
    EventNamespace = "root\cimv2"
    QueryLanguage = "WQL"
    Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 300"
}

# 2. 消费者（执行命令）
$consumer = Set-WmiInstance -Class CommandLineEventConsumer -Namespace "root\subscription" -Arguments @{
    Name = "MyConsumer"
    CommandLineTemplate = "C:\path\to\app.exe"
}

# 3. 绑定
Set-WmiInstance -Class __FilterToConsumerBinding -Namespace "root\subscription" -Arguments @{
    Filter = $filter
    Consumer = $consumer
}
```

### 验证

```powershell
Get-WmiObject -Namespace root\subscription -Class __EventFilter
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding
```

### 复验

重启，等待触发条件满足（本例是 uptime >= 300 秒），检查进程。

### 检测点

- Sysmon Event ID 19/20/21（WMI 事件订阅）
- `root\subscription` 命名空间的写入
- 多数 EDR 会直接告警 `CommandLineEventConsumer`

### 清理

```powershell
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding |
  Where-Object { $_.Filter -like "*MyFilter*" } | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer |
  Where-Object { $_.Name -eq "MyConsumer" } | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class __EventFilter |
  Where-Object { $_.Name -eq "MyFilter" } | Remove-WmiObject
```

## 6. 攻击链 / 工作流

```text
确定目标权限
  ├─ 普通用户
  │    → Run/RunOnce（HKCU）
  │    → 启动目录
  │    → 用户级计划任务（onlogon）
  └─ 管理员
       → HKLM Run
       → 服务（auto start）
       → 计划任务（onstart / SYSTEM）
       → WMI 订阅

每类都要走完三步：
  写入 → 手动触发验证 → 重启/重登复验
  然后记录：注册表项 / 服务名 / 任务名 / WMI 对象名（用于清理）
```

## 7. 证据与验证闭环

**观察到的**：

- 写入命令的完整输出
- 注册表导出（`reg export`）、`sc qc`、`schtasks /query /v`、WMI 对象查询结果
- 重启前后的进程列表对比
- 任务管理器 / Autoruns 的截图

**推断的**（标注待验证）：

- 「持久化成功」—— 必须有重启后进程存在的证据
- 「这个服务是恶意的」—— 需要看二进制签名与路径
- 「WMI 订阅生效」—— 需要等触发条件实际满足

**未覆盖的**：

- 组策略级别的持久化（域环境）
- 驱动级持久化（需要签名，见 pe-reverse）
- Bootkit / UEFI 级（需要固件访问，见 general/hardware）
- 计划任务的 COM handler 变体（不走可执行文件）

## 8. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 证据落盘 | `workspace_write_text` | 注册表导出、服务配置、任务 XML |
| 知识库路由 | `kb_router` | `board="windows"`，信号 `persistence` / `run key` |
| 落地文件分析 | 转 `pe-reverse` | 持久化指向的二进制 |

## 9. 常见误判

| 误判 | 实际 |
|---|---|
| 注册表项写进去就是持久化成功 | 必须重登/重启后进程真的起来 |
| Run 键是开机执行 | 是**用户登录**时执行，服务才是开机 |
| 服务创建后立即运行 | `start= auto` 要等下次启动，或手动 `sc start` |
| 计划任务创建就生效 | 触发器条件不满足时不会运行，要手动 `/run` 验证 |
| WMI 订阅写进去就能触发 | 事件条件（如 uptime）可能需要等几分钟 |
| 清理只删注册表项 | 服务要 `sc delete`，任务要 `schtasks /delete`，WMI 要删三个对象 |
