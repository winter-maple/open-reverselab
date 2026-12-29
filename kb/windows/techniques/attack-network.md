# Windows 生态攻击网

线性清单不够。攻击网 = 多入口、多分叉的图结构。每个节点是一个 Primitive，每条边是一个验证步骤。

本板块只覆盖**非 PE 二进制**的 Windows 生态攻击面。拿到 EXE/DLL/SYS 走
[`kb/pe-reverse/techniques/attack-network.md`](../../pe-reverse/techniques/attack-network.md)。

## 全网图 (Mermaid)

```mermaid
graph TD
    %% === Layer 0: Entry Points ===
    INSTALLED["已安装软件<br/>Program Files / LocalAppData"]
    CONFIG["配置文件<br/>xml/json/ini/toml"]
    REGISTRY["注册表<br/>HKLM/HKCU Run/Services"]
    SCHEDULE["计划任务<br/>Task Scheduler"]
    SERVICE["系统服务<br/>Service Control Manager"]
    COM["COM / COMhijack<br/>CLSID 劫持"]
    DLLPATH["DLL 搜索顺序<br/>未加引号路径"]
    BROWSER["浏览器扩展<br/>Native Messaging"]

    %% === Layer 1: Config Attack Surface ===
    CFG_PARSE["配置解析器<br/>XML/JSON 反序列化"]
    CFG_EXEC["配置驱动执行<br/>ShellExecute/exec"]
    CFG_POISON["配置污染<br/>写入受控值"]
    CFG_TEMPLATE["模板注入<br/>配置内插值"]

    %% === Layer 2: Persistence ===
    RUNKEY["Run/RunOnce<br/>用户级自启"]
    SERVICE_CREATE["服务创建<br/>sc create"]
    TASK_CREATE["计划任务<br/>schtasks"]
    STARTUP["启动目录<br/>shell:startup"]
    WMI_SUB["WMI 事件订阅<br/>永久消费者"]

    %% === Layer 3: Component Abuse ===
    COM_HIJACK["COM 劫持<br/>HKCU\Software\Classes\CLSID"]
    DLL_HIJACK["DLL 劫持<br/>搜索顺序/幻影 DLL"]
    UNQUOTED["未加引号服务路径<br/>C:\Program.exe"]
    PATH_HIJACK["PATH 劫持<br/>可写目录优先"]
    BROWSER_NM["Native Messaging<br/>宿主清单替换"]

    %% === Layer 4: Execution ===
    SHELL_EXEC["ShellExecute<br/>默认程序/协议处理器"]
    LOLBIN["LOLBin<br/>rundll32/regsvr32/mshta"]
    SCRIPT_HOST["脚本宿主<br/>wscript/cscript"]
    MSI["MSI 自定义动作<br/>CustomAction"]

    %% === Layer 5: Verification ===
    PROC_TREE["进程树<br/>父进程/命令行"]
    FILE_DROP["落地文件<br/>写入路径/权限"]
    REG_DIFF["注册表 diff<br/>前后快照"]
    NET_CALLBACK["外连验证<br/>监听端确认"]
    PERSIST_CHECK["重启保持<br/>重启后复验"]

    %% === Edges ===
    INSTALLED --> CONFIG
    INSTALLED --> REGISTRY
    INSTALLED --> SERVICE
    INSTALLED --> BROWSER

    CONFIG --> CFG_PARSE
    CFG_PARSE --> CFG_EXEC
    CFG_PARSE --> CFG_TEMPLATE
    CFG_POISON --> CFG_EXEC

    REGISTRY --> RUNKEY
    SERVICE --> SERVICE_CREATE
    SCHEDULE --> TASK_CREATE
    REGISTRY --> WMI_SUB

    COM --> COM_HIJACK
    DLLPATH --> DLL_HIJACK
    SERVICE --> UNQUOTED
    PATH_HIJACK --> DLL_HIJACK
    BROWSER --> BROWSER_NM

    CFG_EXEC --> SHELL_EXEC
    SHELL_EXEC --> LOLBIN
    COM_HIJACK --> LOLBIN
    DLL_HIJACK --> SCRIPT_HOST
    MSI --> LOLBIN

    RUNKEY --> PROC_TREE
    SERVICE_CREATE --> PROC_TREE
    TASK_CREATE --> PROC_TREE
    COM_HIJACK --> PROC_TREE
    DLL_HIJACK --> PROC_TREE

    PROC_TREE --> FILE_DROP
    PROC_TREE --> NET_CALLBACK
    FILE_DROP --> REG_DIFF
    REG_DIFF --> PERSIST_CHECK
```

## 典型路径

```text
配置注入
  软件读取 config.xml → 配置值进入 ShellExecute → 命令执行
  → 进程树验证 → 报告

持久化链
  Run 键 / 服务 / 计划任务 → 写入 → 重启 → 复验保持

组件劫持链
  可写目录在 PATH 前 → 放置同名 DLL/EXE → 目标进程加载 → 进程树出现异常父进程

浏览器桥接链
  扩展 Native Messaging 清单 → 替换 host 路径 → 浏览器拉起任意可执行
```

## 攻击网驱动决策

```text
拿到「某个 Windows 软件/系统组件」后:
1. 先判断对象 —— 是 PE 二进制吗?
   是 → 切 kb/pe-reverse/techniques/attack-network.md
   否 → 继续
2. 找配置入口 —— 软件启动读哪些文件? Procmon 过滤 Path 看 ReadFile
3. 配置值流向哪? —— 进入命令行/ShellExecute/模板 → 配置注入
4. 有没有持久化面? —— Run 键/服务/计划任务/COM
5. 有没有组件滥用面? —— 未加引号路径/DLL 搜索顺序/CLSID 劫持
6. 每条路径都要落到验证 —— 进程树、落地文件、注册表 diff、外连
```

## 节点执行口径

```text
入口信号: 配置路径、注册表键、服务名、CLSID、DLL 名、命令行
打点动作: Procmon 过滤、reg query/export、sc qc、schtasks /query、Process Explorer
成功标志: 目标进程拉起、落地文件出现、注册表值变化、监听端收到连接
下一跳: 配置注入 / 持久化 / 组件劫持 / 验证
Evidence: 配置原文、注册表导出、进程树截图、文件哈希、时间线
```

## MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 进程/文件/注册表行为采集 | `procmon_start_capture` / `procmon_stop_capture` / `procmon_export_csv` | 先按路径过滤，避免全量事件淹没 |
| 目标可执行体初筛 | `triage_pe` / `die_scan` / `hash_file` | 配置注入链落地文件仍要按 PE 走一遍 |
| 落地文件静态分析 | `ghidra_headless_analyze` / `ghidra_summary_*` | 交接给 pe-reverse 分支 |
| 证据落盘 | `workspace_write_text` | 注册表导出、配置原文、进程树 |
| 知识库路由 | `kb_router` | `board="windows"` |

## 已收录文章索引

| 路径 | 状态 | 文章 |
|---|---|---|
| 配置注入 | 已收录 | [`notepadpp-config-injection.md`](notepadpp-config-injection.md) |
| 持久化（Run/服务/计划任务/WMI） | 已收录 | [`persistence.md`](persistence.md) |
| COM / DLL / 组件劫持 | 已收录 | [`component-hijack.md`](component-hijack.md) |
| 浏览器 Native Messaging | 已收录 | [`browser-native-messaging.md`](browser-native-messaging.md) |
| LNK 快捷方式投递与溯源 | 已收录 | [`lnk-shortcut-delivery.md`](lnk-shortcut-delivery.md) |
| Office OOXML/OLE2/MSI/PDF 恶意文档 | 已收录 | [`office-ole-ooxml-maldoc.md`](office-ole-ooxml-maldoc.md) |
| 混淆脚本与多阶段 Stager 去混淆 | 已收录 | [`script-stager-deobfuscation.md`](script-stager-deobfuscation.md) |

全部 7 条主路径均已落盘正文并纳入 `kb-index.json`（参见 [板块目录](README.md)）。
