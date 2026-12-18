---
id: "general/cheating/06-anti-cheat-detection-mechanisms"
title: "反作弊与检测机制分析"
title_en: "Anti-Cheat Detection Mechanism Analysis"
summary: >
  从检测者视角系统分析现代反作弊：启动信任链、用户态/内核态采集面、内存与完整性校验、句柄/线程/调用链取证、遥测与服务端行为/ML 检测，以及 EAC/BattlEye/Vanguard/Ricochet/移动端 AC 的实现差异和逆向验证方法。
summary_en: >
  Detection-side analysis of modern anti-cheat: boot trust chain, usermode/kernel telemetry, memory and integrity validation, handle/thread/call-chain forensics, server-side behavioral and ML detection, implementation differences among EAC/BattlEye/Vanguard/Ricochet/mobile AC, and reverse-engineering validation methodology.
board: "general"
category: "cheating"
signals:
  - "检测机制"
  - "detection mechanism"
  - "anti-cheat detection"
  - "integrity check"
  - "memory scan"
  - "ObRegisterCallbacks"
  - "ETW"
  - "行为检测"
  - "server-side detection"
  - "VBS"
  - "HVCI"
  - "secure boot"
  - "DMA detection"
mcp_tools:
  - "triage_pe"
  - "ghidra_headless_analyze"
  - "ghidra_summary_call_focus"
  - "rizin_imports"
  - "search_pattern"
  - "rizin_assemble_bytes"
  - "pe_address_to_offset"
  - "project_skills_status"
keywords:
  - "anti-cheat"
  - "detection mechanism"
  - "EAC"
  - "BattlEye"
  - "Vanguard"
  - "Ricochet"
  - "ACE"
  - "ETW"
  - "integrity check"
  - "server-side ML"
difficulty: "advanced"
tags:
  - "anti-cheat"
  - "detection"
  - "game-security"
  - "kernel"
  - "telemetry"
  - "ML"
language: "zh-CN"
last_updated: "2026-08-05"
related_articles:
  - "general/cheating/01-memory-hacking"
  - "general/cheating/04-anti-cheat-bypass"
---
# 反作弊与检测机制分析

## 场景

分析目标不是“如何绕过”，而是“反作弊凭什么能发现、什么时候发现、在哪里留下证据”。理解检测机制是评估风险、判断触发条件、设计可验证实验的基础。

现代反作弊通常不是单一程序，而是一条从硬件信任根到游戏服务器端的检测链。任何一层都可能只产生信号，也可能直接封禁；多数产品刻意不做即时响应，而是先收集关联数据，延迟处罚以减少作弊者对自己触发点的判断。

## 检测模型总览

```
Boot / Firmware Trust Chain
  └─ Secure Boot / Measured Boot / TPM / VBS / HVCI / VTL1
Kernel-Mode Anti-Cheat
  ├─ Process/Thread/Image callbacks
  ├─ Object manager callbacks
  ├─ Handle table / VAD / memory scan
  ├─ ETW / minifilter / network filter
  └─ DMA / hypervisor integrity monitoring
User-Mode Anti-Cheat
  ├─ Module / PEB / LDR validation
  ├─ Hook and debugger detection
  ├─ File / registry / window / device scan
  └─ Time / API provenance checks
Game Client / Engine
  ├─ Code section integrity
  ├─ Packet signing / anti-replay
  └─ Engine-level validation points
Server / Cloud
  ├─ Authoritative simulation
  ├─ Movement / hit / input validation
  ├─ Telemetry correlation
  └─ ML / reputation / replay review
```

检测机制的关键区别不在“有没有扫描”，而在：

- 采集位置：用户态、内核态、引擎、网络、服务器、云端。
- 证据强度：单点信号、关联信号、可复现证据。
- 响应策略：即时踢出、延迟封禁、软封禁、仅标记。
- 成本与误报：扫描频率越高，性能开销和误报风险越大。

## 检测面分类

| 检测面 | 检测内容 | 典型证据 | 响应特点 |
|---|---|---|---|
| 身份与基线 | 账号、硬件指纹、设备信誉、TPM/EFI 状态 | 硬件 ID、启动状态、设备指纹 | 跨账号/跨设备关联 |
| 环境 | VM、Hypervisor、调试器、测试签名、未知驱动 | CPUID、ACPI、调试端口、启动配置 | 常在启动/进游戏时判定 |
| 存在性 | 进程、模块、驱动、服务、窗口、文件、注册表、设备 | 名称、路径、哈希、签名、句柄 | 特征覆盖率高，容易更新 |
| 完整性 | PE、代码段、页面属性、签名、启动链 | CRC/SHA、页权限、VAD/PEB/LDR 一致性 | 对抗补丁和持久修改 |
| 行为 | API/syscall 来源、调用栈、线程、句柄、时间、输入、移动 | 调用链、时间戳、命中率、轨迹 | 需要基线，常用于延迟处罚 |
| 遥测 | ETW、WMI、崩溃转储、截图、网络元数据 | Provider 事件、日志、dump | 主要服务关联与审计 |
| 服务器 | 模拟结果、包序列、命中判定、声望、举报 | 服务端日志、ML 分数 | 延迟最高，误报最低 |

## 启动信任链与硬件环境检测

PC 端反作弊越来越依赖操作系统启动链作为信任根：

- Secure Boot：阻止未签名 UEFI 应用和 bootkit 加载。
- Measured Boot / TPM：把启动组件哈希写入 PCR，用于远程证明和完整性校验。
- VBS / HVCI：让内核运行在虚拟化保护之下，限制可执行内存和驱动权限。
- VTL1 / Vanguard：把关键反作弊组件和数据映射到 Hyper-V 的更高虚拟信任级别，普通 VTL0 内核不可见。
- IOMMU / DMA 防护：通过 VT-d/AMD-Vi 限制 PCIe 设备 DMA 范围，并检测可疑 DMA 设备或异常物理内存访问。

这些机制本身不是“扫作弊”，而是提高整个检测链的可信度：如果驱动签名、启动配置和内核完整性不可信，后续所有用户态检测都可以被篡改。

检测器常用可观察信号：

- `CPUID` hypervisor 位、`SMBIOS` 固件信息。
- `KdDebuggerEnabled`、`NtQuerySystemInformation(SystemKernelDebuggerInformation)`。
- 测试签名策略、`CI` 策略、`Secure Boot` 状态。
- 已加载的内核模块签名链。
- ACPI `DMAR`/`IVRS` 与 IOMMU 配置。
- 可疑 PCIe 设备（FPGA/DMA 板卡）和 Thunderbolt 控制器状态。

## 用户态检测面

### 模块与加载路径

传统 DLL 注入会留下 `LoadLibrary`/`LdrLoadDll` 痕迹，因此检测器会交叉验证：

- `PEB->Ldr` 模块链表。
- `LdrpHashTable` 与链表的一致性。
- 模块的磁盘路径、签名、节区哈希。
- `Load Image` 通知回调记录。
- 线程起始地址是否落在受信任模块内。

### Hook 检测

用户态 hook（IAT、EAT、inline、VEH）的通用特征是“受信任模块代码被改写”。检测器常见做法：

1. 读取 `ntdll.dll` 等关键模块的磁盘文件或已知副本。
2. 对加载到内存的节区做逐字节比较。
3. 检查 IAT/EAT 表项是否指向未知模块。
4. 检查 `INT3`、`JMP`、`CALL` 指令序列是否异常。
5. 周期性重校验，避免只检查一次。

伪代码形式：

```cpp
bool VerifyModuleIntegrity(HMODULE mod, const uint8_t* diskHash) {
    PIMAGE_NT_HEADERS nt = RtlImageNtHeader(mod);
    uint8_t* base = (uint8_t*)mod;
    for (auto& sec : EnumerateSections(nt)) {
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint8_t digest[32];
        HashBuffer(base + sec.VirtualAddress, sec.SizeOfRawData, digest);
        if (!ConstantTimeEquals(digest, ExpectedDigest(sec))) {
            Report("integrity", base, sec.Name, digest);
            return false;
        }
    }
    return true;
}
```

### 反调试与反分析

常见检测包括 `IsDebuggerPresent`、`NtQueryInformationProcess(ProcessDebugPort)`、`NtQueryInformationProcess(ProcessDebugObjectHandle)`、`ProcessBasicInformation` 的 `InheritedFromUniqueProcessId`、`PEB->BeingDebugged`，以及通过 `RDTSC`/`QueryPerformanceCounter` 检查断点造成的执行时间异常。

这类检测不是总能单独定罪，通常作为“分析环境信号”进入综合评分。

### 窗口、文件和注册表

许多用户态检测器会枚举：

- 已知 cheat 的窗口类名和进程名。
- 已知工具目录和文件名。
- 服务、驱动、自启动项。
- Cheat Engine、调试器、录屏/注入工具、模拟器相关设备。

这类信号优点是实现简单，缺点是特征固定、更新慢，容易被改名绕过。现代产品不会只靠它下结论。

## 内核态检测面

### Windows 通知与对象回调

反作弊驱动常注册这些回调：

| 回调 | 观察内容 |
|---|---|
| `PsSetCreateProcessNotifyRoutine` | 进程创建/退出 |
| `PsSetCreateThreadNotifyRoutine` | 线程创建/退出 |
| `PsSetLoadImageNotifyRoutine` | 映像加载 |
| `ObRegisterCallbacks` | 进程/线程句柄创建与复制 |
| `CmRegisterCallback` | 注册表操作 |
| `IoRegisterFsRegistrationChange` | 文件系统过滤驱动加载 |
| `FltRegisterFilter` | 文件访问 |
| WFP callout | 网络流量 |

这些回调把“事件发生”变成“可执行检测的时机”。例如线程创建回调可以立即检查 `Win32StartAddress`；映像加载回调可以立即校验签名和哈希。

### Handle Table 扫描

进程保护型反作弊会定期枚举系统句柄表，寻找其他进程对游戏进程/线程打开的句柄：

```cpp
// 检测器伪代码：枚举句柄并标记可疑打开者
NTSTATUS ScanHandles(PEPROCESS target) {
    PVOID buf = nullptr;
    ULONG len = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemHandleInformation, buf, 0, &len);
    do {
        if (buf) ExFreePool(buf);
        buf = Allocate(len + 0x1000);
        if (!buf) return STATUS_INSUFFICIENT_RESOURCES;
        status = ZwQuerySystemInformation(SystemHandleInformation, buf, len, &len);
    } while (status == STATUS_INFO_LENGTH_MISMATCH);
    if (!NT_SUCCESS(status)) return status;

    auto* info = (PSYSTEM_HANDLE_INFORMATION)buf;
    for (ULONG i = 0; i < info->HandleCount; i++) {
        auto& h = info->Handles[i];
        PEPROCESS owner = nullptr;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)h.UniqueProcessId, &owner))) continue;
        if (owner == target || IsWhitelisted(owner)) { ObDereferenceObject(owner); continue; }
        // 注意：SystemHandleInformation 不带 Object 指针，
        // 精确识别句柄指向对象需用 SystemExtendedHandleInformation + ObReferenceObjectByHandle 核对类型
        if (HandlePointsTo(h, target)) {
            Report("handle", h.UniqueProcessId, h.HandleValue, h.GrantedAccess);
        }
        ObDereferenceObject(owner);
    }
    return STATUS_SUCCESS;
}
```

检测目标不是“句柄存在”，而是“谁、以什么权限、为什么打开”。反作弊会记录调用者进程、访问掩码、句柄生命周期。

### VAD 与隐藏内存

内核检测器可以遍历目标进程的 `VAD`（Virtual Address Descriptor）树，核对每个提交区域是否可解释：模块、堆、栈、JIT、显卡驱动、引擎分配。异常项包括：

- 无磁盘映像的 `RWX` 大区域。
- 从 VAD 树移除但仍可执行的隐藏区域。
- 页权限与原始 PE 节区不匹配。
- 私有内存中存在已知作弊代码特征。

### 内存特征扫描

反作弊会在游戏进程和系统进程中扫描：

- 已知 cheat/loader 的字节模式。
- 可疑字符串（`/dev/mem`、驱动名、进程名）。
- 明显的高熵 shellcode 块。
- 被修改的函数序言（hook stub）。

扫描频率通常低于帧率，且会结合随机化采样、多线程分片和 CPU 亲和性，避免被固定节奏绕过。

### ETW 与内核遥测

ETW 提供比 API hook 更底层的系统事件，反作弊会订阅：

- `Microsoft-Windows-Kernel-Process`：进程/线程/映像。
- `Microsoft-Windows-Kernel-File`：文件操作。
- `Microsoft-Windows-Sysmon`（如果存在）：进程创建、网络、映像加载。
- 自定义 provider：反作弊自身埋点。

ETW 的价值是“调用链难以完全隐藏”，即使绕过 ntdll hook，内核事件仍然可能记录操作上下文。

## 行为、遥测与服务端检测

### 权威模拟与移动验证

在线游戏服务器通常掌握权威状态，客户端只发送输入。反作弊会把客户端位置、移动、射击与服务器模拟结果比较：

- 移动速度是否超过角色能力上限。
- 转向速度是否超过人类或物理限制。
- 命中是否发生在合法视野/遮挡条件下。
- 两帧之间的位移与时间戳是否一致。
- 客户端上报的时钟与服务器时钟偏差是否稳定。

服务器检测的优势是客户端篡改再彻底也无法伪造最终结算，缺点是只能发现“影响服务端状态”的作弊，对纯视觉外挂（ESP 只读不改）帮助有限。

### ML 与延迟处罚

ML 检测不是单一特征，而是把大量事件组合成特征向量：

- 命中率、爆头率、反应时间。
- 视角速度、瞄准轨迹、转身模式。
- 账号年龄、设备历史、举报密度。
- 同账号在不同局/不同模式的分布。

延迟处罚（shadow ban、trust factor、软封禁）让作弊者无法通过“封号时间”确定触发点，也让厂商有更多时间收集证据。

### 遥测与审计

服务器侧会保留：

- 每局关键状态和输入样本。
- 客户端完整性报告。
- 反作弊事件日志。
- 崩溃转储和内存快照。
- 截图/录制样本（部分产品）。

这些数据不一定触发实时动作，但用于事后分析、批量封禁和模型训练。

## 厂商实现差异

| 产品 | 检测层次 | 主要特征 | 分析时重点 |
|---|---|---|---|
| EAC | 用户态 DLL + 内核驱动 | handle stripping、模块校验、内存扫描、ETW | 驱动导入、回调注册、扫描周期 |
| BattlEye | `BEClient.dll` + `BEDaisy.sys` | 高频率更新、VMP 保护、句柄/内存/VAD 校验 | 驱动混淆、更新节奏、回调特征 |
| Vanguard | 启动驱动 + VBS/VTL1 | 信任根、hypervisor 监控、调试器封锁 | 启动链、VTL1 隔离、EPT 行为 |
| Ricochet | 内核驱动 + 服务端 ML | 软封禁、行为建模、内核特征扫描 | 遥测事件、ML 分数、封禁延迟 |
| VAC/VACnet | 客户端扫描 + 服务端 | 模块/内存扫描 + ML | 扫描清单、签名更新、历史数据 |
| 移动端 AC（ACE 等） | 用户态/native + 系统检测 | root/Magisk/Xposed/Frida/模拟器检测、native 扫描 | 检测库、native 层、系统 API hook |

## 检测生命周期

```
采集 → 归一化 → 关联 → 评分 → 动作
  │       │        │      │
  │       │        │      ├─ 无动作/仅记录
  │       │        │      ├─ 提示/验证码
  │       │        │      ├─ 踢出/封禁
  │       │        │      └─ 延迟处罚/信任降级
  │       │        └─ 跨设备、跨账号、跨局关联
  │       └─ 时间戳、进程、模块、事件去重
  └─ 用户态/内核态/引擎/服务器多点上报
```

分析反作弊时，要区分“检测点”和“处罚点”。很多机制只产生一个低置信信号，只有多个信号在同时间窗口重合才触发动作。

## 逆向验证方法

### 静态采集

对反作弊 DLL/驱动样本先做：

- `triage_pe`：PE 信息、节区、导入/导出、字符串、签名。
- `rizin_imports`：过滤 `ObRegisterCallbacks`、`PsSetCreateProcessNotifyRoutine`、`EtwRegister`、`ZwQuerySystemInformation` 等关键 API。
- `ghidra_summary_call_focus`：按行为搜索回调注册点和扫描函数。
- 检查服务名、驱动名、`Start` 类型、文件系统 filter altitude、ETW provider GUID。

### 动态观察

在隔离 VM/测试机中：

- 用 Procmon 记录文件、注册表、进程和线程事件。
- 用 x64dbg/WinDbg 对关键 API 下断点，记录调用来源和参数。
- 枚举已加载模块、线程起始地址、窗口类名。
- 枚举内核回调（如果具备内核调试能力），确认注册点。
- 用 `logman`/ETW 观察反作弊订阅的 provider。
- 修改一个已知可检测信号，观察响应时间和日志落点。

### 可验证实验设计

1. 建立干净基线：记录正常启动时的进程、模块、回调、ETW 事件。
2. 引入单一变量：只加载一个测试模块、只开一个句柄、只改一个页面。
3. 重复 N 次，记录是否触发、触发延迟、日志内容。
4. 用独立脚本重放事件，验证“检测条件”而不是“猜测”。

## 检测信号映射表

| 信号 | 检测位置 | 采集方式 | 典型结论 |
|---|---|---|---|
| 未知模块加载 | 用户态/内核 | PEB、LDR、LoadImage callback | 注入风险 |
| 受信任模块被改写 | 用户态 | 内存哈希、IAT/EAT 校验 | hook 风险 |
| 非白名单句柄 | 内核 | Handle table 扫描 | 外部读写工具 |
| 线程起始地址异常 | 内核 | Thread callback、栈回溯 | shellcode 注入 |
| VAD 存在不可解释区域 | 内核 | VAD 遍历、页权限 | 隐藏代码 |
| 内核驱动签名异常 | 启动/内核 | 驱动加载、CI 策略 | 驱动注入 |
| 调试器/测试签名 | 用户态/启动 | 调试 API、启动配置 | 分析环境 |
| 移动/转向异常 | 服务器 | 权威模拟 | aimbot/speedhack |
| 命中/反应异常 | 服务器/ML | 行为特征 | 自动化辅助 |
| 多局同设备异常 | 云端 | 指纹、账号关联 | 跨号作弊 |

## 攻击链

```
识别反作弊组件与版本
→ 映射检测层次（启动/内核/用户态/引擎/服务器）
→ 静态枚举 API、回调、服务、ETW provider
→ 动态采集正常基线和可观测事件
→ 对每个检测点设计单变量实验
→ 记录触发条件、延迟、日志和证据强度
→ 输出检测机制图与风险评估
```

## MCP 工具映射

| 分析步骤 | MCP 工具 | 说明 |
|---|---|---|
| 反作弊样本初筛 | `triage_pe` | 类型、哈希、节区、导入、字符串 |
| 无头静态反编译 | `ghidra_headless_analyze` | 导出反编译函数、字符串与交叉引用摘要 |
| 回调/扫描逻辑定位 | `ghidra_summary_call_focus` | 按 behavior 定位检测函数 |
| 关键 API 导入确认 | `rizin_imports` | 过滤 ETW/回调/句柄 API |
| 特征码定位 | `search_pattern` | 定位 hook 检测、扫描循环 |
| 汇编指令验证 | `rizin_assemble_bytes` | 验证检测分支或调用 stub |
| 地址到文件偏移 | `pe_address_to_offset` | 将虚拟地址映射到文件偏移 |
| 工具链状态 | `project_skills_status` | 检查 Frida/WinDbg 等工具 |

## 证据与验证闭环

- 固定输入样本、SHA256、工具版本和全部参数，先保存未处理 baseline。
- 每个假设至少绑定一个可观察量：事件日志、时间戳、回调触发、句柄出现、模块哈希、行为分数或服务器响应。
- 用独立脚本重放核心变换，并以断言、输出哈希或逐字段 diff 验证，不以“看起来合理”作为结论。
- 原始样本/日志进入 `exports/general/`，派生文件与原件分离并记录转换链。
