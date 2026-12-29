# Windows 技术库

Windows 生态攻击面（**非 PE 二进制**）：应用配置注入、持久化、系统组件滥用等。
PE/二进制样本的逆向分析（壳、脱壳、VMP、Hook、patch）见
[`kb/pe-reverse/`](../../pe-reverse/README.md)。

攻击网：[`attack-network.md`](attack-network.md)

## 完整目录

### 本地代码执行

- [`notepadpp-config-injection.md`](notepadpp-config-injection.md) — Notepad++ config.xml 命令注入（CVE-2026-48778）

### 持久化

- [`persistence.md`](persistence.md) — Run/RunOnce、启动目录、服务、计划任务、WMI 事件订阅

### 组件滥用

- [`component-hijack.md`](component-hijack.md) — COM CLSID / DLL 搜索顺序 / 未加引号服务路径 / PATH 劫持
- [`browser-native-messaging.md`](browser-native-messaging.md) — 浏览器扩展与本地程序的 Native Messaging 桥接

### 初始投递与恶意文档

- [`lnk-shortcut-delivery.md`](lnk-shortcut-delivery.md) — Windows LNK 快捷方式（MS-SHLLINK）投递载体与 TrackerDataBlock 溯源逆向
- [`office-ole-ooxml-maldoc.md`](office-ole-ooxml-maldoc.md) — Office OOXML/OLE2 恶意文档、MSI 与 PDF 静态逆向初筛
- [`script-stager-deobfuscation.md`](script-stager-deobfuscation.md) — Windows 混淆脚本与多阶段 Stager（PowerShell/Batch/HTA/VBS/JScript）静态去混淆逆向
