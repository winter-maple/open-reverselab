# Windows 逆向技术库

Windows 平台专项技术库：**非二进制**的 Windows 生态攻击面（应用配置注入、
持久化、系统组件滥用等）。PE/二进制样本的逆向分析（壳、脱壳、VMP、Hook、
patch）归 [PE Reverse 知识库](../pe-reverse/README.md)，两者以"分析对象是否为
PE 二进制"分工。

## 入口

- [完整技术索引](techniques/README.md)
- [攻击网](techniques/attack-network.md)
- Board：`boards/windows/README.md`
- 二进制分析：[`kb/pe-reverse/`](../pe-reverse/README.md)
- 模板：`templates/notes/windows-pe-analysis.md`

## 分析链

```text
目标软件/系统配置 → 配置与组件攻击面分析 → 持久化/代码执行验证 → 检测与防御
```
（PE 样本走 [pe-reverse 分析链](../pe-reverse/README.md)：静态 → 动态 → 脱壳 → IOC → Patch）

## 目录

### 本地代码执行

- [`techniques/notepadpp-config-injection.md`](techniques/notepadpp-config-injection.md) — Notepad++ config.xml 命令注入（CVE-2026-48778）

### 持久化

- [`techniques/persistence.md`](techniques/persistence.md) — Run/RunOnce、启动目录、服务、计划任务、WMI 事件订阅

### 组件滥用

- [`techniques/component-hijack.md`](techniques/component-hijack.md) — COM CLSID / DLL 搜索顺序 / 未加引号服务路径 / PATH 劫持
- [`techniques/browser-native-messaging.md`](techniques/browser-native-messaging.md) — 浏览器扩展与本地程序的 Native Messaging 桥接

### 初始投递与恶意文档

- [`techniques/lnk-shortcut-delivery.md`](techniques/lnk-shortcut-delivery.md) — Windows LNK 快捷方式投递载体与 Tracker 溯源逆向
- [`techniques/office-ole-ooxml-maldoc.md`](techniques/office-ole-ooxml-maldoc.md) — Office OOXML/OLE2 恶意文档、MSI 与 PDF 静态逆向初筛

完整攻击图见 [`techniques/attack-network.md`](techniques/attack-network.md)。
