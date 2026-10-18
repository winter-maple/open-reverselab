# Windows 技术库

Windows 生态攻击面（**非 PE 二进制**）：应用配置注入、持久化、系统组件滥用等。
PE/二进制样本的逆向分析（壳、脱壳、VMP、Hook、patch）见
[`kb/pe-reverse/`](../../pe-reverse/README.md)。

攻击网：[`attack-network.md`](attack-network.md)

## 完整目录

### 本地代码执行

- [`notepadpp-config-injection.md`](notepadpp-config-injection.md) — Notepad++ config.xml 命令注入（CVE-2026-48778）

### 待补路径

以下路径已在攻击网和 `kb-index.json` 登记（`status: planned`），正文待写：

- 持久化：Run 键 / 服务 / 计划任务 / WMI 事件订阅
- 组件劫持：COM CLSID / DLL 搜索顺序 / 未加引号服务路径
- 浏览器 Native Messaging
