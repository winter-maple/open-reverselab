# 通用逆向技术库

跨平台逆向技术库。覆盖密码算法、协议、研究型对抗与方法论、Linux 内核漏洞。

## 完整目录（11 类 / 30 篇）

### cheating — 游戏与对抗研究（6）

- [`cheating/01-memory-hacking.md`](cheating/01-memory-hacking.md) — 内存搜索与修改
- [`cheating/02-packet-interception.md`](cheating/02-packet-interception.md) — 封包拦截与修改
- [`cheating/03-esp-wallhack-rendering.md`](cheating/03-esp-wallhack-rendering.md) — 透视/ESP 渲染技术
- [`cheating/04-anti-cheat-bypass.md`](cheating/04-anti-cheat-bypass.md) — 反作弊系统绕过
- [`cheating/05-speedhack-time-manipulation.md`](cheating/05-speedhack-time-manipulation.md) — 加速/时间操控
- [`cheating/06-anti-cheat-detection-mechanisms.md`](cheating/06-anti-cheat-detection-mechanisms.md) — 反作弊检测机制：内存扫描 / 回调 / ETW / VBS

### crypto — 密码算法（3）

- [`crypto/01-algorithm-identification.md`](crypto/01-algorithm-identification.md) — 算法盲识别：从字节特征反推加密/哈希/压缩算法
- [`crypto/02-custom-obfuscation-reverse.md`](crypto/02-custom-obfuscation-reverse.md) — 自定义混淆/加密还原方法论
- [`crypto/03-prng-randomness-cracking.md`](crypto/03-prng-randomness-cracking.md) — 伪随机数生成器(PRNG)破解 — 从输出恢复内部状态与种子

### methodology — 逆向方法论（2）

- [`methodology/01-reverse-checklist-first-30-min.md`](methodology/01-reverse-checklist-first-30-min.md) — 拿到样本的前30分钟清单
- [`methodology/02-toolchain-decision-tree.md`](methodology/02-toolchain-decision-tree.md) — 按信号选工具决策树

### protocol — 协议逆向（3）

- [`protocol/01-unknown-protocol-reverse.md`](protocol/01-unknown-protocol-reverse.md) — 未知协议逆向方法论
- [`protocol/02-protobuf-flatbuffers-reverse.md`](protocol/02-protobuf-flatbuffers-reverse.md) — Protobuf / FlatBuffers 无 Schema 逆向
- [`protocol/03-mqtt-analysis.md`](protocol/03-mqtt-analysis.md) — MQTT 协议分析与 broker 探测

### kernel — Linux 内核漏洞（5）

- [`kernel/01-page-cache-write-family.md`](kernel/01-page-cache-write-family.md) — Page-Cache 写入家族：Copy Fail / Dirty Frag / Fragnesia
- [`kernel/02-slab-cross-cache.md`](kernel/02-slab-cross-cache.md) — Slab 跨缓存释放（CVE-2026-31429）
- [`kernel/03-mm-null-ptrace-bypass.md`](kernel/03-mm-null-ptrace-bypass.md) — mm-NULL ptrace check bypass / FD theft（CVE-2026-46333）
- [`kernel/04-cifswitch-nss-privesc.md`](kernel/04-cifswitch-nss-privesc.md) — CIFSwitch cifs.spnego 身份混淆（QVD-2026-29453）
- [`kernel/05-pintheft-io-uring-page-cache.md`](kernel/05-pintheft-io-uring-page-cache.md) — PinTheft: RDS zcopy double-free + io_uring 页缓存写入（QVD-2026-27616）

### languages — 语言运行时逆向（4）

- [`languages/01-go-binary-triage.md`](languages/01-go-binary-triage.md) — Go 二进制初筛：BuildInfo / pclntab / 符号与模块还原
- [`languages/02-rust-binary-triage.md`](languages/02-rust-binary-triage.md) — Rust 二进制初筛：panic 特征、cargo-auditable、符号 demangle
- [`languages/03-python-bundle-bytecode-reverse.md`](languages/03-python-bundle-bytecode-reverse.md) — Python 打包产物与字节码安全静态逆向：PyInstaller / .pyc / Nuitka
- [`languages/04-java-jar-bytecode-reverse.md`](languages/04-java-jar-bytecode-reverse.md) — Java 字节码与 JAR/WAR/Spring Boot 归档静态逆向：常量池 Sink / Manifest / Java Agent / 依赖坐标

### applications — 应用层逆向（3）

- [`applications/01-electron-asar-ipc.md`](applications/01-electron-asar-ipc.md) — Electron ASAR 归档结构与 IPC 边界攻击面
- [`applications/02-macho-ios-ipa-triage.md`](applications/02-macho-ios-ipa-triage.md) — Mach-O 与 iOS IPA 静态初筛：FairPlay 与 Entitlements
- [`applications/03-elf-userland-checksec-gdb.md`](applications/03-elf-userland-checksec-gdb.md) — Linux ELF 用户态初筛：checksec 与 GDB 断点规划

### firmware — 固件与嵌入式（1）

- [`firmware/01-firmware-extraction-analysis.md`](firmware/01-firmware-extraction-analysis.md) — 固件提取与文件系统分析：容器识别、squashfs/jffs2/ubifs 解包、U-Boot 与设备树、加密与签名边界

### ai-security — AI / LLM 安全（1）

- [`ai-security/01-llm-attack-surface.md`](ai-security/01-llm-attack-surface.md) — LLM 应用攻击面：系统提示提取、直接/间接注入、越狱、工具滥用、RAG 投毒、模型提取

### hardware — 硬件与嵌入式调试（1）

- [`hardware/01-debug-port-and-flash-access.md`](hardware/01-debug-port-and-flash-access.md) — 硬件调试口定位与 Flash 读取：UART/JTAG/SWD、openocd、SPI/NAND、glitching 边界

### radio — 无线与射频（1）

- [`radio/01-wireless-protocol-capture-decode.md`](radio/01-wireless-protocol-capture-decode.md) — 无线协议抓包与解码：BLE / Sub-GHz / LoRa / NFC 的频段、调制与重放边界

## 文档质量基线

每篇正文必须包含：H1 标题、可运行示例、工作流/攻击链、证据与验证闭环、MCP 工具映射，并且本地 Markdown 链接必须可解析。

```powershell
python scripts/misc/kb_doc_audit.py
```

## 标准工作流

```text
固定输入与哈希 → 建立假设 → 单变量实验 → 独立脚本重放 → 输出 diff/hash → 证据归档
```
