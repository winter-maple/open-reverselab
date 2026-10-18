# General Board

通用安全/逆向技术和跨板块知识板块。

## 内容

不属于单一平台（Web/Android/Windows）的通用技术归入此板块：

- 密码学基础与攻击（AES/DES/RSA/ECC 算法层）
- 编码与序列化（Base64/Protobuf/MessagePack/ASN.1）
- 协议分析通用方法（TCP/UDP/SCTP 抓包分析）
- 固件/IoT/嵌入式逆向
- 硬件安全（SPI/I2C/JTAG/UART）
- 无线电安全（BLE/ZigBee/LoRa/NFC）
- 逆向工程通用方法论
- AI/LLM 安全

## 工具链

- Wireshark / tcpdump — 网络抓包
- binwalk / firmware-mod-kit — 固件分析
- Ghidra（多架构） — 反编译
- Rizin / radare2 — 通用反汇编
- angr — 符号执行
- Z3 — 约束求解
- hashcat / john — 密码破解
- openssl / gpg — 密码学工具

## 知识库

通用知识库位于 `kb/general/`，正文按分类放在 `techniques/` 下：

```
kb/general/
└── techniques/
    ├── kernel/        Linux 内核漏洞
    ├── cheating/      游戏作弊与反作弊对抗
    ├── crypto/        密码学攻击
    ├── methodology/   逆向方法论
    ├── protocol/      协议逆向
    ├── languages/     语言运行时逆向（Go 等）
    ├── applications/  应用层逆向（Electron 等）
    ├── firmware/      固件与嵌入式（提取、文件系统、启动链）
    ├── hardware/      硬件调试（UART/JTAG/Flash/glitching）
    ├── radio/         无线协议（BLE/Sub-GHz/LoRa/NFC）
    └── ai-security/   LLM 攻击面（注入、越狱、工具滥用、RAG）
```

所有已登记分类均有正文；攻击图节点见 [`techniques/attack-network.md`](../../kb/general/techniques/attack-network.md)。

## 分析流程

1. 识别目标所属领域（crypto/protocol/cheating/kernel/…）
2. 查知识库 `kb/general/techniques/` 对应分类
3. 按信号选择工具链
4. 输出放入 `exports/general/`，笔记放入 `notes/general/`，样本放入 `samples/general/`，报告放入 `reports/general/`

## 参考

- AI 操作指南：[AI-USAGE.md](AI-USAGE.md)
- 知识库入口：`kb/general/README.md`
