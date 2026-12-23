# Boards Index

每个 board 对应一个分析领域。进入具体 board 前先阅读其 `README.md` 和 `AI-USAGE.md`。

| Board | 知识库 (`kb/`) 板块 | 用途 |
|---|---|---|
| [android](android/README.md) | [apk-reverse](../kb/apk-reverse/) | APK 逆向、DEX、Frida、重打包、签名 |
| [windows](windows/README.md) | [pe-reverse](../kb/pe-reverse/)、[windows](../kb/windows/) | PE 分析、x64dbg、Ghidra、Procmon、YARA/Sigma |
| [ctf-website](ctf-website/README.md) | [ctf-website](../kb/ctf-website/) | Web CTF、JS Hook、浏览器行为、HTTP payload |
| [general](general/README.md) | [general](../kb/general/) | 通用安全/密码学/协议/固件/IoT/无线电/AI安全 |
| [misc](misc/README.md) | — | MCP 工具、技能、环境、自动化 |

板块与知识库的唯一映射表定义在 `reverselab_core.boards`（`WORKSPACE_TO_KB_BOARDS` / `KB_TO_WORKSPACE_BOARD` / `BOARD_ALIASES`）；完整任务路由见 [AI-USAGE.md](../AI-USAGE.md)。
