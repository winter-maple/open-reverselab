# Knowledge Base

AI 使用说明：[AI-USAGE.md](AI-USAGE.md)

Reusable knowledge lives here. Unlike `notes/`, this is not per-case evidence; it is a tactical reference library.

| Area | Path | Content |
|---|---|---|
| Web CTF | [ctf-website](ctf-website/README.md) | 25 类 118 篇 — Web 攻击全表面 + 云原生 + CVE 实战 + DoS |
| APK Reverse | [apk-reverse](apk-reverse/README.md) | 8 类 26 篇 — APK/DEX 逆向 |
| PE Reverse | [pe-reverse](pe-reverse/README.md) | 10 类 33 篇 — Windows 本地代码执行 + PE 分析 |
| Windows | [windows](windows/README.md) | 4 篇 — Windows 生态攻击面（配置注入/持久化/组件滥用，非 PE 二进制） |
| General | [general](general/README.md) | 11 类 29 篇 — 密码学/协议/内核漏洞/方法论/语言/应用/固件/硬件/射频/AI 安全 |

篇数以 `python scripts/misc/check_doc_counts.py` 的校验结果为准（该门禁已进 CI）；
新增文章后需同步本表与站点文档，否则 `check_doc_counts.py` 会报错。
