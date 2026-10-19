# Scripts

分析脚本和自动化工具。

## 目录

| 目录 | 用途 |
|---|---|
| `_shared/` | 跨领域脚本 (crypto, Ghidra) |
| `android/` | Android 分析脚本 (Frida, repack) |
| `ctf-website/` | Web CTF 脚本 (probe, CVE pipeline) |
| `misc/` | 通用脚本 (healthcheck, tool management) |
| `windows/` | Windows 分析脚本 (debug, Frida, Procmon) |

一次性、按案例命名的脚本不放这里：它们归 `cases/<case>/scripts/`
（`cases/` 整目录被 `.gitignore` 排除）。本目录只保留跨案例复用的工具。
