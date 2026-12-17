# Reverse Engineering Agent Instructions

@AGENTS.md
@AI-USAGE.md

## 快速提示

- **按板块裁剪 MCP 上下文（可选，日常单领域可裁剪 50%~92% 工具 Schema Token）**：
  `python scripts/misc/switch_mcp_profile.py --profile <core|ctf|ops|general|android|pe|android-full|all>`
  （`core` 10 / `ctf` 22 / `ops` 30 / `general` 47 / `android` 50 / `pe` 60 / `android-full` 71 / `all` 124；运维写删类工具收口在 `ops`，底层原始 ADB 与补丁收口在 `android-full`）
- **环境快照刷新**：`python scripts/misc/env_snapshot.py`
- **板块入口**：[boards/README.md](boards/README.md) · **Codex 契约**：[CODEX.md](CODEX.md)
