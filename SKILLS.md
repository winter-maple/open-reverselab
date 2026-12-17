# Recommended Skills

本项目推荐安装以下 Claude Code skills，安装后可直接在项目内通过 `/skill-name` 调用。

## 核心 Skills

| Skill | 用途 | 安装 |
|---|---|---|
| **reverse-lab** | 逆向工程全流程：PE/ELF/APK 分析、Ghidra、x64dbg、Frida | `claude plugins install reverse-lab` |
| **ctf** | CTF 竞赛辅助：Web/Binary/Crypto/Misc 全题型 | `claude plugins install ctf` |

## 可选 Skills

| Skill | 用途 | 安装 |
|---|---|---|
| **android-reverse-engineering** | Android APK/DEX 专项逆向 | `claude plugins install android-reverse-engineering-skill` |
| **gdb** | GDB 调试辅助 | `claude plugins install gdb` |

## 验证

检查 Claude Code 外部插件安装状态：

```bash
claude plugins list
```

> **区分说明**：上述 `claude plugins` 属于 Claude Code 外部插件；而 `reverse_lab_tools` MCP 内置的 `project_skills_status()` 检查的是仓库 `tools/skills/mcp/` 下 3 个本地项目级 MCP 服务（`GhidraMCP`、`JSHookLocal`、`ReverseLabToolsMCP`）的落地状态：

```bash
# 启动 MCP 后让 AI 调用 project_skills_status（核验 tools/skills/mcp/ 下 3 个本地 MCP 服务）
```

## 搭配 codex-session-patcher

使用 [codex-session-patcher](https://github.com/ryfineZ/codex-session-patcher) 配置项目后，AI Agent 会自动路由到对应板块的 `AI-USAGE.md`，skill 提供执行能力，KB 提供知识参考。
