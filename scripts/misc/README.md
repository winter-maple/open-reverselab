# Misc Scripts

通用/环境维护脚本。

## 主要脚本

### 环境与健康检查

- `lab_healthcheck.py` — 实验室环境健康检查
- `first_run_check.py` — 首次打开仓库时检查 Python / uv / Git / 工作区与 `reverse_lab_tools` MCP 配置
- `env_snapshot.py` — 生成本机脱敏环境快照（`~/.open-reverselab/env/env.md`）
- `mcp_smoke_check.py` — 真实启动 `reverse_lab_tools` MCP 并调用核心工具
- `switch_mcp_profile.py` — 切换本地 MCP 工具 Profile（与 `open-reverselab profile` 同源）
- `start_here.ps1` — Windows 双击入口 `START_HERE.bat` 调用的首次设置助手，会写 `reports/misc/first-run-report.json`
- `bootstrap.ps1` / `bootstrap.sh` — Windows / macOS / Linux core wrapper 生成器，会写 `tools/bin/ai_*` wrapper
- `install_tools.ps1` — 可选外部工具安装引导
- `setup_junctions.py` — 检查/重建指向仓库外 tools/data 根的 NTFS junction（详见下文「Junction 清单的隐私边界」）
- `av_deletion_watch.py` — 监测 gitignored 工具目录被杀软实时扫描误删的情况

### AI 助手与工作流

- `ai_toolcheck.py` — AI 工具可用性检查
- `ai_tool.py` — AI 工具路由器
- `ai_context.py` — 任务上下文生成
- `ai_finding.py` — 发现记录管理
- `new_task.py` — 为指定 board 创建本地 case / note / exports / reports 骨架
- `triage_target.py` — 目标文件类型快速分诊与板块路由
- `configure_codex_model_instructions.py` — 将项目 `.codex/*.toml` 的 `model_instructions_file` 指向仓库根 `CODEX.md`
- `setup_unattended_ctf_runner.py` — 无人值守 runner（调用上一脚本 + approval/sandbox/MCP + Claude local settings）
- `verify_codex_ctf_profile.ps1` — 校验 Codex 已指向 `../CODEX.md` 且 `CODEX.md` 含关键契约条款

### 知识库与文档同步

- `sync_kb_index_signals.py` — 将 KB frontmatter `signals` 与领域别名同步到 `kb-index.json` 及 `_bundled_kb/`（复用 `reverselab_core.kb_index_sync`）
- `rebuild_kb_index.py` — 从文章 frontmatter 全量重建 `kb-index.json`（含停用词/跨板块指针过滤，复用 `reverselab_core.kb_index_sync`）
- `add_frontmatter.py` — 为 KB 文章批量补齐/校验 YAML frontmatter
- `kb_doc_audit.py` — KB 文章结构与引用质量审计
- `generate_llms_txt.py` — 生成 `site/public/llms.txt` 与 `llms-full.txt`
- `gen_vitepress_sidebar.py` — 生成 VitePress 侧边栏与 MCP/板块 JSON 数据
- `gen_mcp_tool_catalog.py` — 生成 MCP 工具目录快照
- `gen_social_preview.py` — 生成仓库社交预览图
- `check_doc_counts.py` — 校验/刷新文档中的 KB 篇数与工具数
- `check_dead_links.py` — 扫描 tracked Markdown 死链与锚点
- `sync_generated_docs.py` — 一键串联 `sync_kb_index_signals` → `generate_llms_txt` → `gen_vitepress_sidebar` → `check_doc_counts`
- `seo_audit.py` — 站点 SEO 元信息检查

### 发布门禁与仓库运维

- `public_release_check.py` — 公开提交隐私与边界检查（pre-commit 与 CI 门禁）
- `lab_metadata_check.py` — MCP 元数据/注解/schema/接线图一致性检查
- `prepush_check.py` — 本地推送前综合验证脚本（支持 `--fast` 快速开发模式：仅跑非 `slow` pytest 并跳过 live MCP / 站点构建）
- `install_git_hooks.py` — 安装本地 pre-commit Git hooks
- `workspace_audit.py` — 只读工作区审计；统计容量、未跟踪路径、未忽略根目录杂项、board 迁移项和 junction 兼容别名
- `archive_and_prune.py` — 归档本地产物再删除：不跟随 junction/symlink（历史上 `exports/apk-reverse` 等曾指向仓库外的归档目录）、保留 tracked 骨架文件（`.gitkeep`/`README.md`）、清只读位、校验 zip 条目数与解压后字节数；支持 `--dry-run` / `--archive-only`

### 评测与引擎验证

- `run_bench.py` — 运行内置逆向基准评测
- `verify_engines.py` — 验证静态/动态分析引擎可用性
- `demo_walkthrough.py` — 端到端演示流程脚本

工作区卫生检查：

```powershell
python scripts/misc/workspace_audit.py --format text
python scripts/misc/workspace_audit.py --strict --no-usage
```

`--strict` 仅将未跟踪路径、未被 Git 忽略的根目录杂项和仍需迁移的旧 board
目录视为问题；已忽略根目录杂项和 junction 兼容别名只作信息展示。

`审计器不写入文件。`严格模式仅用于准备提交或归档前；日常 CTF/RE 案例仍可以保留在本地工作区。

## Junction 清单的隐私边界

仓库只跟踪**工具骨架** `junctions_manifest.tools.json`（tools/relative 条目 —— 工具名是公开信息）。
data 条目（`cases/`、`exports/` 等的私有 case/export 目录名索引）不入库：
`setup_junctions.py` 运行时按 `DATA_TOP_CONVENTIONS` / `DATA_ROOT_LINKS`（及可选本机覆盖 `.reverselab-local/junction-conventions.json`）扫描
`REVERSELAB_DATA_ROOT`（默认仓库同级 `../lab-data`）实时合成，因此清单永远与本机 lab-data 现状一致，
新增 case/exports 目录自动获得 junction。完整清单可用 `--write-manifest` 生成为本地
`junctions_manifest.json`（已被 `.gitignore` 排除；`public_release_check.py` 会拦截任何
携带 data 条目的被跟踪 `scripts/*.json`）。

```powershell
python scripts/misc/setup_junctions.py --check           # 校验合并视图（骨架 + 合成 data 条目）
python scripts/misc/setup_junctions.py --create          # 重建缺失 junction 并刷新本地清单
python scripts/misc/setup_junctions.py --write-manifest  # 仅重新生成本地完整清单
```

## macOS/Linux quick start

```sh
./START_HERE.sh
./scripts/misc/bootstrap.sh
export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"
python scripts/misc/ai_toolcheck.py --board misc
```

Windows 专用 GUI/PE 工具（例如 Procmon、x64dbg、PE-bear）在 macOS/Linux 上会被标记为
unsupported/skipped；这些工具随 Windows release 分发。macOS/Linux release 聚焦 Python/MCP
core、Web/Android CLI 工具和 PATH 中已安装的 native 工具。
