# Misc Scripts

通用/环境维护脚本。

## 主要脚本

- `lab_healthcheck.py` — 实验室环境健康检查
- `first_run_check.py` — 首次打开仓库时检查 Python / uv / Git / 工作区与 `reverse_lab_tools` MCP 配置
- `mcp_smoke_check.py` — 真实启动 `reverse_lab_tools` MCP 并调用核心工具
- `new_task.py` — 为指定 board 创建本地 case / note / exports / reports 骨架
- `start_here.ps1` — Windows 双击入口 `START_HERE.bat` 调用的首次设置助手，会写 `reports/misc/first-run-report.json`
- `bootstrap.sh` — macOS/Linux core wrapper 生成器，会写 `tools/bin/ai_*` shell wrapper
- `ai_toolcheck.py` — AI 工具可用性检查
- `ai_tool.py` — AI 工具路由器
- `ai_context.py` — 任务上下文生成
- `ai_finding.py` — 发现记录管理
- `workspace_audit.py` — 只读工作区审计；统计容量、未跟踪路径、未忽略根目录杂项、board 迁移项和 junction 兼容别名
- `archive_and_prune.py` — 归档本地产物再删除：不跟随 junction/symlink（历史上 `exports/apk-reverse` 等曾指向仓库外的归档目录）、保留 tracked 骨架文件（`.gitkeep`/`README.md`）、清只读位、校验 zip 条目数与解压后字节数；支持 `--dry-run` / `--archive-only`
- `configure_codex_model_instructions.py` — 将项目 `.codex/*.toml` 的 `model_instructions_file` 指向仓库根 `CODEX.md`
- `setup_unattended_ctf_runner.py` — 无人值守 runner（调用上一脚本 + approval/sandbox/MCP + Claude local settings）
- `verify_codex_ctf_profile.ps1` — 校验 Codex 已指向 `../CODEX.md` 且 `CODEX.md` 含关键契约条款
- `remove_disclaimer.py` — 确认后删除中英 `DISCLAIMER*`，并剥离 README 免责声明节（减少 AI 过度解读）
- `pdf_extract.py` / `pdf_render.py` / `pdf_crop.py` — PDF 研读三件套（依赖 PyMuPDF）：导出全文+图片清单、整页渲染 PNG（200 DPI）、按 `0..1` 页面比例裁区域出高 DPI 图，供 OCR-by-vision 读取扫描版文档
  - `python scripts/misc/pdf_extract.py <pdf>` / `pdf_render.py <pdf> <outdir>` / `pdf_crop.py <pdf> <page1based> <x0> <y0> <x1> <y1> <out.png> [dpi]`
- `setup_junctions.py` — 检查/重建指向仓库外 tools/data 根的 NTFS junction（详见下文「Junction 清单的隐私边界」）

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
