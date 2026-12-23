# 使用手册 (USAGE)

**面向人的实操手册。** 回答"这东西怎么用、我该敲什么、产物在哪"。

文档分工，别读错：

| 文档 | 给谁 | 回答什么 |
|---|---|---|
| **USAGE.md**（本文） | **人** | 怎么用、敲什么命令、产物在哪 |
| [START.md](START.md) | 人 | 第一次用选哪个入口（42 行速查） |
| [AI-USAGE.md](AI-USAGE.md) | **AI Agent** | Agent 的任务路由与落盘约定 |
| [AGENTS.md](AGENTS.md) | AI Agent | 完整行为规范 |
| [docs/mcp-metadata-layer.md](docs/mcp-metadata-layer.md) | **改 MCP 工具层的人** | 元数据设计：效应表/schema/接线图/错误投影/门禁 |
| [README.md](README.md) | 访客 | 这是什么项目、怎么装 |

**核心心智模型**：这不是一个"运行的程序"，而是**给 AI Agent 用的工作目录 + 可执行知识库**。你 `cd` 进去让 Agent 干活，它按目录约定自动路由；所有产物落在固定位置，可复查。

---

## 1. 两种用法，选一个

### 用法 A：AI Agent 工作区（主用法，推荐）

```bash
cd /path/to/open-reverselab
# 然后启动 Claude Code 或 Codex，直接说人话
```

Agent 自动加载上下文链：

```
CLAUDE.md → CODEX.md → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
```

然后你只需要说目标，例如：

- `分析 samples/crackme/crackme.exe，还原它的校验逻辑`
- `打这个 CTF 站 http://xxx，找 flag`
- `这个 APK 的加密算法是什么` + 拖入文件

Agent 会自己走完整链路：识别板块 → 查知识库 → 调 MCP 工具 → 落盘证据 → 出报告。

**你不需要记本文的任何命令。** 它们是给 Agent 读的，也是给你排查问题时用的。

### 用法 B：命令行直调（不用 Agent）

```bash
# 1 分钟零重依赖全链路体验（隔离临时沙箱，自动生成合法合成样本并跑通 5 条主链）
python scripts/misc/demo_walkthrough.py

# 知识库检索（按信号找技术文档）
python scripts/ctf-website/kb_router.py --board pe-reverse "脱壳 upx"
python scripts/ctf-website/kb_router.py --all "protobuf"
python scripts/ctf-website/kb_router.py --list

# 工具路由（任务 → 该用哪些工具）
python scripts/misc/ai_tool.py plan "分析 PE 样本脱壳"
python scripts/misc/ai_tool.py list

# 生成任务上下文
python scripts/misc/ai_context.py "分析 PE 样本" --save

# 一键样本全流程（triage → Ghidra → IOC → YARA/Sigma）
uv run --project tools/skills/mcp/ReverseLabToolsMCP \
  python tools/skills/mcp/ReverseLabToolsMCP/reverse_lab_tools_mcp.py \
  --sample-full-workup-test "samples/xxx.exe"
```

---

## 2. 目录即接口

放对地方，工具自动找到。**这是整个项目的核心约定。**

| 目录 | 放什么 | 谁写 | 进公开仓库？ |
|---|---|---|---|
| `samples/` | 原始样本 | 你放 | ❌ 否 |
| `samples/_quarantine/` | 高风险样本隔离区 | 工具 | ❌ 否 |
| `samples/unpacked/` | 解包产物 | 工具 | ❌ 否 |
| `exports/` | 工具原始输出（triage/IOC/YARA/Sigma/Ghidra） | 工具写 | ❌ 否 |
| `patches/` | patch 副本（**原件永不动**） | 工具写 | ❌ 否 |
| `notes/` | 分析笔记 | Agent 写 | ❌ 否 |
| `reports/` | 最终报告 | Agent 写 | ❌ 否 |
| `cases/` | 案例轻量索引 | 你/Agent | ❌ 否 |
| `kb/` | 208 篇可执行知识库 | 沉淀 | ✅ 是 |
| `boards/` | 板块入口说明 | 维护 | ✅ 是 |
| `tools/` | 工具链与 MCP | 维护 | ✅ 是 |
| `scripts/` | 自动化脚本 | 维护 | ✅ 是 |

**三条铁律**：

1. **原件不动** — 会改动 artifact 的操作先 `cp target target.work`，在副本上做。
2. **产出停 lab** — 所有分析产物落在 `exports/`/`notes/`/`reports/`，不流向线上。
3. **私有边界** — `cases/`、`samples/`、真实目标、凭据**永不推公开**。

---

## 3. 标准工作流（一次完整分析）

```bash
# 1. 建任务骨架（可选，复杂任务才需要）
python scripts/misc/new_task.py --board windows --name my-analysis
#    产出：cases/my-analysis/ + notes/windows/ + reports/windows/my-analysis/

# 2. 样本放进去（原件）
cp /path/to/sample.exe samples/my-analysis/

# 3. 让 Agent 干活，或自己敲：
python scripts/ctf-website/kb_router.py --board pe-reverse "特征信号"
python scripts/misc/ai_tool.py plan "分析任务描述"

# 4. 产物检查
ls exports/windows/triage/    # triage 结果
ls exports/windows/iocs/      # IOC 提取
ls exports/windows/sigma/     # 检测规则
ls reports/windows/           # 最终报告

# 5. 提交前隐私扫描
python scripts/misc/public_release_check.py
```

---

## 4. 常用命令速查

### 自检

```bash
python scripts/misc/lab_healthcheck.py                   # 环境健康
python scripts/misc/ai_toolcheck.py --board misc         # 工具状态（轻量）
python scripts/misc/ai_toolcheck.py                      # 全量（装了各板块后）
python scripts/misc/verify_engines.py                    # 可选静态/格式引擎（IDA/Ghidra/.NET/PCAP/WASM）
uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py --write-report    # MCP 连通性
python scripts/misc/public_release_check.py              # 发布前隐私扫描
```

### 防 AV 静默删除

被 AV 盯上的目录（`tools/ctf-website/exploitdb/`、`samples/`、`exports/`、
`cases/`、`work/`）**全部在 `.gitignore` 里** —— AV 删文件时 `git status` 依然
clean，没有任何提示，也不一定有可恢复隔离区。实时杀毒扫描可能在批量复制或解包期间静默删掉大量
`exploitdb/exploits/**` 文件，往往只能靠事后 diff 才发现。

```bash
python scripts/misc/av_deletion_watch.py --snapshot   # 建立基线（首次）
python scripts/misc/av_deletion_watch.py --check      # 比对，报告消失的文件
python scripts/misc/av_deletion_watch.py --check --strict   # 有丢失时退出码 1
```

基线存在 `.work/av-watch/manifest.json`。`lab_healthcheck.py` 会在有丢失时把
它列为 advisory（不影响退出码）。**根治手段只有 AV 白名单** —— 这个工具把
静默丢失变成可见丢失，不能阻止删除。

### 工具二进制外置（Windows junction）

仓库只有工具骨架，二进制按 `tools/` 各子目录 README 安装；大体积工具可放到
仓库之外，用 NTFS junction 挂回 `tools/`，封装器与 PATH 不用改：

```powershell
python scripts/misc/setup_junctions.py --check    # 校验 junction（仓库骨架 + 本地合成 data 条目）
python scripts/misc/setup_junctions.py --create   # 重建缺失 junction
```

存储根用环境变量 `REVERSELAB_TOOLS_ROOT` / `REVERSELAB_DATA_ROOT` 指定；仓库只
跟踪骨架清单 `scripts/misc/junctions_manifest.tools.json`，细节见
`scripts/misc/README.md` 的「Junction 清单的隐私边界」。

### MCP 配置：两份，各司其职

`reverse_lab_tools` 在两处定义，**这不是重复，是有意分工**：

| 配置 | 位置 | 路径 | 用途 |
|---|---|---|---|
| **全局** | `~/.<agent>/mcp.json`（各客户端全局配置） | 绝对路径 + 显式 `cwd` | Agent 在**任意目录**都能用 |
| **项目** | `<repo>/.mcp.json` | 相对路径 | Claude Code / Codex **可移植**（clone 即用） |

- 全局那份带 `PYTHONIOENCODING=utf-8`，避免 Windows 管道乱码
- 项目那份用相对路径，换机器/换目录不会失效
- 两者不冲突（实测只启动一组 MCP 进程）

> ⚠️ **移动或重命名仓库目录后**，需同步更新全局配置里的绝对路径。

### 隐私与推送门禁（四层防线）

提交含机器路径/凭据的文件，或推送会破坏 CI / 站点构建的变更，都会被拦下。四层依次生效：

| 层 | 机制 | 何时生效 |
|---|---|---|
| 1 | `.gitignore` 规则 | `git add` 时（文件根本进不了暂存区） |
| 2 | **pre-commit hook** | `git commit` 时（扫描暂存区隐私 + MCP 元数据校验） |
| 3 | **pre-push hook (`prepush_check.py`)** | `git push` 时（按 CI 顺序跑全量门禁，含测试、MCP 与站点构建） |
| 4 | CI `release-check.yml` / `public_release_check` | push / PR 后 |

**安装第 2、3 层**（每个 clone 一次，hook 在 `.git/hooks/` 不入库）：

```bash
python scripts/misc/install_git_hooks.py           # 同时安装 pre-commit 与 pre-push
python scripts/misc/install_git_hooks.py --check   # 查看状态
python scripts/misc/install_git_hooks.py --remove  # 卸载
python scripts/misc/prepush_check.py --skip-site   # 手动执行全量推送前门禁（可省去站点构建）
```

单次绕过：`git commit --no-verify` / `git push --no-verify`（有正当理由时才用）。

### 知识库

```bash
python scripts/ctf-website/kb_router.py "<信号>"                    # 检索
python scripts/ctf-website/kb_router.py --board apk-reverse "<信号>" # 指定板块
python scripts/ctf-website/kb_router.py --all "<信号>"              # 全板块
python scripts/ctf-website/kb_router.py --json "<信号>"             # 机器可读

# 退出码：0=有命中 1=无命中 2=用法错 3=索引不可用
```

### 生成物维护（改了 kb/ 之后）

```bash
python scripts/misc/generate_llms_txt.py            # 重生成 site/public/llms*.txt
python scripts/misc/gen_vitepress_sidebar.py        # 重生成站点侧栏

# 校验文档计数与索引信号是否同步
python scripts/misc/check_doc_counts.py
python scripts/misc/sync_kb_index_signals.py --check
```

### 质量门禁（提交/推送前）

```bash
python -m pytest tests/                # 900+ 测试
ruff check .                           # Python lint
python scripts/misc/kb_doc_audit.py    # KB 结构审计
python scripts/misc/seo_audit.py       # 站点 SEO + 计数一致性
python scripts/misc/prepush_check.py   # 一键运行全量 CI 推送前门禁（--skip-site 跳过站点构建）
```

---

## 5. 长跑模式（24h 不中断 CTF）

```bash
# Claude Code 中：
/loop /ctf-24h <target-url> [case-name]        # 单目标
/loop /ctf-24h-fleet <targets> [fleet-name]    # 多目标并行
```

机制：

```
/loop (外层调度器)
  └─ ctf-24h-round.js  → 每次只跑一轮有界动作
       └─ cases/<case>/ai_manifest.json  ← 唯一恢复点
```

**关键**：每轮写 `ai_manifest.json`（`autopilot.rounds[]` / `evidence[]` / `dead_ends[]` / `next_actions[]`）。中断后读同一个 manifest 续跑，不从头开始。

无人值守 runner 配置：

```bash
python scripts/misc/configure_codex_model_instructions.py
python scripts/misc/setup_unattended_ctf_runner.py --overwrite
```

> ⚠️ 这会写 `approval_policy = "never"` + `sandbox_mode = "danger-full-access"`。
> 仅在你自己的隔离 lab 里用。

---

## 6. 环境快照协议

每次会话开始时，Agent 会检查：

```
~/.open-reverselab/env/env.md        # Windows: %USERPROFILE%\.open-reverselab\env\env.md
```

- 存在 + `protocol_version` 匹配 + `probe_time` ≤ 7 天 → 直接读，不重复探测
- 否则 → 重新探测本机环境并生成

**这个文件是本机级、跨项目共享、永不提交。** 换机器时删掉它，下次会话自动重建。

---

## 7. 完成标准（"做完了"的定义）

一个任务不能只说"应该可以"，必须有当前状态证据：

- **文件存在**：绝对路径
- **工具可用**：版本输出或 toolcheck 报告
- **分析结论**：对应样本 hash、地址、字符串、请求/响应、日志或截图
- **漏洞/CVE**：指纹证据 + CVE 数据 + 利用链假设 + 验证结果
- **交付物**：`reports/<area>/` 或 `cases/<case>/` 中可复查

---

## 8. 迭代模式（打靶 → 提取 → 同步）

用于"打靶场 → 提取知识 → 同步公开库"的闭环：

```
打靶 (自动化)    →  提取增量      →  写制品        →  同步公开库
Playwright         判断是否新增       kb/ 技术文档      git commit
攻破 Lab           仅增强有差异的     scripts/ 脚本     git push
截图验收           无则不硬改         templates/ 模板   案例不推
                                     tools/ 工具      制品开源
```

**规则**：没有技术增量就不硬改制品。案例细节留私库，通用技术写入 `kb/` 后随仓库开源。

---

## 9. 故障排查

| 症状 | 原因 | 修法 |
|---|---|---|
| MCP 工具不可用 | `.mcp.json` / Python / uv 问题 | `uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py --write-report` 看详情；重开 Agent |
| `python3` 找不到 | Windows 上是 Store stub | 用 `python`（脚本已做 `python \|\| python3` 兼容） |
| kb_router 输出乱码 | 管道下编码 | 脚本已强制 UTF-8；用 `--json` 最稳 |
| 生成物过期告警 | 改了 `kb/` 没重生成 | 跑对应生成器（见 §4） |
| 提交被 pre-commit 拦下 | 暂存文件含机器路径/凭据 | 按报错修文件；确认无误才用 `--no-verify` |
| 工具产物污染工作树 | 新工具写进未忽略的目录 | 给该目录加 `.gitignore` 规则（保留 `.gitkeep`） |

---

## 10. 相关文档

- [START.md](START.md) — 首次使用选入口
- [AI-USAGE.md](AI-USAGE.md) — Agent 任务路由（给 AI 读）
- [AGENTS.md](AGENTS.md) — Agent 完整行为规范
- [PUBLICATION.md](PUBLICATION.md) — 公开/私有边界规则
- [kb/README.md](kb/README.md) — 知识库总览
- [boards/README.md](boards/README.md) — 板块选择
- [templates/prompts/](templates/prompts/) — AI 安装提示词
