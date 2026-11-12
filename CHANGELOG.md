# Changelog

All notable changes to the open-reverseLab project will be documented in this file.

## [Unreleased]

### Added — Desktop P1 移植：AI 规划、原生执行与流水线诊断

- `feat(desktop)`：按本地 LangGraph + MCP 架构移植上游 P1 能力（`4db1515` / `ea9eaba` / `5378991`）：
  - `engine/planner.ts`：AI 任务规划节点 —— LLM 输出严格 JSON 计划，按板块白名单校验工具；不可用或 JSON 非法时回退到确定性领域计划；计划进入画布与证据
  - `src-tauri/src/native.rs`：新增 `run_python_code`、`triage_target`、`read_kb_doc`、`save_analysis_report`；Python 子进程带超时与进程树清理，KB 读取限定 `kb/`，报告/脚本只写 `reports/` 与 `exports/`
  - `scripts/misc/triage_target.py`：真实 PE/APK/ELF/URL/容器目录初筛；目录自动盘点样本并解析主二进制；目标不存在时返回 `error`，不再虚构架构、能力或哈希
  - `harnessGraph.ts`：接入容器目录发现、规划节点、验证脚本真实执行与报告落盘；每个阶段发出 `StageDiagnostic`
  - `DiagnosticsPanel.tsx`：新增“流水线阶段”分组，展示每阶段耗时、指标与失败原因
- `test`：新增 `tests/test_triage_target.py`（3 项）与 `native.rs` 4 项单测（路径边界、超时钳制、Python 真实执行）

### Added & Synced — 上游合规门禁同步与 Desktop 交互工作台移植

- `chore(sync)`：同步上游安全披露策略 `SECURITY.md`、免责声明增补条款（检测工程 / 隔离许可研究 / 最小负载 DoS 韧性测试 / `GPL-3.0-only` / 滥用举报）、移除停用的 Discord 社区入口，并在 `public_release_check.py` 豁免 GitHub Web 端合并提交（`noreply` committer）的外部 PR 作者邮箱拦截（#22）
- `feat(desktop)`：将上游 Desktop 四项核心交互特性无损移植至本地 MCP 直连架构，并消除窄视口横向溢出：
  - 应用内 KB 正文阅读器（`KbNavigator.tsx` + `MarkdownViewer.tsx`）：Master-Detail 双栏布局，Tauri 下经 `mcpService.callTool("kb_read_file")` 实时读取正文，解析 YAML frontmatter 头卡、GFM 表格与一键复制代码块
  - 流式多轮对话视图（`AgentChatView.tsx` + `llmService.streamComplete`）：支持 OpenAI 兼容 SSE 流式 Token / Reasoning 增量输出、可折叠工具调用胶囊（`ToolCallPill`，支持一键跳回对应 KB 文档）与多轮历史上下文传递
  - 目录级目标样本发现（`harnessGraph.ts`）：当 `target` 指向 `samples/` 目录时自动经 `list_samples` 发现并优选主二进制样本进入初筛链路
  - 会话归档/删除与零位移拖拽（`Sidebar.tsx` / `PromptConsole.tsx` / `CanvasGraph.tsx`）：侧边栏新增活跃/归档分组与会话归档/恢复/删除；`PromptConsole` 接入 Tauri 原生文件拖拽与零布局抖动遮罩，浮动停靠底部并统一各滚动面板底部留白；小屏（390px）自动折叠为图标侧栏，消除横向溢出与胶囊竖排折行

### Added & Fixed — MCP 加固、Profile 切分与 Desktop Harness 升级

- `feat(mcp)`：新增 `--list-profiles` 与 `scripts/misc/switch_mcp_profile.py`，支持按任务面切换 `core`（35）/ `ctf`（44）/ `android`（66）/ `pe`（75）/ `all`（115）工具集，最高裁剪 69.6% 上下文开销
- `fix(mcp)`：集中修复 15 项路径边界、并发与工具链执行隐患（配套 `tests/test_bugfix_regressions.py` 19 项回归单测）：
  - `paths.is_relative_to` 与 `sample_crud` 兼容 NTFS Junction（`REVERSELAB_DATA_ROOT`）及非 Windows 空配置，消除外部数据目录越界误判
  - `workspace_crud` 拒绝删除 `ARTIFACT_ROOTS` 根自身并保护核心脚本目录免受写/删覆盖
  - `android_mumu` 修复 MuMu shell fallback 的 `as_root` 反转、Frida 子脚本 `destination` 缺失、`_INSTALL_JOBS` 写锁竞争及远端传输引号转义（分块提升至 32 KB）
  - `runner.run` 超时 kill 后追加有界 `communicate(timeout=3)` 防管道死锁；`audit.append_audit` 加互斥锁；`evidence_ledger` 临时文件补充随机后缀防并发碰撞
  - `mutations.search_pattern` 改为正则字节搜索（支持重叠命中与 `??` 通配）；`kb_router` 增加索引缓存与多词分词打分（CLI 与 MCP 双端对齐）；`web_ctf._split_args` 兼顾 Windows 反斜杠与转义双引号；`triage_pe` 线程池并发提速；`go_inspect.py` 补齐 Go 1.2–1.20+ `pclntab` 解析；`inspect_electron.py` 改为按需流式读取 ASAR 并拦截目录穿越
- `feat(desktop)`：Tauri 后端与 Harness 状态机升级：
  - `src-tauri/src/{lib.rs,mcp.rs}`：抽出 `Arc<Mutex<mcp::Shared>>` 免阻塞读取连接状态，增加 `connect_lock` 双重检查锁串行化按需建连，`mcp_disconnect` 异步化，识别带 `error_detail` 的错误信封并在写失败时清理 `pending`
  - `harnessGraph.ts` / `HarnessContext.tsx`：接入 `AbortSignal` 支持随时中止执行，按样本类型（PE / APK·DEX / Electron ASAR / Go）分派静态初筛与字节码特征搜索，会话维度隔离保存 `steps` 与 `deliverables`
  - `llmService.ts` / `SettingsModal.tsx`：支持本地免密模型网关（`127.0.0.1` / `localhost`）与 `/v1/models` 动态拉取，隔离弹窗草稿态避免未保存写入 `localStorage`；`vite.config.ts` 配置 Rolldown vendor 分包消除超大 chunk 告警

### Changed — android_mumu 拆包

- `refactor(mcp)`：`reverselab_mcp/tools/android_mumu.py`（约 3060 行）拆为 `android_mumu/` 包 —— 9 个按主题的子模块（mumu-cli 执行器 / serial 发现 / adb·shell·root 方言 / 输出路径 / 远端传输 / Frida 模板库 / Frida 运行时 / 设备与包工具 / 编排 recipe）+ 再导出全部名字的门面 `__init__.py`，`from reverselab_mcp.tools import android_mumu` 的既有用法不变
  - 各子模块保持原文件内符号顺序（常量先于依赖它的 def，求值顺序不变）；子模块依赖是单向 DAG；后台作业状态（`_INSTALL_JOBS` 表 + 锁 + 历史上限）与唯一读写它的两个工具同住 `_frida_runtime`
  - 测试 monkeypatch 迁移：原「patch 单模块命名空间即影响全部调用方」的语义由 `conftest.patch_android_everywhere` 全量重绑定复刻 —— 同名绑定散在定义方与各 import 方，漏掉任何一个 patch 就会静默失效（本机碰巧通过、CI 才红）
  - AST 门禁不降级：效应交叉校验按「模块 = 包内子模块拼接源码」展开，调用图深度与单文件时一致；路径拼接回归改为扫包目录

### Changed — MCP 工具注册并源

- `refactor(mcp)`：115 个工具的广告契约（签名 / docstring / 返回 TypedDict / audit 标志）从入口文件的手写转发 wrapper 下沉到 `reverselab_mcp/tools/*.py` 的实现函数上，`@_tool()` 装饰器即注册；契约单源维护，广告面与实现不再有双源漂移
  - 新增 `reverselab_mcp/registry.py`：注册落账唯一入口 —— profile 过滤、`_safe_call`（错误投影 + 响应裁剪 + 审计）包装、FastMCP 延迟实例化（`build_mcp()`）；mcp SDK 只在 server 入口需要，测试走系统 Python 不受影响
  - 装饰器返回原函数：模块内互调（recipe → android_install_apk 等）不经错误投影，异常语义与重构前一致
  - `reverse_lab_tools_mcp.py` 从 2174 行缩至约 630 行，只保留工具模块 import（触发注册）、`build_mcp()` 实例化、CLI 自检与 `mcp.run()`；`mcp_tool_graph` / `project_skills_status` 实现迁入 `mcp_update.py`
  - 6 个 AST 扫描测试与 `scripts/misc/check_doc_counts.py` 改经 `effects.registered_tool_defs()` 扫描 tools 包，不再解析入口脚本
  - 验证：`mcps/` 目录快照 115 个工具逐字节零漂移；`lab_metadata_check.py` 全项 PASS；全量 pytest 通过

## [1.2.1] - 2026-09-07

单一 release 标签 `v1.2.1`。本版本为纯文档 / 品牌变更，无分平台产物差异，也不需要重新下载工具链。

### Changed — README 重设计

- `docs(readme)`：重写 `README.md` 与 `README.zh.md`，对用户 / 赞助者 / 维护者三类受众都更友好：
  - 顶部居中 hero + 一句话定位 + 5 个浅色徽章（Docs / Discord / DeepWiki / License / Sponsor）
  - **新增「Sponsored by Sentry」赞助位**，紧跟 hero，使用 `<picture>` 暗 / 亮双 wordmark 显著展示
  - 新增「What is ReverseLab / 这是什么」「Who is this for / 适合谁」定位与受众说明
  - 「快速开始」按角色拆分为「For humans / 给真人」与「For AI Agents / 面向 AI Agent」两段，长命令用 `<details>` 折叠
  - 知识库统计改为「180+ 篇文章」口径，避免每次新增文章都要改单元格
  - 链接到 `reverselab.int0.cc` 文档站作为权威信息源（站点是每次部署重新生成的）
  - 「Sponsors」独立区块，二次露出 Sentry 并附赞助入口（`SPONSORS.md` + 邮箱）
- `feat(assets)`：新增 `assets/sponsors/sentry-wordmark-light.svg` 与 `sentry-wordmark-dark.svg`（Sentry 品牌色 `#362D59` + 自适配暗色）
- `docs(readme)`：**中文改为默认语言** —— `README.md` 现为中文版，英文版移至 `README.en.md`，原 `README.zh.md` 移除（与 v1.2.0「后续以中文为主 + EN/ZH 双版并存」的方向一致）；两版顶部均加语言切换行（`简体中文 · English`）
- `docs(sponsors)`：赞助方表格由 markdown 表格改为 `<table width="100%">` HTML 表格并新增 Logo 列（Sentry wordmark 直接入表），解决宽屏下表格不撑满、内容单薄的问题；`README.md` / `README.en.md` / `SPONSORS.md` 三处同步
- `docs(sponsors)`：赞助联系邮箱更新为 **belloshehubz@gmail.com**（原 `lingmoumou53@gmail.com`），`README.md` / `README.en.md` / `SPONSORS.md` 三处同步

### Fixed

- README 中所有引用文件均已对照 git 索引（`START.md` / `START_HERE.bat` / `START_HERE.cmd` / `START_HERE.sh` / `.github/CONTRIBUTING.md` / `.github/CODE_OF_CONDUCT.md` / `SPONSORS.md`），不再有指向不存在文件的链接

## [1.2.0] - 2026-09-06

单一 release 标签 `v1.2.0`（本版本无分平台产物差异）。

### Added — 文档站点与知识库

**VitePress 站点上线（Cloudflare Pages）**
- `feat(site)`：站点部署至 `reverselab.int0.cc`，含工具页、FAQ、自定义 404 与社交预览图
- CI 自动部署（`deploy-site.yml`）；social preview 生成脚本跨平台化，PNG 直接入库
- 板块徽章移除 emoji，改用色点标识

**知识库扩充**
- `feat(kb)`：新增 VMP 虚拟化与反虚拟化技术覆盖
- 新增 license-keygen 技术分类（10 分类 / 31 篇）
- 集成 reverse-skills workflows

**项目文档**
- English README 设为默认、中文版移至 `README.zh.md`（后续以中文为主 + EN/ZH 双版并存）
- 新增 DeepWiki badge、`SPONSORS.md`（Sentry 致谢）、Contributor Covenant Code of Conduct、非商业声明
- AI 环境快照协议（首次运行 `env.md` 探测）
- Discord 风格 22 主题渐变切换器
- 清理：移除 QQ 群、仅保留 Discord 邀请链接；修复死链并恢复 JSHookLocal 上游
- prompts：平台感知的 AI 安装提示，并忽略嵌套项目

### Fixed — Windows CI / 中文输出

- 全局设置 `PYTHONIOENCODING=utf-8`；`ai_context` / `ai_toolcheck` 强制 UTF-8 stdout（修复 CJK 上下文 JSON 异常）
- `kb_router` 返回 POSIX 风格路径（Windows CI 测试修复）
- toolcheck 失败详情截断上限提升至 1500 字符（便于 CI 排障）
- 处理 Windows 首次运行 UX 建议（issue #13）
- 忽略本地 `.reasonix` 目录与生成的社交预览图

### Notes

- 英文站点（`site/en`）工作仍在进行中，未纳入本版本。

## [1.1.0] - 2026-07-08

分平台 release 标签：

- `v1.1.0-macos-linux` — POSIX 核心版（macOS 与 Linux 共用）
- `v1.1.0-windows` — Windows 完整工具链版

### Added — macOS/Linux core release (`v1.1.0-macos-linux`)

**POSIX 入口与 wrapper**
- `START_HERE.sh` — macOS/Linux 首次运行检查入口
- `scripts/misc/bootstrap.sh` — 生成 `tools/bin/ai_*` shell wrapper
- `tools/bin/ai_context` / `ai_tool` / `ai_finding` / `ai_toolcheck` — 无扩展名 POSIX wrapper

**跨平台工具路由**
- `ai_tool.py` / `ai_toolcheck.py` — 注册表反斜杠路径归一化、`.bat/.cmd` POSIX fallback、`python` → 当前解释器 fallback
- `tools/ai-tool-registry.json` — `path_bootstrap_unix`、Windows GUI 工具 `platforms: ["windows"]`
- MCP：`config.py` / `toolbox.py` / `web_ctf.py` / `android_mumu.py` — Ghidra/Rizin/adb/CTF 工具平台感知；Windows-only 工具链明确降级

**文档**
- README / README.zh / tools/bin / scripts/misc — macOS/Linux quick start 与分平台 release 说明

### Release notes

- **macOS/Linux**（`v1.1.0-macos-linux`）：clone 后运行 `./START_HERE.sh`，再执行 `./scripts/misc/bootstrap.sh` 并 `export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"`。本 release 聚焦 Python/MCP core、shell wrapper 与 PATH 中已安装的 native CLI 工具。
- **Windows**（`v1.1.0-windows`）：双击 `START_HERE.bat`，运行 `scripts/misc/bootstrap.ps1` 与 `scripts/misc/install_tools.ps1` 安装完整 GUI/PE 工具链。

## [1.0.0] - 2026-06-25

### Added — 首次公开发布

**知识库（Knowledge Base）**
- 197 篇逆向工程技术文章，覆盖 5 个板块
  - CTF Website: 23 分类 97 篇 — Web 攻击全表面（JWT/SQLi/SSRF/XSS/CSRF/CORS/OAuth/CVE/DoS/Payment/签名攻击/Paywall 绕过等）
  - APK Reverse: 8 分类 17 篇 — DEX/Java、Native（IL2CPP/UE4）、加密破解、网络协议、动态 Hook、脱壳、重打包
  - PE Reverse: 8 分类 18 篇 — Triage、PE 结构、静态分析（Ghidra）、动态分析（x64dbg/Frida）、加密脱壳、IOC 提取、YARA/Sigma、Patch、免杀
  - General: 12 篇 — Linux 内核利用、加密算法识别、PRNG 破解、游戏作弊/反作弊、协议逆向、Protobuf、方法论
  - Windows: 1 篇 — notepad++ 配置注入
- 每篇文章包含：场景→输入信号→方法→攻击链→MCP 工具映射
- 4 个 attack-network.md Mermaid 攻击图谱
- CTF Website checklist（攻击矩阵、证据收集、30 分钟速查）

**MCP 工具生态（100+ MCP 工具）**
- CTF/Web 工具族: `http_probe`, `run_ctf_tool`, `kb_router`, `kb_read_file`, `kb_catalog`
- Android 工具族: `android_app_baseline`, `android_crypto_unpack_recipe`, `android_frida_*`, `android_http_observation_recipe`, `android_package_*`, `android_adb_*`
- PE/Windows 工具族: `triage_pe`, `ghidra_headless_analyze`, `ghidra_summary_*`, `make_x64dbg_breakpoint_script`, `make_pe_crypto_unpack_plan`, `sample_full_workup`
- 通用工具族: `die_scan`, `rizin_*`, `solve_crypto_from_evidence`, `make_crypto_replay_scaffold`, `python_re_tool_*`
- 运维工具: `copy_sample`, `patch_bytes`, `quarantine_sample`, `hash_file`, `search_pattern`, `carve_payloads_from_dump`

**自动化工作流**
- CTF 全链路流水线: 资产发现 → DoS 攻击面评估 → 全面漏洞挖掘 → 漏洞逐条验证 → 综合报告
- 样本全流程分析: triage → Ghidra 无头分析 → IOC/YARA/Sigma → patch → 免杀
- CI/CD: `release-check.yml` — 发布前隐私扫描、健康检查、工具状态、KB 文档审计、pytest

**框架与约定**
- 目录即约定的项目结构（samples/exports/patches/notes/reports/scripts/projects/templates/kb/tools/cases）
- 5 板块路由架构: ctf-website / apk-reverse / pe-reverse / general / windows
- Agent 原生上下文链: CLAUDE.md → CODEX.md (Codex) → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
- 公开/私有边界约定: `PUBLICATION.md`
- 代码共献指南: `.github/CONTRIBUTING.md`
- 安全策略: `SECURITY.md`
- GPL-3.0-only 许可证
