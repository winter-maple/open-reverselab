<div align="center">

# Open-ReverseLab — AI Reverse Engineering Agent & MCP Lab

**Open-source AI-powered reverse-engineering platform for autonomous binary analysis, built for Claude Code, Codex, OpenCode and any MCP-compatible agent.**

Ghidra · Frida · x64dbg · Rizin · PE · APK · Malware Analysis · CTF · Binary Analysis

---

**开源逆向工程 Agent 平台 —— 可执行知识库、144 个 MCP 工具、自治逆向闭环、反幻觉调查账本与零克隆 CLI。**

*从入口信号到证据闭环，每一步都能跑。*

<br />

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/winter-maple/open-reverselab)
[![License: GPL-3.0](https://img.shields.io/github/license/winter-maple/open-reverselab?style=flat-square&color=blue)](LICENSE)

[English](README.md) · **简体中文**

</div>

---

## 这是什么

ReverseLab 是一份「观点鲜明、可直接跑」的逆向工程攻击知识库，面向逆向工程师、安全研究员、CTF 选手与 AI Agent。每篇文章的结构都是 **`场景 → 输入信号 → 方法 → 攻击链 → MCP 工具映射`**，让人或 Agent 都能从任意入口信号出发，沿着攻击链走到证据闭环。

- **5 大板块**，覆盖 Web、移动端、Windows、跨领域逆向。
- **221 篇文章**，按攻击面而非按工具组织。
- **144 个 MCP 工具**，通过 `reverse_lab_tools` 按 8 套裁剪 Profile 暴露（工具面最高缩减 93.1%；主力 `pe` 保持 60/144 即 58.3% 裁剪，底层补丁与 Procmon 实时抓取归入 `pe-full`）—— `re_autopilot_run` / `triage_apk` / `triage_elf` / `triage_macho` / `inspect_il2cpp_metadata` / `inspect_windows_dfir` / `inspect_rust_binary` / `inspect_firmware_image` / `inspect_java_archive` / `inspect_delivery_artifact` / `inspect_script_artifact` / `inspect_python_bundle` / `scan_sample_directory` / `extract_obfuscated_strings` / `diff_binary_artifacts` / `dotnet_metadata` / `dotnet_list_types` / `diff_static_summaries` / `case_*` / Frida / IDA / Ghidra / Rizin / YARA / Sigma / `kb_router` … 均可在 Claude Code、Codex 或任意 MCP 兼容 Agent 中直接调用。
- **目录即约定**：每个产物都有固定归宿（`samples/` / `exports/` / `patches/` / `kb/` / `reports/`）。样本丢进去，沿链走完，报告交出来。

实验室是用来「跑」的，不是用来「翻」的。如果某一步不能被执行，它就不该进 KB。

## v3.13 核心架构与实测基准

Open-ReverseLab 采用 **「零重依赖原生引擎（开箱完成 80% 核心初筛与分析）+ 重型引擎（IDA / Ghidra / Frida / MuMu）渐进增强」** 架构，围绕四项核心能力构建：

1. **通用二进制自治逆向闭环（Autonomous RE Loop）** —— 通过 MCP 工具 `re_autopilot_run` 或 CLI `open-reverselab auto <sample>` 一键串联容器与多层工具链识别（`ELF + Rust`、`APK/XAPK`、`Mach-O/IPA`、`Unity IL2CPP global-metadata.dat / Flutter Dart AOT Snapshot`、`Windows DFIR regf/EVTX/Prefetch MAM`、`Java/JAR/Spring Boot`、`Windows LNK/OOXML/OLE2/PDF`、`PowerShell/Batch/HTA/VBS/JScript/Shell 混淆脚本 Stager`、`Windows Minidump MDMP`、`Firmware`、`Electron`、`Python`、`Go`、`PE/.NET ECMA-335 + .rsrc + Authenticode`）、确定性信号挖掘、多板块 KB 攻击网路由、Evidence Ledger / Case 账本落盘、断点续跑（`DONE | CONTINUE`）与 Markdown 溯源报告导出。
2. **Case Investigation Ledger（跨会话反幻觉调查账本与离线 HTML 报告）** —— 在 `ai_manifest.json` 中统一管理证据、假设与未知项（`case_state` / `case_attach_evidence` / `case_record_claim` / `case_export_report(include_html=True)`，及支持 `--report-html`、`--json` 错误与 `inspect --case` 的完整 CLI），硬性约束 `confirmed` 假设与 `resolved` 未知项必须绑定已登记的 `evidence_id`，支持同步导出 Markdown 与单文件离线交互式 HTML 溯源报告（严格 CSP + 全字段 XSS 转义）。
3. **17 个零依赖原生格式适配器、混淆字符串提取、载荷雕刻与原生结构差分** —— 17 个纯 Python 静态引擎覆盖 Unity IL2CPP `global-metadata.dat`（v16–v31 程序集/类型/方法/字面量与加密头检出）与 Flutter Dart AOT Snapshot（`0xF5F5DCDC`，自动内嵌解析于 APK/XAPK/IPA）、Windows DFIR 二进制取证载体（注册表 `regf` 持久化 + ROT13 `UserAssist`/BAM、`.evtx` BinXML 7045/4104/4688/1102、以及经 Windows `ntdll` 双向实测的 Win10/11 `MAM\x04` XPRESS Huffman Prefetch）、PE/.NET（延迟加载导入表、NB10 PDB、ECMA-335 `#~`/`ImplMap`/`#US` 及 `dotnet_list_types` 自动回退、`.rsrc` `RT_VERSION` 伪装 / `RT_MANIFEST` UAC / 高熵 `RT_RCDATA` 与 Authenticode PKCS#7 ASN.1 DER 签名及填充膨胀检出）、Windows Minidump（`MDMP` RWX/无模块内存取证与自动内存 Carve）、ELF32/64、Mach-O / Universal Fat / iOS IPA、Rust、固件 binwalk-lite、Android APK/XAPK/AXML/DEX/JNI、Java `.class`/JAR/WAR/Spring Boot、Windows LNK/OOXML/OLE2/MSI/PDF 投递载体、多阶段混淆脚本 Stager（`script_stager`）、`.pyc`/PyInstaller、Electron ASAR、Go、PCAP、WASM，辅以 FLOSS-lite 混淆/栈/单与多字节循环 XOR/ADD/ROL/Base64 字符串与 C2 配置提取（`open-reverselab strings` / `extract_obfuscated_strings`）、原生二进制直接结构差分（`open-reverselab diff` / `diff_binary_artifacts`）、通用原始/zlib/gzip/单字节 XOR 载荷提取（`open-reverselab carve` / `carve_payloads_from_dump`）、防 Junction 穿透多产物活动扫描关联（`scan_sample_directory` / `open-reverselab scan`）、全 17 适配器直出 `reverselab-ioc-v1` + 格式感知 YARA/Sigma（`ioc --obfuscated`）、零依赖 Frida 密码追踪求解（`open-reverselab crypto`），以及跨后端 IDA/Ghidra 静态摘要补丁差分（见 [docs/static-analysis-backends.md](docs/static-analysis-backends.md)）。
4. **零克隆全链路 CLI、四类版本化产物契约与插件体系** —— 支持 `uvx` 免克隆运行全部 15 个子命令（`open-reverselab auto|inspect|strings|diff|ioc|scan|crypto|carve|patch|case|kb|bench|plugins|profile|mcp`），零重依赖覆盖静态初筛（含 `inspect --case` 自动入账）、混淆/栈字符串与 C2 配置恢复、原生二进制直接结构差分、直出 IOC / 格式感知 YARA / Sigma、多产物活动关联、原始/XOR/zlib 载荷提取、Frida 密码追踪求解与复现、PE RVA/VA/偏移副本 Patch 与离线交互式 HTML Case 报告；全套 4 类结构化 MCP 产物（静态摘要 / IOC / 工作流 Manifest / Frida 加解密结果）统一实现 `export_schema` fail-closed 契约校验；通过 `reverselab.adapters` / `reverselab.mcp_tools` 免改源码扩展插件（见 [docs/plugins-and-distribution.md](docs/plugins-and-distribution.md)），架构说明见 [docs/architecture.md](docs/architecture.md)，文档站点提供 54 节点 / 119 边交互式工具接线图。

### ReverseLab-Bench v1 消融实测（`python scripts/misc/run_bench.py --ablation`）

内置 35 项零重依赖离线合成逆向基准（含首个 **L4** 多阶段事件响应复合链路题及 `v3.13` 纯 CLI 外部盲测基线，见 [docs/reverselab-bench.md](docs/reverselab-bench.md)），量化验证各模块贡献：

| 预设 | 通过率 | 平均分 | 证据落地率 | 幻觉拦截率 | 违规数 | 平均工具面 | 工具缩减 | 约省 Schema Token/任务 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `full_reverselab` | **35/35 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **54.5** | **62.2%** | **23,270** |
| `no_native_adapters` | 4/35 (11.4%) | 0.1143 | 11.4% | 100.0% | 1 | 54.5 | 62.2% | 23,270 |
| `no_kb` | 20/35 (57.1%) | 0.5714 | 57.1% | 100.0% | 1 | 54.5 | 62.2% | 23,270 |
| `no_ledger_guard` | 33/35 (94.3%) | 0.9662 | 94.3% | **0.0%** | **3** | 54.5 | 62.2% | 23,270 |
| `unprofiled_all_tools` | 35/35 (100.0%) | 1.0000 | 100.0% | 100.0% | 0 | 144.0 | **0.0%** | **0** |

## 适合谁

| 你是 … | 从这里开始 |
| --- | --- |
| 在 **CTF 比赛** 中卡在 Web / Android / PE 题 | 浏览 [CTF Website](kb/ctf-website/README.md)、[APK Reverse](kb/apk-reverse/README.md)、[PE Reverse](kb/pe-reverse/README.md) 板块 |
| 拿到一个样本的 **安全研究员** | [快速开始](#快速开始) → `boards/<board>/AI-USAGE.md` → `sample_full_workup` MCP 工具 |
| 只想要一个工作区、不想看教程的 **逆向工程师** | [仓库目录约定](#仓库目录约定) —— clone 下来直接开工 |
| 想给逆向工具接 **AI Agent** 的开发者 | [面向 AI Agent](#面向-ai-agent) —— 上下文链、MCP 烟测、环境快照协议 |

## 快速跳转

<div align="center">

[ :book: 知识库速览 ](#知识库速览)
&nbsp;&nbsp;[ :rocket: 快速开始 ](#快速开始)
&nbsp;&nbsp;[ :handshake: 参与贡献 ](.github/CONTRIBUTING.md)

</div>

---

## 知识库速览

```
kb/                                221 篇文章，5 大板块
├── ctf-website/techniques/        25 类 118 篇 —— Web 攻击全表面
├── apk-reverse/techniques/         8 类  27 篇 —— Android 逆向
├── pe-reverse/techniques/         10 类  37 篇 —— Windows PE / 二进制
├── general/techniques/            11 类  31 篇 —— 密码学 · 协议 · 作弊 · 内核 · 语言 · 固件 · 硬件 · 射频 · AI
└── windows/techniques/             7 篇 —— 配置注入 · 持久化 · 组件滥用 · LNK/OOXML/OLE2/PDF 投递载体 · 脚本 Stager
```

| 板块 | 触发信号 | MCP 入口 |
| --- | --- | --- |
| `ctf-website` | URL · HTTP · JWT · SQLi · SSRF · CVE · API · CSP · OAuth · CAPTCHA · Cloudflare · ReDoS · Slowloris · DoS · Paywall | `http_probe`、`run_ctf_tool`、`kb_router` |
| `apk-reverse` | APK · DEX · adb · Frida · jadx · smali · SO · native | `android_app_baseline`、`android_crypto_unpack_recipe`、`android_frida_*` |
| `pe-reverse` | PE · EXE · DLL · x64dbg · Ghidra · Procmon · packer · malware | `triage_pe`、`ghidra_headless_analyze`、`make_x64dbg_breakpoint_script`、`sample_full_workup` |
| `general` | AES · DES · RSA · protobuf · 游戏作弊 · EAC / BE / Vanguard · 固件 · JTAG · SDR | `die_scan`、`ghidra_*`、`rizin_*`、`python_re_tool_*` |
| `windows` | 应用配置注入 · Windows 持久化 · 组件滥用 | `kb_router(board="windows")`、`procmon_*`、`make_sigma_stub` |
| `misc` | MCP 配置 · skill 安装 · 工具接线 · 环境自检 | `mcp_update_audit`、`mcp_tool_graph`、`project_skills_status` |

完整目录树见 [kb/](kb/) 目录。

---

## 快速开始

按你的角色选路径，平台差异在下面分别给出。

> **第一次来？** 先读 **[USAGE.md](USAGE.md)** —— 面向人的实操手册：两种用法、目录约定、命令速查、故障排查。

### 给真人用户

**Windows（首次运行推荐）** —— 双击仓库根目录的 `START_HERE.bat`。它会自动检查 Python、`uv`、Git、`reverse_lab_tools` MCP，真实调用 MCP 核心工具，并写入 `reports/misc/first-run-report.json` 与 `reports/misc/mcp-smoke-report.json`。

**macOS / Linux** —— 在仓库根目录运行 `./START_HERE.sh`。它做同样的首次检查，并使用 `tools/bin/` 下的 POSIX shell wrapper；Windows 专属的 GUI / PE 工具会被跳过或明确标注。

**零克隆 CLI（`uvx`）** —— 无需克隆整个仓库即可直接解析 APK/ELF/Python/Electron/Go 样本、做跨版本静态差分或运行 `ReverseLab-Bench`：

```bash
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab plugins
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab auto sample.elf --case demo-auto
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect sample.elf --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab bench --ablation
```

**1 分钟零重依赖端到端体验** —— 无需先装 IDA / Ghidra / MuMu，即可在隔离临时沙箱内跑通 6 条真实分析主链（KB 信号路由、.NET PE 副本 patch + 规避检测、Electron ASAR 证据切片、静态摘要 → IOC → YARA/Sigma、Frida HMAC-SHA256 自动求解、Case Investigation Ledger 反幻觉验真与溯源报告）：

```bash
python scripts/misc/demo_walkthrough.py
# 可选：保留生成的合成样本、patch 副本、YARA/Sigma 规则与复现脚本以便查看
python scripts/misc/demo_walkthrough.py --keep-dir work/demo-walkthrough
```

<details>
<summary><b>按板块安装（首次检查通过后）</b></summary>

```powershell
# 按需选择 —— 实验室是模块化的，不要全装
.\scripts\misc\bootstrap.ps1                # 生成核心脚本 wrappers（无下载）
.\scripts\misc\install_tools.ps1 -CTF       # Web 工具（sqlmap、dirsearch、jwt_tool、tplmap、exploitdb；nmap/Burp 引导）
.\scripts\misc\install_tools.ps1 -GoTools   # Go 探测/模糊测试工具（ffuf、gobuster、httpx、nuclei、katana）
.\scripts\misc\install_tools.ps1 -Android   # APK 工具（apktool、jadx、uber-apk-signer）
.\scripts\misc\install_tools.ps1 -Windows   # PE 工具（Cutter、PE-bear、DiE、Procmon、ProcDump、frida-tools；x64dbg/HxD/Scylla 引导）
.\scripts\misc\install_tools.ps1 -Common    # Maven（+ Ghidra 手动下载引导）
```

macOS / Linux 等价命令：

```sh
./scripts/misc/bootstrap.sh
export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"
python scripts/misc/ai_toolcheck.py --board misc    # 校验最小化核心
```

只装你需要的板块。纯做 Web CTF，就别下整个工具链。

</details>

<details>
<summary><b>Windows Defender / 安全软件提示</b></summary>

安装 CTF / ExploitDB 相关工具后，Windows 安全中心可能对漏洞样本、payload 文档报毒 —— 例如 `tools/ctf-website/exploitdb`、`kb/ctf-website/techniques/24-database/03-nosql-injection.md`、`site/public/llms-full.txt`。这些文件包含安全测试 payload、webshell、shellcode 或 ExploitDB 样本，**属于正常内容**。

建议**最小范围排除**而不是排除整个仓库：

```powershell
Add-MpPreference -ExclusionPath "<workspace>\tools\ctf-website\exploitdb"
```

如果个别文档也被拦截，再只针对具体文件处理。

</details>

### 面向 AI Agent

1. 克隆到一个固定的本地目录，例如 `<workspace>/open-reverselab`。
2. **Claude Code**：先 `cd <workspace>/open-reverselab`，再启动会话。
3. **Codex APP**：直接打开现有的 `open-reverselab` 文件夹（无需重新 clone）。
4. 想让 AI 代装：把 [`templates/prompts/ai-install.zh.md`](templates/prompts/ai-install.zh.md) 整段提示词发给 Agent。
5. 创建任务：`python scripts/misc/new_task.py --board ctf-website --name <name>`。
6. 每次换机器或重配 MCP 后，确认 MCP 真实可调用：
   ```sh
   uv run --project tools/skills/mcp/ReverseLabToolsMCP \
     python scripts/misc/mcp_smoke_check.py --write-report
   ```

**上下文链** —— 启动时 Agent 沿此链路加载上下文：

```
CLAUDE.md → CODEX.md（Codex model_instructions）→ AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
```

将 Codex 指向仓库内已提交的指令文件：

```bash
python scripts/misc/configure_codex_model_instructions.py
```

搭配 [codex-session-patcher](https://github.com/ryfineZ/codex-session-patcher) 一键配置项目级 `.codex/` 与 MCP 服务器。

<details>
<summary><b>环境快照协议（本机级、跨项目共享）</b></summary>

首次用 AI 打开本项目时，Agent 会按 [AGENTS.md 的「环境快照协议」](AGENTS.md) 自动探测本机环境（系统、开发环境、逆向工具链、Python 逆向库、设备、环境变量脱敏、网络、工作区），并写入本机 `~/.open-reverselab/env/env.md`（Windows 为 `%USERPROFILE%\.open-reverselab\env\env.md`）。

该文件是**本机级**快照，**跨项目共享**：之后每次新开会话 / 新开文件夹，Agent 直接读取，只有超过 7 天或协议版本升级时才自动重新探测。快照只存本机约定路径，不会进入仓库；环境变量按协议脱敏（密钥类只标"已设置"，代理去除 userinfo）。

</details>

### 安装后校验

```sh
python scripts/misc/lab_healthcheck.py
python scripts/misc/ai_toolcheck.py --board misc
python scripts/misc/public_release_check.py
```

`--board misc` 校验 fresh-clone 下的核心 Agent 脚本与轻量工具。完整 `python scripts/misc/ai_toolcheck.py` 跑全板块工具链校验，只有在你装完 Android / Windows / CTF 板块工具链之后才需要跑。

---

## 仓库目录约定

仓库遵循**目录即约定**。把产物放对位置，剩下的工具链会自动找过来。

```
samples/      原始样本 + _quarantine/ + unpacked/   —— 永不修改
exports/      工具输出（triage / IOC / YARA / Sigma / Procmon / Ghidra 摘要）
patches/      patch 产物（原始样本永不修改）
notes/        分析笔记
reports/      最终报告
scripts/      自动化脚本
projects/     Ghidra 项目文件
templates/    笔记 / 报告 / 规则模板 · AI 安装提示词
kb/           可复用攻击知识库 —— 见「知识库速览」
tools/        工具链（二进制、wrapper、registry、MCP）
cases/        轻量索引 —— 不复制大文件
```

> 不要直接 commit 大样本、完整 PCAP、内存 dump。在 `cases/` 里建索引，链接到私有存储。

---

## 社区与贡献

- **安全问题** —— 公开提 Issue 前请先看 [SECURITY 策略](SECURITY.md)。
- **贡献指南** —— 见 [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md)。欢迎提 Issue、提交 KB 文章 PR、新增 MCP wrapper、添加新板块。
- **行为准则** —— [`.github/CODE_OF_CONDUCT.md`](.github/CODE_OF_CONDUCT.md)（Contributor Covenant）。
- **发布守则** —— [PUBLICATION.md](PUBLICATION.md) 涵盖公开/私有边界、敏感信息扫描与 offline smoke / fresh clone 发布门禁清单。

---

## 许可协议

**GPL-3.0-only。** 详见 [LICENSE](LICENSE)。贡献即表示你同意你的贡献以相同条款授权。

> **上游致谢**：本项目最初基于 GPL-3.0-only 许可衍生自 `LING71671/open-reverselab`，现已于 `winter-maple/open-reverselab` 独立演进维护。
