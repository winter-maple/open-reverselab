# Windows Board

Windows 平台分析板块。按**分析对象**分成两条线：

| 对象 | 知识库 | 内容 |
|---|---|---|
| PE / 二进制样本 | [`kb/pe-reverse/`](../../kb/pe-reverse/README.md) | triage、PE 结构、静态/动态分析、脱壳、Patch、IOC/YARA/Sigma、免杀、license keygen（10 类 32 篇） |
| 非二进制的 Windows 生态攻击面 | [`kb/windows/`](../../kb/windows/README.md) | 应用配置注入、持久化、系统组件滥用 |

两者的分工线是「分析对象是否为 PE 二进制」：拿到 EXE/DLL 走 pe-reverse，
拿到「某软件的配置文件 / 注册表 / 系统组件」走 windows。

## 工具链

- `tools/common/` — Ghidra 反编译器（通过 install_tools.ps1 -Common 安装）
- `tools/windows/Cutter/` — Rizin/Cutter 反汇编
- `tools/windows/PE-bear/` — PE 结构分析
- `tools/windows/die/` — Detect It Easy 文件类型识别
- `tools/windows/HxD/` — 十六进制编辑器
- `tools/windows/x64dbg/` — 用户态调试器（手动安装）
- `tools/windows/ProcessMonitor/` — 进程行为监控
- `tools/windows/scylla/` — IAT 修复/dump（手动安装）

## MCP 工具

Windows PE 分析有一整套 MCP 自动化工具链，涵盖初筛、Ghidra 静态分析、调试脚本生成、Procmon 过滤方案、IOC 提取和 YARA/Sigma 规则生成。详见 [AI-USAGE.md](AI-USAGE.md)。

## 知识库

- **PE / 二进制样本** → [`kb/pe-reverse/`](../../kb/pe-reverse/README.md)：31 篇可运行技术文件，
  覆盖 triage、PE 结构、静态分析、动态分析、脱壳/dump（含 VMP 虚拟化分析与去虚拟化工具链）、
  patch、IOC/YARA/Sigma、免杀、license keygen。
- **非二进制的生态攻击面** → [`kb/windows/`](../../kb/windows/README.md)：应用配置注入、
  持久化、系统组件滥用。

## 分析流程

### PE / 二进制样本

1. 样本放入 `samples/windows/`（恶意样本先进 `samples/_quarantine/`）
2. 初始识别：DiE → PE-bear → strings
3. 静态分析：Ghidra 反编译 → 笔记写入 `notes/windows/`
4. 动态分析：x64dbg/Procmon → 脚本放入 `scripts/windows/`
5. Patch → 产物放入 `patches/windows/`
6. IOC/YARA/Sigma → `exports/windows/`
7. 最终报告 → `reports/windows/`

### 非二进制生态攻击面

1. 定位目标软件的配置/组件入口（config.xml、注册表、服务、计划任务）
2. 按 `kb/windows/` 攻击网选择路径
3. 验证代码执行/持久化 → 产物进 `exports/windows/`
4. 最终报告 → `reports/windows/`

## 参考

- 笔记模板：`templates/notes/windows-pe-analysis.md`
- 通用分析模板：`templates/notes/sample-analysis.md`
- AI 操作指南：[AI-USAGE.md](AI-USAGE.md)
