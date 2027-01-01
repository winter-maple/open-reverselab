# ReverseLabToolsMCP

逆向实验室通用工具 MCP 服务器。为 AI Agent 提供文件分析、哈希计算、PE/DEX 解析、字符串提取、Procmon 过滤、IDA-first / Ghidra 静态分析与 `.NET`/`PCAP`/`WASM` 格式适配器等能力。

## 安装

```bash
cd tools/skills/mcp/ReverseLabToolsMCP
uv sync
# 或 pip install -r requirements.txt
```

或通过 `.mcp.json` 直接启动：
```json
{
  "reverse_lab_tools": {
    "command": "uv",
    "args": ["run", "--project", "tools/skills/mcp/ReverseLabToolsMCP", "python", "tools/skills/mcp/ReverseLabToolsMCP/reverse_lab_tools_mcp.py"]
  }
}
```

仓库默认 `.mcp.json` 只启用随仓库发布、能够直接安装的
`reverse_lab_tools`。GhidraMCP 和 JSHookLocal 属于可选第三方组件，安装后可从
`.mcp.optional.example.json` 复制相应配置；默认配置不会引用尚不存在的文件。

## 工具列表

完整工具以服务器实际注册为准（`@_tool()` 共 146 个）。下表按类别列出主要工具：

| 类别 | 工具 | 说明 |
|---|---|---|
| **样本管理** | `hash_file` | 计算 MD5/SHA1/SHA256 |
| | `import_sample` / `copy_sample` / `move_sample` / `rename_sample` | 样本入库与整理 |
| | `list_samples` | 列出 samples 下样本 |
| | `quarantine_sample` / `delete_sample` | 隔离 / 删除（默认 dry_run） |
| | `copy_sample_to_patches` | 复制到 patches（原样本不动） |
| **PE 分析** | `triage_pe` | 组合 hash/DiE/rz-bin 的只读初筛 |
| | `die_scan` | Detect It Easy 文件类型识别 |
| | `pe_address_to_offset` | file offset / RVA / VA 互转 |
| | `search_pattern` | 十六进制 pattern 搜索（`??` 通配） |
| **跨语言/零依赖原生分析** | `re_autopilot_run` | 通用二进制自治逆向闭环（自动适配→信号路由→Case 账本→Markdown 报告） |
| | `scan_sample_directory` | 防 Junction 穿透目录级多样本批量静态初筛、跨文件 IOC 关联与合并 `reverselab-ioc-v1` 输出 |
| | `triage_apk` / `triage_elf` / `triage_macho` | 零依赖纯静态 APK/XAPK/DEX、ELF32/64（checksec/GDB）、Mach-O/IPA 初筛 |
| | `inspect_java_archive` / `inspect_delivery_artifact` / `inspect_script_artifact` | 零依赖 JVM `.class`/JAR/Spring Boot、Windows LNK/OOXML/OLE2/MSI/PDF 与多阶段脚本 Stager 去混淆 |
| | `inspect_python_bundle` / `inspect_rust_binary` / `inspect_firmware_image` | 零依赖 `.pyc`/PyInstaller、Rust `rustc`/crate/panic 与固件魔数/熵图扫描 |
| | `inspect_go_binary` / `analyze_electron_app` / `diff_static_summaries` | Go `pclntab`、Electron ASAR/IPC 与跨后端 IDA/Ghidra 静态摘要补丁差分 |
| | `extract_obfuscated_strings` / `diff_binary_artifacts` | 零依赖混淆/栈/XOR/ADD/ROL/Base64 字符串与 C2 配置提取、原生二进制直接结构差分 |
| | `inspect_il2cpp_metadata` / `inspect_windows_dfir` | 零依赖 Unity IL2CPP `global-metadata.dat` / Flutter Dart AOT Snapshot 与 Windows DFIR (`regf`/`.evtx`/`.pf` `MAM`) 取证解析 |
| | `inspect_shellcode` | 零依赖原始 Shellcode / PIC 机器码静态分析（x86/x64/ARM64 PEB/GetPC/syscall、WinAPI Hash 反查与解密桩还原） |
| | `inspect_analysis_view` / `list_evidence_records` | 分析结果 / Ghidra 摘要分面切片与工作区证据账本记录列举 |
| **Case 调查账本** | `case_state` / `case_attach_evidence` / `case_record_claim` / `case_export_report` | 跨会话反幻觉调查账本：证据挂载、假设/未知项收敛与 Markdown / 离线 HTML / SARIF 2.1.0 溯源报告导出 |
| **Ghidra** | `ghidra_headless_analyze` | 后台自动分析并导出 JSON 摘要 |
| | `ghidra_summary_list` / `ghidra_summary_overview` | 摘要列举与总览 |
| | `ghidra_summary_functions` / `ghidra_summary_function_detail` | 函数过滤与单函数证据 |
| | `ghidra_summary_imports` / `ghidra_summary_strings` | 导入表 / 字符串过滤 |
| | `ghidra_summary_call_focus` | 函数阅读优先级打分 |
| **Patch** | `patch_bytes` / `patch_pattern` / `patch_pe_bytes` | 副本字节 patch（原样本不动） |
| | `rizin_assemble_bytes` / `rizin_assemble_patch` | 汇编→机器码 / 汇编后 patch |
| | `rizin_write_bytes` | Rizin raw write |
| | `generate_patch_report` | 从 mutation audit log 生成报告 |
| **IOC / 检测** | `extract_iocs_from_summary` | 从摘要提取 IOC |
| | `refine_ioc_sources` | IOC 来源分层 |
| | `make_yara_stub` / `make_sigma_stub` / `verify_yara_rule` | YARA / Sigma 草案生成与零依赖离线 YARA-lite 规则自验/目录扫描 |
| **Procmon** | `make_procmon_filters` | 生成过滤计划 |
| | `procmon_start_capture` / `procmon_stop_capture` / `procmon_export_csv` | 捕获生命周期与导出 |
| **工作流** | `sample_full_workup` | 一键全流程（triage→IDA/Ghidra 静态分析→IOC→YARA/Sigma） |
| | `sample_autopilot_round` | 从 battleplan manifest 规划/执行下一轮 |
| | `triage_to_notes` | 生成分析笔记骨架 |
| | `make_x64dbg_breakpoint_script` / `make_pe_crypto_unpack_plan` | 断点脚本 / 脱壳计划 |
| | `mutation_audit_tail` | 读取 mutation audit 尾部 |
| **Android** | `android_app_baseline` | 安装/启动 + 基线收集 |
| | `android_adb_connect` / `android_adb_devices` / `android_mumu_instance_info` | ADB / MuMu 端点 |
| | `android_device_info` / `android_list_packages` / `android_current_activity` | 设备信息、包名枚举、前台 Activity |
| | `android_frida_ensure_server` / `android_frida_install_status` / `android_frida_status` / `android_frida_processes` | frida-server 部署、异步轮询、状态与进程枚举 |
| | `android_frida_run_script` / `android_frida_template_library` / `android_frida_render_template` | Frida 脚本运行与模板库 |
| | `android_crypto_unpack_recipe` | 解密/去壳 runtime recipe |
| | `android_http_observation_recipe` / `android_runtime_file_watch_recipe` | HTTP 观察 / 文件快照 |
| | `android_package_*` / `android_pull_*` / `android_push_file` | 包信息、路径、回拉、推送 |
| | `android_install_apk` / `android_start_package` / `android_force_stop` / `android_uninstall_package` | 安装与生命周期 |
| | `android_capture_screenshot` / `android_logcat_dump` / `android_clear_logcat` | 截图与日志 |
| **Crypto** | `parse_android_crypto_unpack_result` / `postprocess_frida_crypto_result` | Frida crypto 结果解析/后处理 |
| | `extract_frida_buffers` / `carve_payloads_from_dump` | buffer 落盘 / payload carve |
| | `solve_crypto_from_evidence` / `make_crypto_replay_scaffold` | 自动求解 / 复现脚本 |
| **Web CTF** | `http_probe` | HTTP 探测（header/body/cookie/指纹） |
| | `kb_router` / `kb_read_file` / `kb_catalog` | 知识库检索/读取/统计 |
| | `ctf_new_challenge` / `ctf_autopilot_round` | case 创建 / autopilot 轮次 |
| | `run_ctf_tool` / `run_sqlmap_request` / `ctf_save_request` / `ctf_tool_status` | CTF 工具链 |
| | `burp_status` / `burp_launch` | Burp 状态 / 显式启动（默认不弹窗） |
| **工具链** | `toolbox_list` / `toolbox_version` / `toolbox_launch` | allowlist 工具箱 |
| | `python_re_tool_status` / `python_re_tool_version` / `python_re_tool_install` | Python 逆向库 |
| | `rizin_bin_info` / `rizin_sections` / `rizin_imports` / `rizin_strings` | Rizin 信息 |
| **工作区** | `workspace_read_text` / `workspace_write_text` | notes/reports/scripts/exports 文本读写 |
| | `workspace_copy_artifact` / `workspace_move_artifact` / `workspace_delete_artifact` | 产物管理（删除默认 dry_run） |
| | `list_generated_artifacts` / `delete_generated_artifact` | 生成物列举/删除 |
| **运维** | `mcp_update_audit` | MCP 依赖上游更新/弃用审计 |
| | `mcp_tool_graph` | 工具产物接线图查询（支持按工具名与 `profile` / `active` 过滤） |
| | `project_skills_status` | 项目级本地 MCP（`GhidraMCP`/`JSHookLocal`/`ReverseLabToolsMCP`）状态 |
| **静态后端与多格式** | `static_backend_status` / `ida_headless_analyze` / `static_headless_analyze` | IDA-first 静态分析后端与自动 Ghidra 回落（见 `docs/static-analysis-backends.md`） |
| | `dotnet_metadata` / `dotnet_list_types` / `dotnet_decompile_type` | .NET 托管程序集零依赖元数据解析与 `ilspycmd` 反编译 |
| | `pcap_summary` / `pcap_extract_http` | PCAP/PCAPNG 协议层次统计与 HTTP 流量提取（`tshark`/`capinfos`） |
| | `wasm_info` | WebAssembly 模块节区/导入导出与 WAT 预览（WABT） |

## 效应与注解

每个工具在 `reverselab_mcp/effects.py` 声明一次副作用，MCP 注解由
`annotations_for()` 机械派生，不手写。宿主 agent 靠这四个注解判断哪些工具可以
自动批、哪些要人工确认：

| 注解 | 派生规则 |
|---|---|
| `readOnlyHint` | 所有效应标志全 False |
| `destructiveHint` | `may_discard_data` \| `executes_foreign_code` \| `destroys_device_state` |
| `idempotentHint` | `idempotent` |
| `openWorldHint` | `launches_process` \| `accesses_network` |

新增工具时**必须**在 `EFFECTS` 里加条目 —— 缺条目会让服务器启动失败，这是刻意的
（注解缺失比报错更危险）。`tests/test_mcp_tool_effects.py` 守住三件事：键集合与
注册函数完全一致、注解等于派生值、描述里出现「运行/安装/启动」等词的工具必须
声明对应效应或在例外表写明理由。

## 输出 schema

高频工具的返回结构在 `reverselab_mcp/schemas.py` 用 `TypedDict` 声明，FastMCP
自动广告成 `outputSchema`，调用方不必猜字段名。

两个坑写在模块 docstring 里，`tests/test_mcp_output_schemas.py` 有回归测试：

- **不能加 `from __future__ import annotations`** —— PEP 563 会让 `NotRequired`
  静默失效，所有字段变必填，每次调用报 `Output validation error`
- **不能改用 `total=False`** —— mcp 1.28.0 对这类字段设 `default=None` 但 schema
  不写 null，模型与 schema 不一致，同样每次调用都失败

正确写法是 `NotRequired[T | None]`。

## 工具接线图

路径链本身是通的（producer 返回路径，consumer 接受路径），但两边描述都不提对方，
agent 只能靠字段名猜「`json_path` 和 `ioc_json_path` 是不是一回事」。

`reverselab_mcp/artifact_edges.py` 声明每条边，随 `tools/list` 以 `_meta` 字段
送到客户端：

```json
"_meta": {"x-artifact-edges": {
  "consumes": [{"key": "summary_path", "from": "ghidra_headless_analyze", "produces": "summary_path"}],
  "produces": [{"key": "json_path", "to": "refine_ioc_sources", "param": "ioc_json_path"}]
}}
```

124 个工具里 31 个有接线。`tests/test_mcp_artifact_edges.py` 三重校验每条边：
两端工具存在、producer 真返回那个键、consumer 真有那个参数 —— 写接线图最容易
犯的错就是字段名记混，这条测试抓过两次。

## 大响应溢出

单次响应上限 60000 字符（客户端 30s 超时后不再读 stdio，服务端写大响应会阻塞
管道，导致后续所有调用一起超时）。超限时截断，但**完整响应先落到
`exports/misc/spill/response-*.json`**，结果里带 `complete_response_path` ——
截断只影响 agent 上下文，不影响磁盘数据。

需要被截掉的细节时用 `workspace_read_text(path, offset=N)` 分段读，响应里的
`next_offset` 就是下一次的 offset。

## 路径约定

所有文件操作限制在项目根目录内。工具路径通过 `config.py` 自动发现，不硬编码版本号。

调用方传入的路径段必须经 `slug()` 净化，或对拼接结果调 `ensure_under()` /
`ensure_child_path()` 做包含性校验。`tests/test_mcp_path_join_boundaries.py`
扫描全部 `*_DIR / <非常量段>` 拼接点强制这条约定，例外需在表里写明理由。

## 环境变量

| 变量 | 说明 |
|---|---|
| `REVERSELAB_ROOT` | 覆盖仓库根目录（如在 git linked worktree 中指向主检出根目录） |
| `REVERSELAB_DATA_ROOT` | 覆盖外部数据目录根（NTFS Junction/软链挂载的 `samples`/`exports`/`projects` 等） |
| `REVERSELAB_MCP_PROFILE` | 覆盖加载的工具集 profile（`core` 10 / `ctf` 29 / `ops` 30 / `pe` 62 / `general` 65 / `android` 66 / `pe-full` 75 / `android-full` 87 / `all` 146） |
| `REVERSELAB_STATIC_BACKEND` | 静态分析默认路由：`auto`（IDA 优先、回落 Ghidra）/ `ida` / `ghidra` |
| `REVERSELAB_IDA_EXE` / `IDA_HOME` | 显式指定 IDA Pro (`idat`/`ida`) 路径或安装目录 |
| `ILSPYCMD_COMMAND` / `TSHARK_COMMAND` / `CAPINFOS_COMMAND` / `WASM_OBJDUMP` / `WASM2WAT` | 可选 .NET / PCAP / WASM 外部引擎绝对路径覆盖 |
| `REVERSELAB_HOST_PYTHON` | 宿主机 Python 路径（用于启动 GUI 工具） |
| `ANDROID_SDK_PLATFORM_TOOLS` | Android SDK platform-tools 路径 |
| `MUMU_SERIAL` | MuMu 模拟器 ADB 序列号，默认 `127.0.0.1:16384` |

## Burp → sqlmap 接入链

1. Burp/浏览器里确认一个可疑请求，复制 raw HTTP request。
2. 调用 `ctf_save_request(raw_request, case_name, filename)`，文件会落到 `exports/ctf-website/<case>/requests/`。
3. 调用 `run_sqlmap_request(request_path, "--batch --level=3 --risk=2")`。
4. 用 `burp_status()` 做无弹窗状态检查；只有用户明确要求打开 GUI 时才调用 `burp_launch(launch=True)`。
