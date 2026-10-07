# ReverseLabToolsMCP

逆向实验室通用工具 MCP 服务器。为 AI Agent 提供文件分析、哈希计算、PE/DEX 解析、字符串提取、Procmon 过滤、Ghidra 集成等能力。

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

完整工具以服务器实际注册为准（`@mcp.tool()` 共 109 个）。下表按类别列出主要工具：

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
| | `make_yara_stub` / `make_sigma_stub` | YARA / Sigma 草案生成 |
| **Procmon** | `make_procmon_filters` | 生成过滤计划 |
| | `procmon_start_capture` / `procmon_stop_capture` / `procmon_export_csv` | 捕获生命周期与导出 |
| **工作流** | `sample_full_workup` | 一键全流程（triage→Ghidra→IOC→YARA/Sigma） |
| | `sample_autopilot_round` | 从 battleplan manifest 规划/执行下一轮 |
| | `triage_to_notes` | 生成分析笔记骨架 |
| | `make_x64dbg_breakpoint_script` / `make_pe_crypto_unpack_plan` | 断点脚本 / 脱壳计划 |
| | `mutation_audit_tail` | 读取 mutation audit 尾部 |
| **Android** | `android_app_baseline` | 安装/启动 + 基线收集 |
| | `android_adb_connect` / `android_adb_devices` / `android_mumu_instance_info` | ADB / MuMu 端点 |
| | `android_frida_*`（7 个） | frida-server 部署（后台作业 + `android_frida_install_status` 轮询）、进程枚举、模板、脚本运行 |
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
| | `project_skills_status` | skills/MCP 安装状态 |

## 路径约定

所有文件操作限制在项目根目录内。工具路径通过 `config.py` 自动发现，不硬编码版本号。

## 环境变量

| 变量 | 说明 |
|---|---|
| `REVERSELAB_HOST_PYTHON` | 宿主机 Python 路径（用于启动 GUI 工具） |
| `ANDROID_SDK_PLATFORM_TOOLS` | Android SDK platform-tools 路径 |
| `MUMU_SERIAL` | MuMu 模拟器 ADB 序列号，默认 `127.0.0.1:16384` |

## Burp → sqlmap 接入链

1. Burp/浏览器里确认一个可疑请求，复制 raw HTTP request。
2. 调用 `ctf_save_request(raw_request, case_name, filename)`，文件会落到 `exports/ctf-website/<case>/requests/`。
3. 调用 `run_sqlmap_request(request_path, "--batch --level=3 --risk=2")`。
4. 用 `burp_status()` 做无弹窗状态检查；只有用户明确要求打开 GUI 时才调用 `burp_launch(launch=True)`。
