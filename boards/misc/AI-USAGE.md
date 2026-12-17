# Misc AI Usage

环境和工具链维护的 AI 工作约定。

## 自动路由规则

当用户提到以下关键词时，自动路由到对应工具：

| 关键词 | 工具 | 命令 |
|--------|------|------|
| 抓包/捕获/capture/拦截流量 | mitmproxy_capture | `python tools/mitmproxy_capture/mitmproxy_capture.py capture` |
| 改包/修改请求/修改响应/modify | mitmproxy_capture | `python tools/mitmproxy_capture/mitmproxy_capture.py modify` |
| 重放/重发/replay/发包(已抓) | mitmproxy_capture | `python tools/mitmproxy_capture/mitmproxy_capture.py replay` |
| 构造请求/自定义发包/craft | mitmproxy_capture | `python tools/mitmproxy_capture/mitmproxy_capture.py craft` |

## MCP Profile 归属

- `ops` profile（30 个工具）：承接 `misc` 运维与工具链维护能力——工作区写删（`workspace_write_text` / `workspace_*_artifact`）、样本库整理（`rename_sample` / `copy_sample` / `move_sample` / `quarantine_sample` / `delete_sample`）、Python 逆向库管理（`python_re_tool_*`）、GUI 工具箱（`toolbox_*`）、生成物清理与审计日志，以及 `project_skills_status` / `mcp_update_audit`。
- `core` profile（10 个工具）：全板块共享最小只读底座，包含 `kb_*`、`hash_file`、`import_sample`、`list_samples`、`inspect_analysis_view`、`list_evidence_records`、`workspace_read_text`（60k spill 续读）与 `mcp_tool_graph`。
- 日常按需切换：`python scripts/misc/switch_mcp_profile.py --profile <core|ctf|ops|general|android|pe|android-full|all>`。

## 常用命令

```powershell
# 1 分钟零重依赖端到端体验（合成样本沙箱）
python scripts/misc/demo_walkthrough.py

# 可选静态分析与格式引擎探测（IDA / Ghidra / ilspycmd / tshark / capinfos / wasm-objdump / wasm2wat）
python scripts/misc/verify_engines.py

# 查看 / 切换 MCP profile（ops 含运维工具，android-full 含底层 ADB 与补丁）
python scripts/misc/switch_mcp_profile.py --list

# 环境健康检查
python scripts/misc/lab_healthcheck.py

# 工具可用性检查
python scripts/misc/ai_toolcheck.py

# Web CTF 工具巡检
.\scripts\ctf-website\ctf_toolcheck.ps1

# MITM 抓包 — 启动代理抓包 30s
python tools/mitmproxy_capture/mitmproxy_capture.py capture -p 8080 -t 30

# MITM 改包 — 用自定义规则启动代理
python tools/mitmproxy_capture/mitmproxy_capture.py modify -r my_rules.py -p 8080

# MITM 重放 — 从 JSON 重放已抓的包
python tools/mitmproxy_capture/mitmproxy_capture.py replay -f flows.json --direct

# MITM 构造发包
python tools/mitmproxy_capture/mitmproxy_capture.py craft -d '{"url":"https://target.com","method":"POST","body":"test"}'
```
