"""把异常投影成结构化错误：分类 + 人话说明 + 可执行修复建议。

**为什么**：lab 的工具主要给 agent 调。`{"error": "file does not exist: ..."}`
这种裸字符串，agent 拿到后只能瞎试 —— 它不知道这是「路径写错了」还是
「样本还没入库」还是「工具没装」。

REA 的做法是每个错误带三个字段（category / message / remediation）。这里
用同样的形状，但**只做投影，不改工具行为**：`describe_error()` 仍然是唯一
入口，返回的字符串仍是 `response["error"]` 的值，新增的 `error_detail`
是并列字段。

**为什么 error 保持字符串**：现有实现里 `result["error"]` 被当字符串用
（android_mumu.py 的作业状态回传、python_re_tools 的探测结果），测试也在
断言 `"nope" in record["error"]`。改成对象会破坏这些。所以：

    {"error": "not a file: /x/y",                    ← 不变，兼容
     "error_detail": {"category": "invalid_input",   ← 新增，给 agent
                      "message": "not a file: /x/y",
                      "remediation": "..."}}

分类取自异常类型与消息形态，不做模糊文本匹配 —— 每一条判定都基于
明确的异常类或稳定的消息前缀。
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

# ── 分类 ────────────────────────────────────────────────────────────
# 与 REA 的 category 对齐，只保留 lab 实际会出现的。
CATEGORIES = (
    "invalid_input",        # 参数错、路径不存在、格式不对 —— 调用方改参数即可
    "out_of_bounds",        # 越出白名单目录 —— 安全边界，调用方不该重试同样的路径
    "missing_dependency",   # 外部工具/库没装 —— 需要先安装
    "unsupported_target",   # 目标格式不支持 —— 换工具或换目标
    "unavailable",          # 设备/服务连不上 —— 环境问题，可能可重试
    "conflict",             # 目标已存在、源与目标相同 —— 需要 overwrite 或换名
    "execution_failure",    # 外部命令跑了但失败 —— 看 stderr
    "internal_error",       # 兜底：不该发生的
)

# ── 消息形态判定 ────────────────────────────────────────────────────
# 按「稳定的前缀」匹配，不用正则扫全文 —— 全文匹配容易误判
# （例如某个合法路径里含 "not found"）。
_MESSAGE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # 越界与安全策略拒绝：ensure_under / ensure_child_path / resolve_patch_output / resolve_summary / root guards / extra_args allowlist
    (
        "out_of_bounds",
        re.compile(
            r"^(?:refusing (?:to |forbidden )|.*?\b(?:escapes its root|is outside allowed roots|outside allowed|"
            r"is outside [^\n]*?directory|is outside exports\\windows\\ghidra|must be under)\b)",
            re.I,
        ),
    ),
    # 冲突：目标已存在、源目标相同、已在隔离区
    (
        "conflict",
        re.compile(
            r"^(?:destination already exists|target already exists|.*?\balready exists\b|"
            r"source and destination are identical|source and destination resolve to the same|"
            r"new_name resolves to the same path|sample is already in quarantine)",
            re.I,
        ),
    ),
    # 设备/远端服务不可达（放于 missing_dependency 之前，避免 `device not found:` / `HTTP Error 404: Not Found` 被误判）
    (
        "unavailable",
        re.compile(
            r"^(?:HTTP Error \d{3}\b|<urlopen error |cannot locate the ReverseLab workspace root|"
            r".*?\b(?:device not found|device offline|no devices|failed to connect|"
            r"cannot connect|adb command failed|job .* not found|unknown job_id)\b)",
            re.I,
        ),
    ),
    # 明确的资源/对象缺失（非外部工具缺失）：放于 missing_dependency 之前
    (
        "invalid_input",
        re.compile(
            r"^(?:(?:file|target|artifact|summary|path|sample|manifest|process|function|case|evidence|note|ioc|facet)\b[^\n:]{0,48}\s+not found(?::|\b)|"
            r"evidence or summary not found\b|no (?:static summary|battleplan manifest) found\b|"
            r"no breakpoints generated\b)",
            re.I,
        ),
    ),
    # 缺依赖：外部工具/解释器/JAR 找不到（含 check_tool 的 `<tool> not found: <path>`、IDA `not found;`、Burp `not found under`）
    (
        "missing_dependency",
        re.compile(
            r"^(?:[^\n:;]{1,64}\s+not found(?::|;| under\b)|IDA summary exporter missing:|"
            r".*?\b(?:not found on PATH|is not installed|not installed|host python not found|tool not installed)\b|"
            r"unknown tool_id|tool has no safe version probe)",
            re.I,
        ),
    ),
    # 目标格式或平台不支持
    (
        "unsupported_target",
        re.compile(
            r"^(?:unsupported |unknown summary export schema|not a PE/MZ file|file too small for PE header|"
            r"PE (?:header is outside|optional header|declares a COM descriptor)|"
            r"section table exceeds readable|tool (?:is not configured for|does not support)|"
            r"mumu-cli is Windows-only|"
            r".*?\b(?:is not JSON|not a JSON summary|root is not an object|payload is not an object|"
            r"not an ELF binary|is supported on [^\n]+, not on)\b|.*?缺少必需的数组字段)",
            re.I,
        ),
    ),
    # 参数/路径前置校验：放于泛化 failed 之前，避免文件名含 "failed" 时误判为 execution_failure
    (
        "invalid_input",
        re.compile(
            r"^(?:(?:file|target|artifact|summary|path|sample|manifest)\s+does not exist:|"
            r"not a file:|not a directory:|invalid |unknown |cannot (?:resolve|parse)\b|"
            r"no valid |expected |missing (?:placeholders|npm package|PyPI package)\b|"
            r"patch exceeds file size|write range \[[^\n]+\) exceeds file size|"
            r"RVA\b.*?(?:not mapped|virtual tail)|VA\b.*?below image base|"
            r".*?\b(?:is required|must (?:be|contain|not|use|equal|decode)|cannot be empty|"
            r"is empty|contains an invalid|uses a reserved device name|too short or empty|requires a (?:path )?value|"
            r"expected exactly|has no valid|pass \w+ explicitly|provide \w+ explicitly|"
            r"file too large|exceeds max(?:imum)? (?:read |file )?(?:size|bytes|limit))\b)",
            re.I,
        ),
    ),
    # 执行失败：外部命令非零退出、超时、输出截断/损坏/校验不匹配
    (
        "execution_failure",
        re.compile(
            r"^(?:timeout after \d+|exceeded \d+s\b|"
            r".*?\b(?:failed|returncode=|exit code|timed out|did not export a fresh summary|"
            r"returned (?:non-JSON|non-hex|unexpected|a summary that does not match|a different summary)|"
            r"published a summary that does not match|"
            r"summary (?:run_id|target_sha256) mismatch|"
            r"archive (?:is truncated|exceeds maximum)|payload looks truncated|"
            r"download exceeded|pull output was truncated|response exceeded)\b)",
            re.I,
        ),
    ),
    # 兜底参数/路径错误
    (
        "invalid_input",
        re.compile(r"^(?:.*?\b(?:does not exist|not a file|not a directory|no such file)\b)", re.I),
    ),
)

# ── 修复建议 ────────────────────────────────────────────────────────
# 按分类给的通用建议。工具级的具体建议在 REMEDIATION_BY_MESSAGE 里覆盖。
REMEDIATION_BY_CATEGORY: dict[str, str] = {
    "out_of_bounds": (
        "路径越出白名单目录。先确认目标在 samples/ exports/ notes/ reports/ patches/ "
        "projects/ 之内；不要用 .. 或绝对路径绕过。用 list_samples / "
        "list_generated_artifacts 查可用路径。"
    ),
    "conflict": (
        "目标已存在。传 overwrite=True 覆盖，或换一个 output_path / destination_name。"
    ),
    "missing_dependency": (
        "外部工具或库没装。用 toolbox_list 查 allowlist 工具、"
        "python_re_tool_status 查 Python 逆向库，再按提示安装。"
    ),
    "unavailable": (
        "设备或服务不可达。android_* 工具先跑 android_adb_devices 确认设备在线，"
        "必要时 android_adb_connect；MuMu 模拟器确认已启动。"
    ),
    "unsupported_target": (
        "目标格式不受支持。确认文件类型（die_scan / rizin_bin_info），"
        "或换用支持该格式的工具。"
    ),
    "execution_failure": (
        "外部命令执行失败。看返回里的 stderr / stdout 定位；"
        "确认输入文件可读、工具版本匹配。"
    ),
    "invalid_input": (
        "参数不合法。核对参数名与取值；路径类参数先用 list_samples / "
        "ghidra_summary_list 等列一遍确认存在。"
    ),
    "internal_error": (
        "未预期的内部错误。这是缺陷，请记录触发参数。"
    ),
}

# 消息前缀 → 更具体的建议。键是小写前缀，匹配时用 startswith。
REMEDIATION_BY_MESSAGE: tuple[tuple[str, str], ...] = (
    (
        "file does not exist",
        "文件不存在。用 list_samples 列 samples/ 下的样本，或 import_sample 先入库。",
    ),
    (
        "not a file",
        "给的是目录不是文件。检查路径末段；目录用对应的 list 类工具。",
    ),
    (
        "summary does not exist",
        "summary 不存在。先跑 ghidra_headless_analyze 生成，再用 ghidra_summary_list 确认路径。",
    ),
    (
        "unknown summary export schema",
        "summary 格式不识别。用当前版本的 ghidra_headless_analyze 重新导出。",
    ),
    (
        "destination already exists",
        "目标已存在。传 overwrite=True，或换 output_path。",
    ),
    (
        "package_name is required",
        "package_name 为空。用 android_list_packages 列出设备上的包名。",
    ),
    (
        "target is required",
        "target 为空。attach 模式填进程名或 PID，用 android_frida_processes 查。",
    ),
    (
        "remote_path is required",
        "remote_path 为空。设备侧路径必须以 / 开头，例如 /sdcard/Download/x.png。",
    ),
    (
        "unsupported text extension",
        "扩展名不在文本白名单。用 workspace_read_text 只读文本类文件。",
    ),
    (
        "unknown tool_id",
        "tool_id 不认识。用 toolbox_list 列出可用工具 id。",
    ),
    (
        "unknown template_id",
        "template_id 不认识。用 android_frida_template_library 列出可用模板。",
    ),
    (
        "host python not found",
        "宿主机 Python 没找到。设 REVERSELAB_HOST_PYTHON 环境变量指向解释器。",
    ),
    (
        "ioc path is not json",
        "IOC 文件不是 JSON。确认传入的是 extract_iocs_from_summary 产出的 json_path。",
    ),
    (
        "no devices",
        "没有可用设备。启动 MuMu 模拟器，或检查 USB 调试授权。",
    ),
    (
        "refusing forbidden",
        "参数包含被安全策略禁止的选项或位置参数。只传白名单允许的 flag，文件路径请通过专用参数传入。",
    ),
    (
        "ida pro not found",
        "IDA Pro 未找到。设 REVERSELAB_IDA_EXE 或 IDA_HOME，或改用 static_headless_analyze(backend='auto') 自动回落 Ghidra。",
    ),
    (
        "burp suite jar not found",
        "未找到 Burp Suite JAR。把 burpsuite*.jar 放到 tools/ctf-website/burp/，用 burp_status 确认。",
    ),
    (
        "http error ",
        "远端 HTTP 服务返回错误状态码。核对目标 URL、请求头/认证信息及返回体，确认服务端点可达。",
    ),
    (
        "timeout after",
        "外部命令执行超时。增大 timeout 参数、缩小目标范围，或检查目标进程是否阻塞。",
    ),
    (
        "file too large",
        "文件超过单次内存读取上限。改用分段/流式工具或缩小目标文件后再读取。",
    ),
)


def classify(exc: BaseException) -> str:
    """按异常类型与消息形态判定分类。"""
    message = str(exc) or type(exc).__name__

    for category, pattern in _MESSAGE_RULES:
        if pattern.match(message):
            return category

    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return "execution_failure"
    if isinstance(exc, (FileNotFoundError, IsADirectoryError, NotADirectoryError)):
        return "invalid_input"
    if isinstance(exc, (ValueError, TypeError, KeyError)):
        return "invalid_input"
    if isinstance(exc, PermissionError):
        return "unavailable"
    if isinstance(exc, OSError):
        return "execution_failure"
    return "internal_error"


def remediation_for(category: str, message: str) -> str:
    """具体建议优先于通用建议。先按前缀匹配，未命中再做子串回退。"""
    lowered = message.lower()
    for prefix, advice in REMEDIATION_BY_MESSAGE:
        if lowered.startswith(prefix):
            return advice
    for prefix, advice in REMEDIATION_BY_MESSAGE:
        if prefix in lowered:
            return advice
    return REMEDIATION_BY_CATEGORY.get(category, REMEDIATION_BY_CATEGORY["internal_error"])


def project(exc: BaseException, message: str) -> dict[str, Any]:
    """投影成给 agent 的结构化错误。

    `message` 由调用方传入 —— describe_error() 会往里追加 worktree 提示，
    投影要基于那个最终文本，不是原始 str(exc)。
    """
    category = classify(exc)
    return {
        "category": category,
        "message": message,
        "remediation": remediation_for(category, message),
    }
