"""高频工具的返回结构声明。

之前所有工具都标 `-> dict[str, Any]`，FastMCP 只能推导出
`{"type": "object", "additionalProperties": true}` —— 对调用方零信息量。
agent 得靠猜字段名，宿主也没法做结构化校验。

这里用 TypedDict 声明真实返回的键，FastMCP 会自动广告成 `outputSchema`。
只覆盖高频工具；低频工具保持 `dict[str, Any]` 也不影响，广告出的宽松
object schema 依然是合法契约。

约定（**不要改成 `total=False`**）：

  * 本模块**不能**加 `from __future__ import annotations` —— PEP 563 把注解
    变成字符串，`TypedDict` 的 `__required_keys__` 就会把所有字段算成必填，
    `NotRequired` 静默失效（实测：加了 future import 后 optional 集合为空）。
  * 用 `TypedDict` + `NotRequired[T | None]`，不用 `total=False`。
    mcp 1.28.0 的 `_create_model_from_typeddict` 对可选字段设 `default=None`，
    但生成的 JSON schema 只写 `{"type": "string"}`，模型与 schema 不一致 ——
    结果是**任何调用都失败**，报 `Output validation error: None is not of type
    'string'`。写成 `NotRequired[str | None]` 才会生成
    `{"anyOf": [{"type": "string"}, {"type": "null"}], "default": null}`，
    两边自洽。tests/test_mcp_output_schemas.py 有一条专门的回归测试。
  * 每个 TypedDict 必须带 `error` —— 工具失败时返回 `{"error": ...}`，
    没声明这个键就过不了结构化校验，一次可读的工具错误会变成协议级失败。
  * 未声明的键不会被拒绝（Pydantic 默认忽略额外字段），所以这里列的是
    "已知键"而不是白名单；键名与实现里 `return {...}` 逐字一致，由
    tests/test_mcp_output_schemas.py 对照实现做静态校验。
"""

from typing import Any, NotRequired, TypedDict


class HashFileResult(TypedDict):
    """`hash_file` —— 文件摘要。"""

    path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    md5: NotRequired[str | None]
    sha1: NotRequired[str | None]
    sha256: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    # 响应截断/溢出落盘字段。见 reverselab_mcp/utils.py::clip_response
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class ExternalToolResult(TypedDict):
    """外部 CLI 的原始输出信封（diec / rz-bin 等）。"""

    tool: NotRequired[str | None]
    args: NotRequired[list[str] | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class RizinBinInfoResult(TypedDict):
    """`rizin_bin_info` —— rz-bin -I 的 JSON。"""

    tool: NotRequired[str | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class RizinSectionsResult(TypedDict):
    """`rizin_sections` —— rz-bin -S 的 JSON。"""

    tool: NotRequired[str | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class RizinImportsResult(TypedDict):
    """`rizin_imports` —— rz-bin -i 的信封。

    导入表在 `stdout` 里（rz-bin 的 JSON 原文），不在顶层。实现走
    `rz_bin_json()`，返回形状是 `{tool, option, returncode, stdout, stderr}`。
    顶层 `imports` / `imports_total` 是早期版本声明的幽灵字段 —— 运行时不
    存在，agent 按 schema 读会拿到 None。
    """

    tool: NotRequired[str | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class RizinStringsResult(TypedDict):
    """`rizin_strings` —— rz-bin -zz 的信封。

    字符串在 `stdout.strings` 里（实现走 `rz_strings_text()`，把文本行包成
    `{"strings": [...], "strings_total": N, "format": "rz-bin text lines"}`）。
    顶层 `strings` / `strings_returned` 是幽灵字段。
    """

    tool: NotRequired[str | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class PatternMatchItem(TypedDict):
    """`search_pattern` 的单条匹配。"""

    offset: NotRequired[int | None]
    offset_hex: NotRequired[str | None]
    matched_bytes_hex: NotRequired[str | None]


class SampleItem(TypedDict):
    """`list_samples` 的单个样本条目。"""

    path: NotRequired[str | None]
    relative_path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    mtime: NotRequired[float | None]
    sha256: NotRequired[str | None]


class GhidraSummaryItem(TypedDict):
    """`ghidra_summary_list` 的单个 summary 条目。"""

    path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    mtime: NotRequired[float | None]


class SearchPatternResult(TypedDict):
    """`search_pattern` —— 十六进制 pattern 匹配。"""

    path: NotRequired[str | None]
    pattern: NotRequired[str | None]
    pattern_length: NotRequired[int | None]
    start_offset: NotRequired[int | None]
    matches: NotRequired[list[PatternMatchItem] | None]
    matches_returned: NotRequired[int | None]
    # 没有 matches_total —— 实现达到 max_matches 即 break，从不统计全量匹配数
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class PeAddressToOffsetResult(TypedDict):
    """`pe_address_to_offset` —— 地址换算结果。"""

    path: NotRequired[str | None]
    address: NotRequired[Any | None]
    address_type: NotRequired[str | None]
    file_offset: NotRequired[int | None]
    file_offset_hex: NotRequired[str | None]
    # rva 只在 address_type 能推出 RVA 时出现；rva_hex 在无 rva 时是空串
    rva: NotRequired[int | None]
    rva_hex: NotRequired[str | None]
    image_base: NotRequired[int | None]
    image_base_hex: NotRequired[str | None]
    section: NotRequired[str | None]
    # 没有 address_hex —— 实现只产出 file_offset_hex / rva_hex / image_base_hex
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class ListSamplesResult(TypedDict):
    """`list_samples` —— 样本清单。"""

    root: NotRequired[str | None]
    samples: NotRequired[list[SampleItem] | None]
    samples_returned: NotRequired[int | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class AndroidDeviceInfoResult(TypedDict):
    """`android_device_info` —— 设备属性。"""

    serial: NotRequired[str | None]
    properties: NotRequired[dict[str, str] | None]
    root_available: NotRequired[bool | None]
    root_id: NotRequired[str | None]
    shell_id: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class AndroidListPackagesResult(TypedDict):
    """`android_list_packages` —— 设备上的包名。"""

    serial: NotRequired[str | None]
    query: NotRequired[str | None]
    packages: NotRequired[list[str] | None]
    packages_returned: NotRequired[int | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class KbRouterResult(TypedDict):
    """`kb_router` —— 知识库路由结果。"""

    query: NotRequired[str | None]
    boards_searched: NotRequired[list[str] | None]
    unavailable: NotRequired[dict[str, str] | None]
    by_board: NotRequired[dict[str, Any] | None]
    top: NotRequired[list[Any] | None]
    total: NotRequired[int | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class GhidraSummaryListResult(TypedDict):
    """`ghidra_summary_list` —— 已导出的 summary 清单。"""

    summaries: NotRequired[list[GhidraSummaryItem] | None]
    summaries_total: NotRequired[int | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class TriagePeResult(TypedDict):
    """`triage_pe` —— 组合初筛。

    路径在 `hashes.path` 里，顶层没有 `path` 键。各子项都是外部 CLI 的
    信封（`{tool, option, returncode, stdout, stderr}`），真正的数据在各自的
    `stdout` 下。
    """

    hashes: NotRequired[dict[str, Any] | None]
    die_scan: NotRequired[dict[str, Any] | None]
    die_entropy: NotRequired[dict[str, Any] | None]
    rizin_info: NotRequired[dict[str, Any] | None]
    sections: NotRequired[dict[str, Any] | None]
    imports: NotRequired[dict[str, Any] | None]
    strings: NotRequired[dict[str, Any] | None]
    markdown_path: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class ToolGraphResult(TypedDict):
    """`mcp_tool_graph` —— 工具接线图。"""

    tools: NotRequired[list[str] | None]
    edges: NotRequired[list[Any] | None]
    counts: NotRequired[dict[str, Any] | None]
    query: NotRequired[str | None]
    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]

