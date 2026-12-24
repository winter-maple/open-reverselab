"""把「参数校验失败」也纳入结构化错误。

**问题**：agent 最常犯的错是参数名写错（`file_path` 而不是 `path`）、类型传错、
漏必填。这类错误发生在 FastMCP 的 Pydantic 校验层，**根本走不到 `_safe_call`** ——
于是拿到的是这样一段：

    Error executing tool hash_file: 1 validation error for hash_fileArguments
    path
      Field required [type=missing, input_value={'file_path': '...'}, ...]

agent 得自己从 Pydantic 的报错格式里读出「参数名错了、应该是 path」。
恰恰是最需要修复建议的错误，反而没有。

**做法**：子类化 `ToolManager`，在校验失败时把 Pydantic 的报错转成与其他
错误一致的 `{error, error_detail}` 结构，并且**以正常响应返回**（不是
`isError=True`）—— 与 `_safe_call` 的错误路径保持一致。

为什么走 ToolManager 而不是包 wrapper：校验发生在 `Tool.run()` 内部，
在调用 wrapper 函数之前。只有覆盖 `call_tool` 才能在校验前介入。

不改 SDK 代码 —— 只替换 `FastMCP._tool_manager` 的实例。
"""

from __future__ import annotations

import re
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:  # mcp 只在 uv 项目环境里；测试走系统 Python，不能顶层 import
    pass

# 常见参数名误用的映射：agent 写的 → 工具实际要的。
# 只在报错信息里做提示，不做自动纠正 —— 静默改参数会让 agent 学不到正确名字。
_PARAM_ALIAS_HINTS: tuple[tuple[str, str], ...] = (
    ("file_path", "path"),
    ("filepath", "path"),
    ("filename", "path"),
    ("sample", "sample_path"),
    ("sample_name", "sample_path"),
    ("output", "output_path"),
    ("out_path", "output_path"),
    ("input_path", "path"),
    ("src", "source_path"),
    ("target_path", "sample_path"),
)


def _describe_validation_error(
    tool_name: str, raw_arguments: dict[str, Any], exc: BaseException
) -> dict[str, Any]:
    """把 Pydantic 的校验错误转成给 agent 的说明。"""
    message = str(exc)

    missing: list[str] = []
    wrong_type: list[str] = []
    # Pydantic v2 的报错是分行的，形如：
    #   path
    #     Field required [type=missing, ...]
    #   limit
    #     Input should be a valid integer [type=int_parsing, ...]
    lines = [line.strip() for line in message.splitlines()]
    for index, line in enumerate(lines):
        if index + 1 >= len(lines):
            break
        detail = lines[index + 1]
        if not line or line.startswith(("Error", "For further")) or re.match(r"^\d+\s+validation errors?\b", line):
            continue
        if "Field required" in detail or "type=missing" in detail:
            missing.append(line)
        elif "Input should be" in detail or "type=" in detail:
            wrong_type.append(line)

    # 参数名误用提示
    hints: list[str] = []
    provided = set(raw_arguments) if isinstance(raw_arguments, dict) else set()
    missing_set = set(missing)
    for wrong, right in _PARAM_ALIAS_HINTS:
        if wrong in provided and right in missing_set:
            hints.append(f"你传的是 {wrong!r}，这个工具要的是 {right!r}")
    if missing and not hints:
        # 没命中已知别名时，给一个「你传了哪些」的对照
        if provided:
            hints.append(
                f"你传了 {sorted(provided)}；检查参数名是否与工具声明一致"
            )

    parts = []
    if missing:
        parts.append(f"缺少必填参数: {', '.join(missing)}")
    if wrong_type:
        parts.append(f"参数类型不对: {', '.join(wrong_type)}")
    if not parts:
        parts.append("参数校验失败")

    remediation = "；".join(parts)
    if hints:
        remediation += "。" + "；".join(hints)
    remediation += "。用 tools/list 查该工具的 inputSchema 确认参数名与类型。"

    return {
        "category": "invalid_input",
        "message": message,
        "remediation": remediation,
        "missing_parameters": missing,
        "wrong_type_parameters": wrong_type,
    }


def _tool_manager_base() -> type:
    """延迟取父类 —— mcp 只在 uv 环境里可用。

    测试（系统 Python）导入本模块时不需要 mcp，只需要 `_is_validation_failure`
    与 `_describe_validation_error` 两个纯函数。
    """
    from mcp.server.fastmcp.tools.tool_manager import ToolManager

    return ToolManager


def make_structured_error_tool_manager() -> type:
    """构造覆盖了 call_tool 的 ToolManager 子类。

    工厂而非直接定义类，是为了让本模块在没装 mcp 的环境里也能导入。
    """
    base = _tool_manager_base()

    class StructuredErrorToolManager(base):  # type: ignore[misc, valid-type]
        """校验失败时返回结构化错误，而不是让 SDK 包成协议级异常。

        只覆盖 `call_tool` —— 其余行为完全交给父类。
        """

        async def call_tool(  # type: ignore[override]
            self,
            name: str,
            arguments: dict[str, Any],
            context: Any = None,
            convert_result: bool = False,
        ) -> Any:
            tool = self.get_tool(name)
            if tool is None:
                return {
                    "error": f"unknown tool: {name}",
                    "error_detail": {
                        "category": "invalid_input",
                        "message": f"unknown tool: {name}",
                        "remediation": "工具名不存在。用 tools/list 查可用工具名。",
                    },
                }

            try:
                return await tool.run(
                    arguments, context=context, convert_result=convert_result
                )
            except Exception as exc:
                # 只接管「参数校验失败」这一类 —— 其他异常（工具内部抛的）由
                # 工具自己的 _safe_call 处理，不该在这里被吞掉。
                if not _is_validation_failure(exc):
                    raise
                return {
                    "error": str(exc),
                    "error_detail": _describe_validation_error(name, arguments, exc),
                }

    return StructuredErrorToolManager


class _LazyToolManager:
    """占位：导入时不解析父类，首次实例化才构造真实子类。"""

    def __new__(cls) -> Any:  # pragma: no cover - 运行时路径
        return make_structured_error_tool_manager()()


def _is_validation_failure(exc: BaseException) -> bool:
    """判断是否是 Pydantic 参数校验失败。

    SDK 会把原始异常包成 `ToolError(f"Error executing tool {name}: {e}")`，
    所以要看消息特征，不能只看类型。
    """
    message = str(exc)
    if not re.search(r"\bvalidation errors? for\b", message):
        return False
    return any(
        marker in message
        for marker in ("Field required", "Input should be", "Extra inputs are not permitted", "[type=")
    )
