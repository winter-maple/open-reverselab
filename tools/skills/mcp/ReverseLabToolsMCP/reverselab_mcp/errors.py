from __future__ import annotations

from typing import Any

from .config import linked_worktree_notice
from .error_projection import project as _project_error


class ToolError(RuntimeError):
    """Expected tool error returned to MCP clients as a structured error field."""


_WORKTREE_NOTICE = linked_worktree_notice()


def describe_error(exc: BaseException) -> str:
    """把异常转成返回给 MCP 客户端的 error 文本。

    linked worktree 里路径白名单会静默指向空目录，只对「缺文件 / 越界」两类错误补提示：
    否则调用方看到的是 not found，容易把「worktree 里没有样本」读成「样本不存在」。
    """
    message = str(exc)
    if _WORKTREE_NOTICE and isinstance(exc, (ToolError, FileNotFoundError)):
        return f"{message} | {_WORKTREE_NOTICE}"
    return message


def error_response(exc: BaseException) -> dict[str, Any]:
    """构造错误响应体：字符串 error（兼容）+ 结构化 error_detail（给 agent）。

    `error` 保持字符串是因为现有实现把它当字符串用（android_mumu 的作业状态
    回传、python_re_tools 的探测结果），测试也在断言子串包含。`error_detail`
    是并列字段，agent 读它拿分类与修复建议。

    只对预期错误（ToolError 及其子类）给完整分类 —— 未预期的异常（AssertionError
    等）标成 internal_error，避免把缺陷伪装成可重试的输入问题。
    """
    message = describe_error(exc)
    response: dict[str, Any] = {"error": message}
    if isinstance(exc, (ToolError, FileNotFoundError, IsADirectoryError, NotADirectoryError, ValueError, OSError, PermissionError)):
        response["error_detail"] = _project_error(exc, message)
    else:
        response["error_detail"] = {
            "category": "internal_error",
            "message": message,
            "remediation": "未预期的内部错误。这是缺陷，请记录触发参数。",
        }
    return response
