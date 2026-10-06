from __future__ import annotations

from .config import linked_worktree_notice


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
