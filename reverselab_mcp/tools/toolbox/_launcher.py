"""Allowlisted GUI/CLI toolbox inspection and launcher MCP tools."""

from __future__ import annotations

import sys
from typing import Any

from ...errors import ToolError
from ...paths import resolve_file
from ...registry import _tool
from ...effects import READ_ONLY
from ...profiles import OPS_ONLY
from ...runner import launch, run
from ._specs import _check_supported, _get_toolbox, _split_extra_args, _supported_on_current_platform, _validate_launch_extra_args


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


@_tool(effects=READ_ONLY, profiles=OPS_ONLY)
def toolbox_list() -> dict[str, Any]:
    """列出 ReverseLab allowlist 工具箱：DiE、Rizin/Cutter、Ghidra、PE-bear、Procmon、x64dbg。"""
    tools: list[dict[str, Any]] = []
    for spec in sorted(_get_toolbox().values(), key=lambda item: (item.category, item.tool_id)):
        tools.append(
            {
                "tool_id": spec.tool_id,
                "path": str(spec.path),
                "exists": _pkg().safe_exists(spec.path),
                "supported": _supported_on_current_platform(spec),
                "platforms": list(spec.platforms),
                "category": spec.category,
                "kind": spec.kind,
                "launchable": spec.launchable,
                "supports_target": spec.supports_target,
                "has_version_probe": bool(spec.version_args),
                "notes": spec.notes,
            }
        )
    return {
        "tool_count": len(tools),
        "available_count": sum(1 for item in tools if item["exists"]),
        "tools": tools,
    }


@_tool(effects={'launches_process': True, 'idempotent': True}, profiles=OPS_ONLY)
def toolbox_version(tool_id: str, timeout: int = 30) -> dict[str, Any]:
    """对 allowlist 中支持安全版本探测的 CLI 工具执行版本查询。"""
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    spec = _pkg()._spec(tool_id)
    _check_supported(spec)
    _pkg().check_tool(spec.path, spec.tool_id)
    if not spec.version_args:
        raise ToolError(f"tool has no safe version probe: {spec.tool_id}")
    code, stdout, stderr = run([str(spec.path), *spec.version_args], timeout=max(1, timeout))
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "args": list(spec.version_args),
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
    }


@_tool(
    effects={'launches_process': True, 'executes_foreign_code': True, 'idempotent': False},
    profiles=OPS_ONLY,
)
def toolbox_launch(tool_id: str, target_path: str = "", extra_args: str = "", visible: bool = True) -> dict[str, Any]:
    """启动 allowlist 中的 GUI/交互工具，可选打开目标文件；不提供任意 shell。

在**当前用户的桌面会话**里拉起外部程序（x64dbg / PE-bear / Ghidra / Cutter / Procmon 等），
可选把 target_path 作为参数传给它。visible=False 可无窗口启动。工具必须在 allowlist 里 ——
不接受任意命令，这是刻意的（对比 run_ctf_tool 的 args 透传）。
启动的进程不受本 MCP 管理，不会在会话结束时自动关闭。"""
    spec = _pkg()._spec(tool_id)
    _check_supported(spec)
    _pkg().check_tool(spec.path, spec.tool_id)
    if not spec.launchable:
        raise ToolError(f"tool is not configured for interactive launch: {spec.tool_id}")

    extra_list = _split_extra_args(extra_args)
    _validate_launch_extra_args(spec, extra_list)
    args = [str(spec.path), *extra_list]
    target = ""
    if target_path:
        if not spec.supports_target:
            raise ToolError(f"tool does not support target_path launch: {spec.tool_id}")
        target = str(resolve_file(target_path))
        args.append(target)

    pid = launch(args, visible=visible, cwd=spec.path.parent)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "target_path": target,
        "args": args,
        "pid": pid,
        "visible": visible,
    }

