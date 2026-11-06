"""MCP 工具注册的唯一入口 —— 注册与实现并源。

2026-10-24 重构（P1-4）：此前每个工具在 reverse_lab_tools_mcp.py 里有一个
手写转发 wrapper —— 签名、docstring、返回类型在 wrapper 与实现模块各维护
一份，115 个工具全靠人肉同步；wrapper 忘改时广告出去的 schema 与实现
静默漂移。现在 `@_tool()` 直接挂在实现函数上：

  - 广告契约（签名 / docstring / 返回 TypedDict）只写在实现处
  - 装饰时只做纯记录（本模块不 import mcp SDK，测试走系统 Python 也能
    import 各 tools 模块）；`build_mcp()` 实例化 FastMCP 时统一包
    `_safe_call`（错误投影 + 响应裁剪 + 审计），`functools.wraps` 把实现
    签名带给 FastMCP —— 与 input_guard 同一套延迟导入模式
  - 装饰器返回原函数 —— 模块级名字仍是裸实现，模块内互调（recipe 调
    android_install_apk 等）不经过错误投影，异常语义与重构前一致

入口脚本 reverse_lab_tools_mcp.py 只负责 import 各工具模块（触发记录）、
`build_mcp()` 实例化、CLI 自检参数与 mcp.run()。

AST 扫描器（效应表、输出 schema、接线图、审计覆盖）统一用
`effects.tool_name_from_ast()` 解析本装饰器，并经
`effects.registered_tool_defs()` 扫描 tools 包拿全量清单 —— 不再解析入口
脚本。
"""

from __future__ import annotations

import functools
import os
import sys
from typing import Any, Callable, NamedTuple

from .artifact_edges import edges_from, edges_to
from .audit import append_audit
from .config import SERVER_NAME
from .effects import annotations_for
from .errors import error_response
from .input_guard import make_structured_error_tool_manager
from .utils import clip_response


def _active_profile() -> str:
    env_profile = os.environ.get("REVERSELAB_MCP_PROFILE", "").strip().lower()
    if env_profile:
        return env_profile
    for i, arg in enumerate(sys.argv):
        if arg == "--profile" and i + 1 < len(sys.argv):
            return sys.argv[i + 1].strip().lower()
        if arg.startswith("--profile="):
            return arg.split("=", 1)[1].strip().lower()
    return "all"


_ACTIVE_PROFILE = _active_profile()


def _is_tool_in_profile(tool_name: str, profile: str) -> bool:
    if profile in {"", "all", "full"}:
        return True

    is_common = not (
        tool_name.startswith("android_")
        or tool_name.startswith("ctf_")
        or tool_name.startswith("run_ctf")
        or tool_name.startswith("run_sqlmap")
        or tool_name.startswith("http_probe")
        or tool_name.startswith("burp_")
        or any(
            tool_name.startswith(p)
            for p in [
                "ghidra_",
                "rizin_",
                "triage_",
                "die_",
                "search_pattern",
                "patch_bytes",
                "patch_pattern",
                "patch_pe",
                "pe_",
                "make_x64dbg",
                "make_procmon",
                "make_pe",
                "procmon_",
                "make_yara",
                "make_sigma",
                "sample_",
                "extract_iocs",
                "refine_ioc",
                "extract_frida",
                "postprocess_frida",
                "solve_crypto",
                "carve_payloads",
                "make_crypto",
            ]
        )
    )

    if profile in {"minimal", "core"}:
        return is_common

    if profile in {"android", "apk", "apk-reverse"}:
        return is_common or tool_name.startswith("android_") or "android" in tool_name

    if profile in {"pe", "pe-reverse", "windows"}:
        return is_common or any(
            tool_name.startswith(p)
            for p in [
                "ghidra_",
                "rizin_",
                "triage_",
                "die_",
                "search_pattern",
                "patch_bytes",
                "patch_pattern",
                "patch_pe",
                "pe_",
                "make_x64dbg",
                "make_procmon",
                "make_pe",
                "procmon_",
                "make_yara",
                "make_sigma",
                "sample_",
                "extract_iocs",
                "refine_ioc",
                "extract_frida",
                "postprocess_frida",
                "solve_crypto",
                "carve_payloads",
                "make_crypto",
            ]
        )

    if profile in {"ctf", "web", "ctf-website"}:
        return (
            is_common
            or tool_name.startswith("ctf_")
            or tool_name.startswith("run_ctf")
            or tool_name.startswith("run_sqlmap")
            or tool_name.startswith("http_probe")
            or tool_name.startswith("burp_")
        )

    return True


def tool_meta(name: str) -> dict[str, Any]:
    """该工具的接线图；没有上下游时返回空 dict（不塞空对象进 meta）。"""
    upstream = edges_to(name)
    downstream = edges_from(name)
    edges: dict[str, Any] = {}
    if upstream:
        edges["consumes"] = [
            {"key": e.to_param, "from": e.from_tool, "produces": e.from_key}
            for e in upstream
        ]
    if downstream:
        edges["produces"] = [
            {
                "key": e.from_key,
                "to": e.to_tool,
                "param": e.to_param,
                # 有格式约束的产物把标识带上；无约束的省略，省字节
                **({"format": e.format} if e.format else {}),
            }
            for e in downstream
        ]
    return {"x-artifact-edges": edges} if edges else {}


# 工具注册的唯一入口：注解从 effects.EFFECTS 按函数名机械派生，不手写。
# 缺条目的工具在这里 KeyError，服务起不来 —— 这是刻意的，注解是宿主 agent
# 判断「能不能自动批」的唯一依据，缺失比报错更危险。
#
# meta 里带 `x-artifact-edges`：这个工具产出的哪个键可以喂给谁。路径链本身
# 是通的（producer 返回路径，consumer 接受路径），但两边描述都不提对方，
# agent 只能靠字段名猜。接线图放进 meta 后随 tools/list 一起送到客户端。


class _Registration(NamedTuple):
    """一条待落账的注册：build_mcp() 据此构造 FastMCP 工具。"""

    tool_name: str
    func: Callable[..., Any]
    audit: bool


# 装饰时只记录；FastMCP 实例化在 build_mcp()（延迟到 server 入口）。
_ALL_TOOL_NAMES: list[str] = []
_REGISTRATIONS: list[_Registration] = []


def _tool(
    name: str = "",
    audit: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """在实现函数上注册一个 MCP 工具；名字省略时用函数名。

    显式名字用于「公开工具名与 Python 函数名不一致」的场景 —— 工具名是公开
    API 契约，函数名是实现细节，重命名任一侧不该要求同步改另一侧。

    audit=True 用于「会落盘产物」的工具（ghidra / unpack / ioc / yara /
    sigma / notes / workflow …）。破坏性操作（样本增删、patch）各自在实现里
    写审计，覆盖的是"动了什么"；这里覆盖的是"生成了什么"——两类都需要
    可追溯。

    装饰器返回**原函数**：FastMCP 拿到的是 `_safe_call` 包装（错误投影 +
    响应裁剪 + 审计），模块级名字保持裸实现，模块内互调不经错误投影。

    效应表、输出 schema、接线图、审计覆盖的 AST 扫描器统一用
    `effects.tool_name_from_ast()` 解析装饰器，所以两边名字不一致时各扫描器
    不会各解析各的。
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = name or func.__name__
        if not tool_name.startswith("_"):
            _ALL_TOOL_NAMES.append(tool_name)
        if not _is_tool_in_profile(tool_name, _ACTIVE_PROFILE):
            return func
        _REGISTRATIONS.append(_Registration(tool_name, func, audit))
        return func

    return decorate


def profile_summary() -> dict[str, Any]:
    """汇总各 profile 包含的工具数与明细，供 --list-profiles 与配置脚本消费。"""
    from .config import PACKAGE_ROOT
    from .effects import registered_tool_defs

    all_tools = (
        list(dict.fromkeys(_ALL_TOOL_NAMES))
        if len(_ALL_TOOL_NAMES) >= 100
        else [t for t, _m, _f, _n in registered_tool_defs(PACKAGE_ROOT / "reverselab_mcp" / "tools")]
    )
    profiles = ("core", "pe", "android", "ctf", "all")
    total = len(all_tools)
    summary: dict[str, Any] = {
        "active_profile": _ACTIVE_PROFILE,
        "active_tool_count": len(_REGISTRATIONS) or len([t for t in all_tools if _is_tool_in_profile(t, _ACTIVE_PROFILE)]),
        "total_tool_count": total,
        "profiles": {},
    }
    for p in profiles:
        matched = [t for t in all_tools if _is_tool_in_profile(t, p)]
        summary["profiles"][p] = {
            "tool_count": len(matched),
            "reduction_pct": round((1 - len(matched) / max(1, total)) * 100, 1),
            "tools": matched,
        }
    return summary

def _safe_wrapper(reg: _Registration) -> Callable[..., Any]:
    """把裸实现包成注册进 FastMCP 的函数：_safe_call 语义 + 实现的签名契约。"""

    @functools.wraps(reg.func)
    def safe(*args: Any, **kwargs: Any) -> Any:
        return _safe_call(reg.func, *args, audit=reg.audit, **kwargs)

    return safe


_mcp_instance: Any = None


def build_mcp() -> Any:
    """实例化 FastMCP 并落账全部注册项；server 入口调用一次，之后返回缓存。

    mcp SDK 只装在项目 uv 环境里，导入延迟到这里 —— 与 effects.annotations_for
    / input_guard 的工厂模式同一套约定：测试走系统 Python 时 import 本模块
    不需要 SDK，只有真正起 server 才需要。

    参数校验失败也走结构化错误（见 reverselab_mcp/input_guard.py）：校验
    发生在 Tool.run() 内部、工具函数之前，只有覆盖 ToolManager 能拦到。
    """
    global _mcp_instance
    if _mcp_instance is not None:
        return _mcp_instance

    from mcp.server.fastmcp import FastMCP

    server = FastMCP(SERVER_NAME)
    server._tool_manager = make_structured_error_tool_manager()()
    for reg in _REGISTRATIONS:
        server.tool(
            name=reg.tool_name,
            annotations=annotations_for(reg.tool_name),
            meta=tool_meta(reg.tool_name) or None,
        )(_safe_wrapper(reg))
    _mcp_instance = server
    return server


# linked worktree 里白名单会静默指向空目录：把提示挂到「缺文件 / 越界」类错误上，
# 否则调用方只看到 not found，容易把「worktree 没有样本」当成「样本不存在」。
# 响应统一在这里做尺寸上限：过大响应会让服务端阻塞在 stdio 管道写操作上。
def _safe_call(
    func: Callable[..., dict[str, Any]],
    *args: Any,
    audit: bool = False,
    **kwargs: Any,
) -> Any:
    """调用实现函数并把异常投影成结构化错误。

    返回 `Any` 而非 `dict[str, Any]`：成功路径返回实现自己的结构（可能是
    声明了 outputSchema 的 TypedDict），失败路径返回错误信封，两者不是同一
    类型。返回类型契约由各工具函数的 `-> XxxResult` 声明承担，据此生成
    outputSchema 校验；这里若标 `dict[str, Any]`，每个声明了 TypedDict
    返回类型的工具都会报 bad-return。
    """
    try:
        result = func(*args, **kwargs)
    except Exception as exc:
        response = clip_response(error_response(exc))
        if audit:
            _audit_tool_call(func, args, kwargs, response, status="error")
        return response
    response = clip_response(result)
    if audit:
        _audit_tool_call(func, args, kwargs, response, status="ok")
    return response


def _audit_tool_call(
    func: Callable[..., dict[str, Any]],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    response: dict[str, Any],
    status: str,
) -> None:
    """Record a file-producing tool call. Never raises — an audit failure must
    not turn a successful analysis into a tool error."""
    try:
        # 只记路径类字段，不记整个响应：响应可能含样本内容或大段反编译输出。
        artifacts = {
            key: value
            for key, value in response.items()
            if (key.endswith("_path") or key in {"path", "output_path", "report_path", "note_path", "manifest_path"})
            and isinstance(value, str)
        }
        append_audit(
            {
                "action": func.__name__,
                "module": func.__module__.rsplit(".", 1)[-1],
                "status": status,
                "artifacts": artifacts,
                "error": response.get("error", "") if status == "error" else "",
            }
        )
    except Exception:
        pass
