"""Packaged entrypoint for the `reverse_lab_tools` MCP server.

Lives inside the `reverselab_mcp` package so zero-clone wheel installs
(`uvx --from 'open-reverselab[mcp]' open-reverselab mcp`) can register all
built-in tools and launch the FastMCP server without needing a repo checkout.
"""

from __future__ import annotations

import argparse
import json
import sys

from .cli_smoke import dispatch_smoke_args, register_smoke_args
from .config import SERVER_NAME, linked_worktree_notice
from .registry import build_mcp, profile_summary

# 自动发现并 import 各工具模块：模块级 @_tool() 装饰器在 import 时完成注册。
# 广告契约（签名/docstring/返回类型）与实现在同一处，见 reverselab_mcp/registry.py。
from .tools import load_all_tools

load_all_tools()


def __getattr__(name: str):
    if name == "mcp":
        return build_mcp()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="ReverseLab local tools MCP server")
    parser.add_argument(
        "--profile",
        default=None,
        help="tool profile to register (all, core, ctf, ops, pe, general, android, pe-full, android-full); overrides env/local profile file",
    )
    parser.add_argument("--list-profiles", action="store_true", help="print tool counts and lists per profile as JSON and exit")
    parser.add_argument(
        "--enable-plugins",
        action="store_true",
        help="load opt-in third-party reverselab.mcp_tools entry-point plugins (or set REVERSELAB_ENABLE_PLUGINS=1)",
    )
    register_smoke_args(parser)
    args = parser.parse_args(argv)

    if args.list_profiles:
        print(json.dumps(profile_summary(profile=args.profile), ensure_ascii=False, indent=2))
        raise SystemExit(0)

    smoke_code = dispatch_smoke_args(args)
    if smoke_code is not None:
        raise SystemExit(smoke_code)

    notice = linked_worktree_notice()
    if notice:
        print(f"[{SERVER_NAME}] WARNING: {notice}", file=sys.stderr, flush=True)

    # 延迟实例化：--help / --list-profiles / smoke 子命令不需要初始化 FastMCP。
    build_mcp(profile=args.profile, enable_plugins=True if args.enable_plugins else None).run()
