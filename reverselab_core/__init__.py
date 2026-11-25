"""Zero-dependency shared kernel for ReverseLab CLI scripts and MCP server."""

from __future__ import annotations

from .boards import (
    BOARD_ALIASES,
    KB_BOARD_META,
    KB_BOARDS,
    WORKSPACE_BOARDS,
    kb_board_dirs,
    resolve_kb_board,
)

__all__ = [
    "BOARD_ALIASES",
    "KB_BOARDS",
    "KB_BOARD_META",
    "WORKSPACE_BOARDS",
    "kb_board_dirs",
    "resolve_kb_board",
]
