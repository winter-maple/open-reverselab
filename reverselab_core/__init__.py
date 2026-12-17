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
from .electron_inspect import AsarArchive, ElectronScanner, inspect_electron_app
from .go_inspect import inspect_go_binary
from .http_safety import (
    ALLOWED_HTTP_SCHEMES,
    NoRedirectHandler,
    SafeRedirectHandler,
    validate_http_url,
)
from .manifest import (
    allowed_manifest_roots,
    load_manifest,
    resolve_manifest_path,
    save_manifest,
)
from .shell_safety import CMD_METACHARS, is_windows_batch, reject_cmd_metachars
from .winlinks import (
    is_junction,
    is_link_or_junction,
    is_reparse_point,
    safe_exists,
    safe_is_dir,
    safe_is_file,
)

__all__ = [
    "ALLOWED_HTTP_SCHEMES",
    "AsarArchive",
    "BOARD_ALIASES",
    "CMD_METACHARS",
    "ElectronScanner",
    "KB_BOARD_META",
    "KB_BOARDS",
    "NoRedirectHandler",
    "SafeRedirectHandler",
    "WORKSPACE_BOARDS",
    "allowed_manifest_roots",
    "inspect_electron_app",
    "inspect_go_binary",
    "is_junction",
    "is_link_or_junction",
    "is_reparse_point",
    "is_windows_batch",
    "kb_board_dirs",
    "load_manifest",
    "reject_cmd_metachars",
    "resolve_kb_board",
    "resolve_manifest_path",
    "safe_exists",
    "safe_is_dir",
    "safe_is_file",
    "save_manifest",
    "validate_http_url",
]
