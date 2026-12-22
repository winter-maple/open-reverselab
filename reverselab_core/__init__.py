"""Zero-dependency shared kernel for ReverseLab CLI scripts and MCP server."""

from __future__ import annotations

from .apk_inspect import inspect_apk
from .boards import (
    BOARD_ALIASES,
    KB_BOARD_META,
    KB_BOARDS,
    WORKSPACE_BOARDS,
    kb_board_dirs,
    resolve_kb_board,
)
from .case_ledger import (
    CLAIM_ACTIONS,
    CLAIM_KINDS,
    EVIDENCE_SOURCES,
    HYPOTHESIS_STATUSES,
    UNKNOWN_STATUSES,
    attach_evidence,
    collect_evidence_ids,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from .electron_inspect import AsarArchive, ElectronScanner, inspect_electron_app
from .elf_inspect import inspect_elf, render_gdb_breakpoint_script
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
from .python_bundle_inspect import inspect_python_bundle
from .shell_safety import CMD_METACHARS, is_windows_batch, reject_cmd_metachars
from .summary_diff import diff_static_summaries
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
    "CLAIM_ACTIONS",
    "CLAIM_KINDS",
    "CMD_METACHARS",
    "EVIDENCE_SOURCES",
    "ElectronScanner",
    "HYPOTHESIS_STATUSES",
    "KB_BOARD_META",
    "KB_BOARDS",
    "NoRedirectHandler",
    "SafeRedirectHandler",
    "UNKNOWN_STATUSES",
    "WORKSPACE_BOARDS",
    "allowed_manifest_roots",
    "attach_evidence",
    "collect_evidence_ids",
    "diff_static_summaries",
    "ensure_case_ledger",
    "inspect_apk",
    "inspect_electron_app",
    "inspect_elf",
    "inspect_go_binary",
    "inspect_python_bundle",
    "is_junction",
    "is_link_or_junction",
    "is_reparse_point",
    "is_windows_batch",
    "kb_board_dirs",
    "load_manifest",
    "normalize_case_slug",
    "reject_cmd_metachars",
    "render_case_report",
    "render_gdb_breakpoint_script",
    "resolve_kb_board",
    "resolve_manifest_path",
    "safe_exists",
    "safe_is_dir",
    "safe_is_file",
    "save_manifest",
    "summarize_case_ledger",
    "upsert_claim",
    "validate_http_url",
]
