"""Zero-dependency shared kernel for ReverseLab CLI scripts and MCP server."""

from __future__ import annotations

from .apk_inspect import inspect_apk
from .boards import (
    BOARD_ALIASES,
    KB_BOARD_META,
    KB_BOARDS,
    WORKSPACE_BOARDS,
    bundled_kb_board_dirs,
    kb_board_dirs,
    resolve_kb_board,
    resolve_kb_board_dirs,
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
from .firmware_inspect import inspect_firmware_image
from .go_inspect import inspect_go_binary
from .http_safety import (
    ALLOWED_HTTP_SCHEMES,
    NoRedirectHandler,
    SafeRedirectHandler,
    validate_http_url,
)
from .macho_inspect import inspect_macho
from .manifest import (
    allowed_manifest_roots,
    load_manifest,
    resolve_manifest_path,
    save_manifest,
)
from .pe_inspect import inspect_pe, inspect_pe_bytes
from .plugins import (
    ADAPTER_ENTRYPOINT_GROUP,
    MCP_TOOL_ENTRYPOINT_GROUP,
    PLUGIN_API_VERSION,
    AdapterPlugin,
    detect_adapter_for_file,
    discover_adapter_plugins,
    discover_mcp_tool_plugins,
    get_builtin_adapters,
    inspect_with_adapter,
)
from .python_bundle_inspect import inspect_python_bundle
from .re_loop import RE_LOOP_SCHEMA, run_autonomous_re_loop
from .rust_inspect import inspect_rust_binary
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
from .workspace import (
    WorkspacePaths,
    discover_workspace_root,
    has_workspace_markers,
    is_linked_worktree,
)

__all__ = [
    "ADAPTER_ENTRYPOINT_GROUP",
    "ALLOWED_HTTP_SCHEMES",
    "AdapterPlugin",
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
    "MCP_TOOL_ENTRYPOINT_GROUP",
    "NoRedirectHandler",
    "PLUGIN_API_VERSION",
    "RE_LOOP_SCHEMA",
    "SafeRedirectHandler",
    "UNKNOWN_STATUSES",
    "WORKSPACE_BOARDS",
    "WorkspacePaths",
    "allowed_manifest_roots",
    "attach_evidence",
    "bundled_kb_board_dirs",
    "collect_evidence_ids",
    "detect_adapter_for_file",
    "diff_static_summaries",
    "discover_adapter_plugins",
    "discover_mcp_tool_plugins",
    "discover_workspace_root",
    "ensure_case_ledger",
    "get_builtin_adapters",
    "has_workspace_markers",
    "inspect_apk",
    "inspect_electron_app",
    "inspect_elf",
    "inspect_firmware_image",
    "inspect_go_binary",
    "inspect_macho",
    "inspect_pe",
    "inspect_pe_bytes",
    "inspect_python_bundle",
    "inspect_rust_binary",
    "inspect_with_adapter",
    "is_junction",
    "is_link_or_junction",
    "is_linked_worktree",
    "is_reparse_point",
    "is_windows_batch",
    "kb_board_dirs",
    "load_manifest",
    "normalize_case_slug",
    "reject_cmd_metachars",
    "render_case_report",
    "render_gdb_breakpoint_script",
    "resolve_kb_board",
    "resolve_kb_board_dirs",
    "resolve_manifest_path",
    "run_autonomous_re_loop",
    "safe_exists",
    "safe_is_dir",
    "safe_is_file",
    "save_manifest",
    "summarize_case_ledger",
    "upsert_claim",
    "validate_http_url",
]
