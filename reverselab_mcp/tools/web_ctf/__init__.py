"""Web CTF tools for ReverseLabToolsMCP (monkeypatch-safe facade)."""

from __future__ import annotations

import os
import urllib.error  # noqa: F401 - compatibility re-export for tests
import urllib.request  # noqa: F401 - compatibility re-export for tests

from ...config import ALLOWED_ROOTS, REVERSE_ROOT, SCRIPTS_DIR
from ...kb_index import (  # noqa: F401 - compatibility re-exports for tests
    BOARD_ALIASES,
    MIN_QUERY_LEN,
    MIN_REVERSE_SUBSTRING_LEN,
    ROOT_CATEGORY,
    SCORE_FILE,
    SCORE_ID,
    SCORE_SIGNAL,
    SCORE_TOKEN_FILE,
    SCORE_TOKEN_ID,
    SCORE_TOKEN_SIGNAL,
    build_kb_roots,
    cjk_subtokens as _cjk_subtokens,
    extract_mcp_mapping_tail as _extract_mcp_mapping_tail,
    has_cjk as _has_cjk,
    is_valid_query as _is_valid_query,
    load_kb_entries_cached as _load_kb_entries_cached,
    load_kb_meta_cached as _load_kb_meta_cached,
    resolve_board,
    resolve_boards,
    score_kb_entry as _score_kb_entry,
    search_kb_board,
    signal_matches as _signal_matches,
)
from ...paths import ensure_under, ensure_under as _paths_ensure_under
from ...runner import launch as _runner_launch, run as _runner_run

# ── KB & CTF directory constants ──
KB_ROOTS = build_kb_roots(REVERSE_ROOT)
KB_INDEX = KB_ROOTS["ctf-website"] / "kb-index.json"
TECHNIQUES_DIR = KB_ROOTS["ctf-website"]
CTF_AUTOPILOT = SCRIPTS_DIR / "ctf-website" / "ctf_autopilot.py"
CTF_TOOLS_DIR = REVERSE_ROOT / "tools" / "ctf-website"
CTF_EXPORTS_DIR = REVERSE_ROOT / "exports" / "ctf-website"
BIN_DIR = REVERSE_ROOT / "tools" / "bin"
BURP_DIR = CTF_TOOLS_DIR / "burp"

from ._burp import _find_burp_jars, _validate_burp_extra_args, burp_launch, burp_status  # noqa: E402
from ._ctf import (  # noqa: E402
    _CTF_TOOL_MAP,
    _display_path,
    _install_cmd,
    _posix_sh_exe,
    _reject_cmd_metachars,
    _resolve_manifest_file,
    _run_ctf_tool_argv,
    _safe_case_name,
    _split_args,
    _tool_command,
    _wrapper_candidates,
    ctf_autopilot_round,
    ctf_new_challenge,
    ctf_save_request,
    ctf_tool_status,
    run_ctf_tool,
    run_sqlmap_request,
)
from ._http import _SafeRedirectHandler, http_probe  # noqa: E402
from ._kb import _resolve_board, _search_kb, kb_catalog, kb_read_file, kb_router  # noqa: E402

__all__ = [
    "ALLOWED_ROOTS",
    "BIN_DIR",
    "BOARD_ALIASES",
    "BURP_DIR",
    "CTF_AUTOPILOT",
    "CTF_EXPORTS_DIR",
    "CTF_TOOLS_DIR",
    "KB_INDEX",
    "KB_ROOTS",
    "MIN_QUERY_LEN",
    "MIN_REVERSE_SUBSTRING_LEN",
    "REVERSE_ROOT",
    "ROOT_CATEGORY",
    "SCORE_FILE",
    "SCORE_ID",
    "SCORE_SIGNAL",
    "SCORE_TOKEN_FILE",
    "SCORE_TOKEN_ID",
    "SCORE_TOKEN_SIGNAL",
    "SCRIPTS_DIR",
    "TECHNIQUES_DIR",
    "_CTF_TOOL_MAP",
    "_SafeRedirectHandler",
    "_cjk_subtokens",
    "_display_path",
    "_extract_mcp_mapping_tail",
    "_find_burp_jars",
    "_has_cjk",
    "_install_cmd",
    "_is_valid_query",
    "_load_kb_entries_cached",
    "_load_kb_meta_cached",
    "_paths_ensure_under",
    "_posix_sh_exe",
    "_reject_cmd_metachars",
    "_resolve_board",
    "_resolve_manifest_file",
    "_run_ctf_tool_argv",
    "_runner_launch",
    "_runner_run",
    "_safe_case_name",
    "_score_kb_entry",
    "_search_kb",
    "_signal_matches",
    "_split_args",
    "_tool_command",
    "_validate_burp_extra_args",
    "_wrapper_candidates",
    "build_kb_roots",
    "burp_launch",
    "burp_status",
    "ctf_autopilot_round",
    "ctf_new_challenge",
    "ctf_save_request",
    "ctf_tool_status",
    "ensure_under",
    "http_probe",
    "kb_catalog",
    "kb_read_file",
    "kb_router",
    "os",
    "resolve_board",
    "resolve_boards",
    "run_ctf_tool",
    "run_sqlmap_request",
    "search_kb_board",
    "urllib",
]
