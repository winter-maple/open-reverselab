"""KB index/search adapter over `reverselab_core` for `reverselab_mcp`."""

from __future__ import annotations

import sys
from pathlib import Path

from .errors import ToolError

try:
    from reverselab_core.boards import (
        BOARD_ALIASES,
        kb_board_dirs as build_kb_roots,
        resolve_kb_board,
    )
    from reverselab_core.kb_search import (
        MIN_QUERY_LEN,
        MIN_REVERSE_SUBSTRING_LEN,
        ROOT_CATEGORY,
        SCORE_FILE,
        SCORE_ID,
        SCORE_SIGNAL,
        SCORE_TOKEN_FILE,
        SCORE_TOKEN_ID,
        SCORE_TOKEN_SIGNAL,
        cjk_subtokens,
        extract_mcp_mapping_tail,
        has_cjk,
        is_valid_query,
        load_index_cached as load_kb_entries_cached,
        load_index_meta_cached as load_kb_meta_cached,
        score_entry as score_kb_entry,
        search_board_dir as search_kb_board,
        signal_matches,
    )
except ImportError:  # pragma: no cover - fallback when executed outside editable uv env
    _repo_root = str(Path(__file__).resolve().parents[5])
    if _repo_root not in sys.path:
        sys.path.append(_repo_root)
    from reverselab_core.boards import (  # noqa: F401
        BOARD_ALIASES,
        kb_board_dirs as build_kb_roots,
        resolve_kb_board,
    )
    from reverselab_core.kb_search import (  # noqa: F401
        MIN_QUERY_LEN,
        MIN_REVERSE_SUBSTRING_LEN,
        ROOT_CATEGORY,
        SCORE_FILE,
        SCORE_ID,
        SCORE_SIGNAL,
        SCORE_TOKEN_FILE,
        SCORE_TOKEN_ID,
        SCORE_TOKEN_SIGNAL,
        cjk_subtokens,
        extract_mcp_mapping_tail,
        has_cjk,
        is_valid_query,
        load_index_cached as load_kb_entries_cached,
        load_index_meta_cached as load_kb_meta_cached,
        score_entry as score_kb_entry,
        search_board_dir as search_kb_board,
        signal_matches,
    )


def resolve_board(board: str, kb_roots: dict[str, Path]) -> str:
    """Map a caller-supplied board name onto a KB root, or raise ToolError."""
    try:
        return resolve_kb_board(board, kb_roots)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def resolve_boards(board_spec: str, kb_roots: dict[str, Path]) -> list[str]:
    """Parse empty string (all boards) or comma-separated board names/aliases."""
    raw = (board_spec or "").strip()
    if not raw:
        return list(kb_roots.keys())
    parts = [item.strip() for item in raw.split(",") if item.strip()]
    if not parts:
        raise ToolError(
            f"no valid board specified in {board_spec!r}; expected one of {', '.join(kb_roots)}"
        )
    resolved: list[str] = []
    for item in parts:
        canonical = resolve_board(item, kb_roots)
        if canonical not in resolved:
            resolved.append(canonical)
    return resolved
