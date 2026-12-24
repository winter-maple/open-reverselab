"""Multi-board knowledge base routing, reader, and catalog MCP tools."""

from __future__ import annotations

import sys
from typing import Any

from ...errors import ToolError
from ...kb_index import (
    MIN_QUERY_LEN,
    ROOT_CATEGORY,
    extract_mcp_mapping_tail as _extract_mcp_mapping_tail,
    is_valid_query as _is_valid_query,
    load_kb_meta_cached as _load_kb_meta_cached,
    resolve_board,
    resolve_boards,
    search_kb_board,
)
from ...registry import _tool
from ...effects import READ_ONLY
from ...profiles import COMMON
from ...schemas import KbRouterResult
from ._ctf import _display_path


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


def _resolve_board(board: str) -> str:
    """Map a caller-supplied board name onto a KB root, or raise ToolError."""
    return resolve_board(board, _pkg().KB_ROOTS)



def _search_kb(query: str, board: str) -> tuple[list[dict], str]:
    """Search a single KB board's index."""
    return search_kb_board(query, board, _pkg().KB_ROOTS[board])


@_tool(effects=READ_ONLY, profiles=COMMON)
def kb_router(query: str, board: str = "") -> KbRouterResult:
    """按攻击信号搜索知识库（支持单板块、逗号分隔多板块或全板块），返回匹配的技术文件和路径。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows（支持逗号多选与别名），不传则全部搜索。"""
    boards = resolve_boards(board, _pkg().KB_ROOTS)
    query_norm = query.strip().lower() if isinstance(query, str) else ""
    if not _is_valid_query(query_norm):
        return {
            "query": query,
            "boards_searched": boards,
            "unavailable": {},
            "total": 0,
            "by_board": {},
            "top": [],
            "error": (
                f"query too short or empty: {query!r}; provide at least "
                f"{MIN_QUERY_LEN} ASCII characters or 1 CJK character"
            ),
        }

    all_results: list[dict] = []
    unavailable: dict[str, str] = {}
    for b in boards:
        if b in _pkg().KB_ROOTS:
            results, reason = _search_kb(query, b)
            if reason:
                unavailable[b] = reason
            all_results.extend(results)

    # Sort across boards by (score, priority)
    all_results.sort(key=lambda r: (-r["score"], -r["priority"]))

    # Group by board for clarity
    by_board = {}
    for r in all_results[:15]:
        by_board.setdefault(r["board"], []).append(r)

    return {
        "query": query,
        "boards_searched": boards,
        "unavailable": unavailable,
        "total": len(all_results),
        "by_board": by_board,
        "top": all_results[:10],
    }


@_tool(effects=READ_ONLY, profiles=COMMON)
def kb_read_file(
    technique_path: str,
    board: str = "",
    offset: int = 0,
    max_chars: int = 16384,
) -> dict[str, Any]:
    """读取知识库技术文件内容（支持 offset/max_chars 分段续读，截断时自动附带文末 MCP 工具映射表）。自动检测板块或通过 board 参数指定；也支持读取板块根下 README.md / checklists/ / payloads/。"""
    if isinstance(offset, bool) or isinstance(max_chars, bool):
        raise ToolError("offset and max_chars must be integers")
    if "\x00" in technique_path:
        raise ToolError("technique_path must not contain NUL bytes")
    norm = technique_path.replace("\\", "/").strip()
    board_level_rel = ""
    if norm.startswith("kb/"):
        parts = norm.split("/")
        if len(parts) >= 4 and parts[2] == "techniques":
            detected_board = _resolve_board(parts[1])
            if detected_board:
                board = board or detected_board
                technique_path = "/".join(parts[3:])
        elif len(parts) >= 3:
            detected_board = _resolve_board(parts[1])
            if detected_board:
                board = board or detected_board
                board_level_rel = "/".join(parts[2:])
                technique_path = board_level_rel
        else:
            technique_path = "/".join(parts[1:])

    resolved_board = _resolve_board(board)
    # Auto-detect board from path if not specified. ensure_under raises
    # ToolError (a RuntimeError), not ValueError — catching the wrong type here
    # used to abort on the first board and made auto-detection dead code.
    if not resolved_board:
        for b, root in _pkg().KB_ROOTS.items():
            candidate = (root / technique_path).resolve()
            try:
                _pkg().ensure_under(candidate, [root], "technique path")
            except ToolError:
                continue
            if candidate.is_file():
                resolved_board = b
                break

    if not resolved_board:
        return {
            "error": f"Cannot resolve board for '{technique_path}'. "
            f"Specify board: {', '.join(_pkg().KB_ROOTS.keys())}"
        }

    board = resolved_board
    if board_level_rel:
        # Caller explicitly passed `kb/<board>/<path>` (not under `techniques/`),
        # e.g. `kb/ctf-website/README.md` or `kb/ctf-website/checklists/attack-matrix.md`.
        board_root = (_pkg().REVERSE_ROOT / "kb" / board).resolve()
        resolved = (board_root / board_level_rel).resolve()
        _pkg().ensure_under(resolved, [board_root], "kb path")
    else:
        resolved = (_pkg().KB_ROOTS[board] / technique_path).resolve()
        _pkg().ensure_under(resolved, [_pkg().KB_ROOTS[board]], "technique path")

    if not resolved.exists():
        return {"error": f"file not found: {resolved}"}
    if not resolved.is_file():
        return {"error": f"not a file: {resolved}"}

    content = resolved.read_text(encoding="utf-8", errors="replace")
    total = len(content)
    start = max(0, offset)
    limit = max(1, min(max_chars, 65536))
    window = content[start : start + limit]
    consumed = start + len(window)
    truncated = consumed < total
    out: dict[str, Any] = {
        "board": board,
        "path": _display_path(resolved),
        "size": total,
        "lines": content.count("\n"),
        "offset": start,
        "returned_chars": len(window),
        "content": window,
        "truncated": truncated,
        "next_offset": consumed if truncated else None,
    }
    if truncated:
        mcp_tail = _extract_mcp_mapping_tail(content, consumed)
        if mcp_tail:
            out["mcp_mapping_section"] = mcp_tail
    return out


@_tool(effects=READ_ONLY, profiles=COMMON)
def kb_catalog(board: str = "") -> dict[str, Any]:
    """列出知识库所有板块、分类、条目数和文件数。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows（支持逗号多选与别名），不传则列出全部板块。"""
    boards = resolve_boards(board, _pkg().KB_ROOTS)
    all_catalogs: dict[str, Any] = {}

    for b in boards:
        if b not in _pkg().KB_ROOTS:
            continue
        index_path = _pkg().KB_ROOTS[b] / "kb-index.json"
        version, entries, err = _load_kb_meta_cached(index_path)
        if err:
            all_catalogs[b] = {"error": err}
            continue

        categories: dict[str, dict[str, Any]] = {}
        planned: list[str] = []
        article_files: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            entry_id = str(entry.get("id") or "")
            raw_files = entry.get("files")
            files = [f for f in raw_files if isinstance(f, str)] if isinstance(raw_files, list) else []
            if not files:
                # A planned entry (topic registered, article not written yet)
                # has no path to derive a category from. Listing it under a
                # fake category would be worse than naming the gap.
                planned.append(entry_id)
                continue
            for f_path in files:
                # Top-level articles (windows board) have no category
                # directory; `split("/")[0]` would yield the filename itself.
                # attack-network.md is a navigation map, not a technique article.
                if "/" not in f_path and f_path == "attack-network.md":
                    continue
                article_files.add(f_path)
                cat = f_path.split("/")[0] if "/" in f_path else ROOT_CATEGORY
                categories.setdefault(cat, {"files": set(), "entry_ids": []})
                categories[cat]["files"].add(f_path)
                if entry_id not in categories[cat]["entry_ids"]:
                    categories[cat]["entry_ids"].append(entry_id)

        all_catalogs[b] = {
            "version": version,
            "techniques_dir": _display_path(_pkg().KB_ROOTS[b]),
            "has_attack_network": (_pkg().KB_ROOTS[b] / "attack-network.md").is_file(),
            "total_entries": len(entries),
            "total_files": len(article_files),
            "planned_entries": planned,
            "categories": {
                cat: {
                    "entry_count": len(info["entry_ids"]),
                    "file_count": len(info["files"]),
                    "entries": info["entry_ids"],
                }
                for cat, info in sorted(categories.items())
            },
        }

    return {"boards": all_catalogs}

