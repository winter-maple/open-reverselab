"""Shared KB index loading, signal matching, scoring, and search helpers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .boards import DEFAULT_KB_BOARD

ROOT_CATEGORY = "(root)"

SCORE_SIGNAL = 10
SCORE_ID = 5
SCORE_FILE = 3
SCORE_TOKEN_SIGNAL = 3
SCORE_TOKEN_ID = 2
SCORE_TOKEN_FILE = 1

MIN_QUERY_LEN = 2
MIN_REVERSE_SUBSTRING_LEN = 5

_WORD_RE = re.compile(r"[a-z0-9_]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.\-:\u4e00-\u9fff]+")
_KB_INDEX_CACHE: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}


def has_cjk(text: str) -> bool:
    return bool(_CJK_RE.search(text))


def is_valid_query(query_lower: str) -> bool:
    return len(query_lower) >= MIN_QUERY_LEN or (len(query_lower) == 1 and has_cjk(query_lower))


def cjk_subtokens(text: str) -> list[str]:
    out: list[str] = []
    for run in _CJK_RUN_RE.findall(text):
        if len(run) >= 4:
            for i in range(0, len(run) - 1, 2):
                out.append(run[i : i + 2])
            if len(run) % 2 == 1:
                out.append(run[-2:])
        elif len(run) == 3:
            out.extend([run[:2], run[1:]])
    return list(dict.fromkeys(out))


def signal_matches(query_lower: str, sig_lower: str) -> bool:
    """Bidirectional signal/query matching (positive containment + word-boundary reverse)."""
    if not sig_lower or not query_lower:
        return False
    if sig_lower in query_lower:
        return True
    if query_lower not in sig_lower:
        return False
    if len(query_lower) >= MIN_REVERSE_SUBSTRING_LEN or has_cjk(query_lower):
        return True
    return query_lower in _WORD_RE.findall(sig_lower)


def score_entry(query_lower: str, entry: dict[str, Any]) -> int:
    """Score a single KB index entry by id/signals/files, falling back to subtokens."""
    score = 0
    entry_id = entry.get("id", "")
    if isinstance(entry_id, str) and entry_id and query_lower in entry_id.lower():
        score += SCORE_ID
    for sig in entry.get("signals") or []:
        if not isinstance(sig, str) or not sig:
            continue
        if signal_matches(query_lower, sig.lower()):
            score += SCORE_SIGNAL
    for f in entry.get("files") or []:
        if isinstance(f, str) and f and query_lower in f.lower():
            score += SCORE_FILE

    if score == 0:
        tokens: list[str] = []
        if " " in query_lower:
            tokens = [t for t in _QUERY_TOKEN_RE.findall(query_lower) if is_valid_query(t)]
        elif has_cjk(query_lower) and len(query_lower) >= 3:
            tokens = cjk_subtokens(query_lower)
        if len(tokens) >= 2:
            for tok in dict.fromkeys(tokens):
                if isinstance(entry_id, str) and entry_id:
                    id_low = entry_id.lower()
                    if tok in _WORD_RE.findall(id_low) or (
                        len(tok) >= MIN_REVERSE_SUBSTRING_LEN and tok in id_low
                    ):
                        score += SCORE_TOKEN_ID
                if any(
                    isinstance(sig, str) and sig and signal_matches(tok, sig.lower())
                    for sig in (entry.get("signals") or [])
                ):
                    score += SCORE_TOKEN_SIGNAL
                if (len(tok) >= MIN_REVERSE_SUBSTRING_LEN or has_cjk(tok)) and any(
                    isinstance(f, str) and f and tok in f.lower()
                    for f in (entry.get("files") or [])
                ):
                    score += SCORE_TOKEN_FILE
    return score


def load_index_cached(index_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Load `kb-index.json` with `(mtime_ns, size)` caching; returns `(entries, error)`."""
    if not index_path.exists():
        return [], f"kb-index.json not found at {index_path}"
    try:
        st = index_path.stat()
        key = str(index_path)
        cached = _KB_INDEX_CACHE.get(key)
        if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2], ""
        with open(index_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"cannot read {index_path}: {exc}"

    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return [], f"malformed kb-index.json at {index_path}: 'entries' is not a list"
    _KB_INDEX_CACHE[key] = (st.st_mtime_ns, st.st_size, entries)
    return entries, ""


def search_entries(
    query: str,
    entries: list[dict[str, Any]],
    board: str = DEFAULT_KB_BOARD,
) -> list[dict[str, Any]]:
    """Score and sort `entries` by `(-score, -priority)`."""
    if not isinstance(query, str):
        return []
    query_lower = query.strip().lower()
    if not is_valid_query(query_lower):
        return []
    results: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        score = score_entry(query_lower, entry)
        if score > 0:
            results.append(
                {
                    "score": score,
                    "priority": entry.get("priority", 0) or 0,
                    "entry": entry,
                    "board": board,
                }
            )
    results.sort(key=lambda r: (-r["score"], -r["priority"]))
    return results


def search_board_dir(
    query: str,
    board: str,
    techniques_dir: Path,
) -> tuple[list[dict[str, Any]], str]:
    """Search a single KB board directory and project hits for MCP `kb_router`."""
    index_path = techniques_dir / "kb-index.json"
    entries, err = load_index_cached(index_path)
    if err:
        return [], err

    scored = search_entries(query, entries, board)
    projected: list[dict[str, Any]] = [
        {
            "board": board,
            "id": item["entry"]["id"],
            "priority": item["priority"],
            "score": item["score"],
            "status": item["entry"].get("status", ""),
            "signals": [s for s in (item["entry"].get("signals") or []) if isinstance(s, str)][:8],
            "files": [
                (techniques_dir / f).as_posix()
                for f in item["entry"].get("files") or []
                if isinstance(f, str)
            ],
        }
        for item in scored
    ]
    return projected, ""


def extract_mcp_mapping_tail(content: str, consumed: int) -> str:
    if consumed >= len(content):
        return ""
    m = re.search(r"(?m)^#{2,3}\s+.*MCP\s*工具映射.*$", content)
    if not m or m.start() < consumed:
        return ""
    return content[m.start() : m.start() + 4096].strip()
