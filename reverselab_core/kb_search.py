"""Shared KB index loading, signal matching, scoring, and search helpers."""

from __future__ import annotations

import copy
import json
import math
import re
import threading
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
_ASCII_WORD_ONLY_RE = re.compile(r"^[a-z0-9_]+$")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.\-:\u4e00-\u9fff]+")
_MIXED_SEGMENT_RE = re.compile(r"[a-z0-9_.\-:]+|[\u4e00-\u9fff]+")
_KB_INDEX_CACHE_LOCK = threading.Lock()
_KB_INDEX_CACHE: dict[str, tuple[int, int, str, list[dict[str, Any]]]] = {}


def has_cjk(text: str) -> bool:
    return bool(_CJK_RE.search(text))


def is_valid_query(query_lower: str) -> bool:
    return len(query_lower) >= MIN_QUERY_LEN or (len(query_lower) == 1 and has_cjk(query_lower))


def cjk_subtokens(text: str) -> list[str]:
    """Emit sliding step-1 overlapping CJK bigrams so odd-offset terms (e.g. 过反调试 -> 反调) are never dropped."""
    out: list[str] = []
    for run in _CJK_RUN_RE.findall(text):
        if len(run) >= 3:
            for i in range(len(run) - 1):
                out.append(run[i : i + 2])
    return list(dict.fromkeys(out))


_SEP_NORMALIZE_RE = re.compile(r"[-/]+")
_MAX_QUERY_CHARS = 512


def _query_fallback_tokens(query_lower: str) -> list[str]:
    """Extract fallback subtokens for multi-word, hyphen/slash-delimited, CJK compound, and mixed ASCII+CJK queries."""
    tokens: list[str] = []
    if " " in query_lower or "/" in query_lower or "-" in query_lower:
        raw_parts = list(
            dict.fromkeys(
                [
                    *_QUERY_TOKEN_RE.findall(query_lower),
                    *_QUERY_TOKEN_RE.findall(_SEP_NORMALIZE_RE.sub(" ", query_lower)),
                ]
            )
        )
    else:
        raw_parts = [query_lower]
    for part in raw_parts:
        segments = _MIXED_SEGMENT_RE.findall(part)
        if len(segments) >= 2:
            for seg in segments:
                if is_valid_query(seg):
                    tokens.append(seg)
                if has_cjk(seg) and len(seg) >= 3:
                    tokens.extend(cjk_subtokens(seg))
        else:
            if is_valid_query(part) and len(raw_parts) >= 2:
                tokens.append(part)
            if has_cjk(part) and len(part) >= 3:
                tokens.extend(cjk_subtokens(part))
    return list(dict.fromkeys(tokens))


def signal_matches(query_lower: str, sig_lower: str) -> bool:
    """Bidirectional signal/query matching with word-boundary guards for short ASCII tokens."""
    if not sig_lower or not query_lower:
        return False
    query_variants = (query_lower,)
    if "-" in query_lower or "/" in query_lower:
        spaced = _SEP_NORMALIZE_RE.sub(" ", query_lower)
        if spaced != query_lower:
            query_variants = (query_lower, spaced)

    for q_var in query_variants:
        if sig_lower in q_var:
            # Guard short pure-ASCII word signals ("pp", "iv", "ip", "ai", "ws", "h2", "go")
            # against mid-word substring false hits ("apple" -> "pp", "javascript" -> "ip").
            if len(sig_lower) < MIN_REVERSE_SUBSTRING_LEN and _ASCII_WORD_ONLY_RE.fullmatch(sig_lower):
                if sig_lower in _WORD_RE.findall(q_var):
                    return True
                continue
            return True
    if query_lower not in sig_lower:
        return False
    if len(query_lower) >= MIN_REVERSE_SUBSTRING_LEN or has_cjk(query_lower):
        return True
    return query_lower in _WORD_RE.findall(sig_lower)


def score_entry(query_lower: str, entry: dict[str, Any]) -> int:
    """Score a single KB index entry by id/signals/files plus distinct multi-token matches."""
    score = 0
    entry_id = entry.get("id", "")
    id_low = entry_id.lower() if isinstance(entry_id, str) else ""
    if id_low and query_lower in id_low:
        score += SCORE_ID

    seen_signals: set[str] = set()
    unique_signals: list[str] = []
    raw_signals = entry.get("signals")
    for sig in raw_signals if isinstance(raw_signals, list) else ():
        if not isinstance(sig, str):
            continue
        sig_low = sig.strip().lower()
        if sig_low and sig_low not in seen_signals:
            seen_signals.add(sig_low)
            unique_signals.append(sig_low)

    matched_signals: set[str] = set()
    for sig_low in unique_signals:
        if signal_matches(query_lower, sig_low):
            score += SCORE_SIGNAL
            matched_signals.add(sig_low)

    raw_files = entry.get("files")
    files_low = [
        f.lower()
        for f in (raw_files if isinstance(raw_files, list) else ())
        if isinstance(f, str) and f
    ]
    for f_low in files_low:
        if query_lower in f_low:
            score += SCORE_FILE

    tokens = _query_fallback_tokens(query_lower)
    if len(tokens) >= 2:
        id_words = _WORD_RE.findall(id_low) if id_low else []
        for tok in tokens:
            if tok == query_lower:
                continue
            if id_low and (
                tok in id_words
                or (len(tok) >= MIN_REVERSE_SUBSTRING_LEN and tok in id_low)
            ):
                score += SCORE_TOKEN_ID
            if any(
                sig_low not in matched_signals and signal_matches(tok, sig_low)
                for sig_low in unique_signals
            ):
                score += SCORE_TOKEN_SIGNAL
            if (len(tok) >= MIN_REVERSE_SUBSTRING_LEN or has_cjk(tok)) and any(
                tok in f_low for f_low in files_low
            ):
                score += SCORE_TOKEN_FILE
    return score


def load_index_meta_cached(index_path: Path) -> tuple[str, list[dict[str, Any]], str]:
    """Load `kb-index.json` with `(mtime_ns, size)` caching; returns `(version, entries, error)`."""
    if not index_path.exists():
        return "", [], f"kb-index.json not found at {index_path}"
    try:
        st = index_path.stat()
        key = str(index_path)
        with _KB_INDEX_CACHE_LOCK:
            cached = _KB_INDEX_CACHE.get(key)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                return cached[2], copy.deepcopy(cached[3]), ""
        with open(index_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return "", [], f"cannot read {index_path}: {exc}"

    if not isinstance(data, dict):
        return "", [], f"malformed kb-index.json at {index_path}: root is not an object"
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return "", [], f"malformed kb-index.json at {index_path}: 'entries' is not a list"
    version = str(data.get("version", ""))
    with _KB_INDEX_CACHE_LOCK:
        _KB_INDEX_CACHE[key] = (st.st_mtime_ns, st.st_size, version, copy.deepcopy(entries))
    return version, copy.deepcopy(entries), ""


def load_index_cached(index_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Load `kb-index.json` with `(mtime_ns, size)` caching; returns `(entries, error)`."""
    _version, entries, error = load_index_meta_cached(index_path)
    return entries, error


def search_entries(
    query: str,
    entries: list[dict[str, Any]],
    board: str = DEFAULT_KB_BOARD,
) -> list[dict[str, Any]]:
    """Score and sort `entries` by `(-score, -priority)`."""
    if not isinstance(query, str):
        return []
    query_lower = query.strip()[:_MAX_QUERY_CHARS].lower()
    if not is_valid_query(query_lower):
        return []
    results: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        score = score_entry(query_lower, entry)
        if score > 0:
            raw_prio = entry.get("priority", 0)
            prio = (
                raw_prio
                if isinstance(raw_prio, (int, float))
                and not isinstance(raw_prio, bool)
                and math.isfinite(raw_prio)
                else 0
            )
            results.append(
                {
                    "score": score,
                    "priority": prio,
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
    is_bundled = "_bundled_kb" in techniques_dir.parts
    projected: list[dict[str, Any]] = [
        {
            "board": board,
            "id": str(item["entry"].get("id", "")),
            "priority": item["priority"],
            "score": item["score"],
            "status": item["entry"].get("status", ""),
            "signals": [
                s
                for s in (
                    item["entry"].get("signals")
                    if isinstance(item["entry"].get("signals"), list)
                    else ()
                )
                if isinstance(s, str)
            ][:8],
            "files": [
                (
                    f"kb/{board}/techniques/{f.lstrip('/')}"
                    if is_bundled and not (techniques_dir / f).is_file()
                    else (techniques_dir / f).as_posix()
                )
                for f in (
                    item["entry"].get("files")
                    if isinstance(item["entry"].get("files"), list)
                    else ()
                )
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
