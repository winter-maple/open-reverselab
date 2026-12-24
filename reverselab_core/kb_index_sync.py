"""Shared KB index synchronization and frontmatter rebuild logic."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.frontmatter import parse_frontmatter

SKIP_NAMES: set[str] = {"readme.md", "attack-network.md"}

# Merging keywords pulls in tokens that are too generic to route on: a bare
# "hook" or "x64" matches half the library. The router scores by substring
# containment, so a short signal is a wildcard, not a signal.
MIN_SIGNAL_LEN = 4
STOPWORDS: set[str] = {
    "hook", "hooks", "x64", "x86", "x32", "jit", "api", "app", "bin", "dll",
    "exe", "so", "id", "url", "http", "https", "json", "xml", "key", "set",
    "get", "run", "test", "code", "file", "data", "byte", "bytes", "dump",
    "patch", "trace", "debug", "memory", "string", "strings",
}

# Core Chinese domain aliases so `AGENTS.md` canonical Chinese queries hit across boards.
EXTRA_BOARD_SIGNALS: dict[tuple[str, str], list[str]] = {
    ("apk-reverse", "packer"): ["加固", "壳", "脱壳", "混淆"],
    ("apk-reverse", "03-vmp-dex2c-detection"): ["加固", "壳", "虚拟化"],
    ("apk-reverse", "04-vmp-dump-trace-recovery"): ["脱壳", "壳"],
    ("apk-reverse", "05-vmp-anti-debug-bypass"): ["反调试"],
    ("apk-reverse", "network"): ["网络协议", "协议", "抓包"],
    ("pe-reverse", "crypto-unpack"): ["壳", "加壳", "脱壳", "加密"],
    ("pe-reverse", "dynamic-analysis"): ["反调试", "注入"],
    ("general", "crypto"): ["加密", "加密算法", "密码学", "解密"],
    ("general", "prng"): ["随机数", "伪随机"],
    ("general", "protocol"): ["协议", "协议格式", "网络协议"],
    ("general", "cheating"): ["游戏作弊", "外挂", "反作弊"],
    ("general", "04-anti-cheat-bypass"): ["反作弊", "反作弊绕过"],
    ("general", "06-anti-cheat-detection-mechanisms"): ["反作弊", "反作弊检测"],
    ("general", "firmware"): ["固件", "固件逆向"],
    ("general", "hardware"): ["硬件", "硬件安全"],
    ("general", "radio"): ["无线电", "射频"],
}


def parse_article_frontmatter(path: Path) -> dict[str, Any]:
    """Read and parse YAML frontmatter from a KB markdown article."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_frontmatter(text)


def _iter_str_list(raw: Any, *, allow_scalar: bool = False) -> list[str]:
    if isinstance(raw, list):
        return [value.strip() for value in raw if isinstance(value, str) and value.strip()]
    if allow_scalar and isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    return []


def _atomic_write_text(path: Path, content: str, *, newline: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8", newline=newline)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def collect_article_signals(path: Path) -> tuple[list[str], list[str]]:
    """Return ``(curated_signals, derived_keywords)`` from article frontmatter."""
    fm = parse_article_frontmatter(path)
    curated = _iter_str_list(fm.get("signals"), allow_scalar=True)
    keywords = _iter_str_list(fm.get("keywords"), allow_scalar=True)
    return curated, keywords


def extract_frontmatter_signals(md_path: Path) -> list[str]:
    """Return curated ``signals`` list from article frontmatter."""
    curated, _ = collect_article_signals(md_path)
    return curated


def normalize_signal(value: str) -> str:
    return " ".join(value.lower().split())


def has_cjk(value: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in value)


def is_routable(value: str) -> bool:
    key = normalize_signal(value)
    if not key:
        return False
    if has_cjk(key):
        return True
    if len(key) < MIN_SIGNAL_LEN:
        return False
    return key not in STOPWORDS


def merge_entry(entry: dict[str, Any], techniques_dir: Path, board: str) -> tuple[dict[str, Any], list[str]]:
    """Merge article frontmatter signals/keywords into an index entry and drop cross-board pointers."""
    del board
    kept_files: list[str] = []
    dropped: list[str] = []
    signals: list[str] = []
    seen: set[str] = set()
    raw_signals = entry.get("signals")
    for raw_sig in raw_signals if isinstance(raw_signals, list) else []:
        if not isinstance(raw_sig, str) or not raw_sig.strip():
            continue
        key = normalize_signal(raw_sig)
        if key not in seen:
            seen.add(key)
            signals.append(raw_sig.strip())

    raw_files = entry.get("files")
    for rel in raw_files if isinstance(raw_files, list) else []:
        if not isinstance(rel, str):
            continue
        if ".." in rel:
            dropped.append(rel)
            continue
        kept_files.append(rel)
        target = techniques_dir / rel
        if not target.is_file() or target.name.lower() in SKIP_NAMES:
            continue
        curated, keywords = collect_article_signals(target)
        for sig in curated:
            key = normalize_signal(sig)
            if key in seen:
                continue
            seen.add(key)
            signals.append(sig)
        for kw in keywords:
            if not is_routable(kw):
                continue
            key = normalize_signal(kw)
            if key in seen:
                continue
            seen.add(key)
            signals.append(kw)

    new_entry = dict(entry)
    new_entry["signals"] = signals
    new_entry["files"] = kept_files
    if not kept_files:
        new_entry["status"] = entry.get("status", "planned")
    return new_entry, dropped


def dump_kb_index(data: dict[str, Any]) -> str:
    """Serialize ``kb-index.json`` keeping short string lists on one line."""
    lines = ["{"]
    top = list(data.items())
    for i, (key, value) in enumerate(top):
        comma = "," if i < len(top) - 1 else ""
        if key == "entries" and isinstance(value, list):
            lines.append('  "entries": [')
            for j, entry in enumerate(value):
                entry_comma = "," if j < len(value) - 1 else ""
                lines.append("    {")
                fields = list(entry.items())
                for k, (field, fval) in enumerate(fields):
                    fcomma = "," if k < len(fields) - 1 else ""
                    if isinstance(fval, list) and all(isinstance(x, str) for x in fval):
                        inline = json.dumps(fval, ensure_ascii=False)
                        if len(inline) <= 300:
                            lines.append(f'      "{field}": {inline}{fcomma}')
                            continue
                    rendered = json.dumps(fval, ensure_ascii=False, indent=2)
                    rendered = "\n".join("      " + ln for ln in rendered.splitlines())
                    lines.append(f'      "{field}": {rendered.lstrip()}{fcomma}')
                lines.append("    }" + entry_comma)
            lines.append("  ]" + comma)
            continue
        lines.append(
            f'  {json.dumps(key, ensure_ascii=False)}: '
            f'{json.dumps(value, ensure_ascii=False)}{comma}'
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def mirror_bundled_kb_index(board: str, index_path: Path, root: Path, *, check: bool = False) -> bool:
    """Mirror ``kb-index.json`` into ``reverselab_core/_bundled_kb``.

    Returns ``True`` when the bundled mirror differs from ``index_path`` (and writes
    it when ``check`` is ``False``).
    """
    bundled_path = root / "reverselab_core" / "_bundled_kb" / board / "techniques" / "kb-index.json"
    source_norm = index_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    bundled_norm = bundled_path.read_text(encoding="utf-8").replace("\r\n", "\n") if bundled_path.is_file() else None
    if bundled_norm == source_norm:
        return False
    if not check:
        _atomic_write_text(bundled_path, source_norm, newline="\n")
    return True


def rebuild_board(board: str, *, root: Path, kb_root: Path | None = None, write: bool = False) -> dict[str, Any]:
    """Rebuild a board's ``kb-index.json`` from frontmatter signals and keywords."""
    resolved_kb_root = kb_root if kb_root is not None else root / "kb"
    techniques_dir = resolved_kb_root / board / "techniques"
    index_path = techniques_dir / "kb-index.json"
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"kb-index.json must be a JSON object: {index_path}")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError(f"kb-index.json 'entries' must be a list: {index_path}")

    entries = [e for e in raw_entries if isinstance(e, dict)]
    before_signals = sum(len(e.get("signals") or []) for e in entries if isinstance(e.get("signals"), list))
    dropped_total: list[str] = []
    removed_entries: list[str] = []
    empty_entries: list[str] = []

    new_entries = []
    for entry in entries:
        raw_entry_files = entry.get("files")
        had_files = isinstance(raw_entry_files, list) and bool(raw_entry_files)
        new_entry, dropped = merge_entry(entry, techniques_dir, board)
        dropped_total.extend(f"{entry.get('id')} -> {d}" for d in dropped)
        if not new_entry["files"]:
            if had_files:
                removed_entries.append(new_entry.get("id", "?"))
                continue
            empty_entries.append(new_entry.get("id", "?"))
        new_entries.append(new_entry)

    data["entries"] = new_entries
    after_signals = sum(len(e.get("signals") or []) for e in data["entries"])

    if write:
        _atomic_write_text(index_path, dump_kb_index(data))
        mirror_bundled_kb_index(board, index_path, root, check=False)

    return {
        "board": board,
        "entries": len(new_entries),
        "signals_before": before_signals,
        "signals_after": after_signals,
        "dropped_files": dropped_total,
        "removed_entries": removed_entries,
        "empty_entries": empty_entries,
    }


def sync_board(board: str, *, root: Path, check: bool = False) -> int:
    """Sync curated frontmatter signals and board aliases into ``kb-index.json`` and ``_bundled_kb``."""
    tech_dir = root / "kb" / board / "techniques"
    index_path = tech_dir / "kb-index.json"
    if not index_path.is_file():
        return 0
    raw = index_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"kb-index.json must be a JSON object: {index_path}")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError(f"kb-index.json 'entries' must be a list: {index_path}")
    added_total = 0

    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        raw_signals = entry.get("signals")
        existing_raw = list(raw_signals) if isinstance(raw_signals, list) else []
        existing: list[str] = []
        lower_seen: set[str] = set()
        for s in existing_raw:
            if not isinstance(s, str):
                continue
            norm = s.strip()
            if norm and norm.lower() not in lower_seen:
                existing.append(norm)
                lower_seen.add(norm.lower())
            elif norm:
                added_total += 1  # flag duplicate case-variant signals in --check too

        candidates: list[str] = list(EXTRA_BOARD_SIGNALS.get((board, str(entry.get("id", ""))), []))
        raw_files = entry.get("files")
        for rel in raw_files if isinstance(raw_files, list) else []:
            if not isinstance(rel, str):
                continue
            md_path = tech_dir / rel
            if md_path.is_file():
                candidates.extend(extract_frontmatter_signals(md_path))

        for cand in candidates:
            norm = cand.strip()
            if norm and norm.lower() not in lower_seen:
                existing.append(norm)
                lower_seen.add(norm.lower())
                added_total += 1
        entry["signals"] = existing

    if added_total and not check:
        _atomic_write_text(index_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")

    if mirror_bundled_kb_index(board, index_path, root, check=check):
        added_total += 1
    return added_total
