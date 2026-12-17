#!/usr/bin/env python3
"""Rebuild kb-index.json signals from article frontmatter.

The index and the articles drifted: kb_router only reads kb-index.json, so any
signal that lives only in an article's frontmatter is unreachable. This script
merges each entry's referenced articles' `signals` and `keywords` into the
entry, drops cross-board references that duplicate another board's own entries,
and writes the index back with stable formatting.

Usage:
    python scripts/misc/rebuild_kb_index.py --dry-run
    python scripts/misc/rebuild_kb_index.py --write
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARDS  # noqa: E402

KB_ROOT = ROOT / "kb"
BOARDS = KB_BOARDS

SKIP_NAMES = {"readme.md", "attack-network.md"}

# Merging keywords pulls in tokens that are too generic to route on: a bare
# "hook" or "x64" matches half the library. The router scores by substring
# containment, so a short signal is a wildcard, not a signal.
MIN_SIGNAL_LEN = 4
STOPWORDS = {
    "hook", "hooks", "x64", "x86", "x32", "jit", "api", "app", "bin", "dll",
    "exe", "so", "id", "url", "http", "https", "json", "xml", "key", "set",
    "get", "run", "test", "code", "file", "data", "byte", "bytes", "dump",
    "patch", "trace", "debug", "memory", "string", "strings",
}



def frontmatter(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    stripped = text.lstrip()
    if not stripped.startswith("---"):
        return {}
    end = stripped.find("---", 3)
    if end == -1:
        return {}
    try:
        data = yaml.safe_load(stripped[3:end])
    except yaml.YAMLError:
        return {}
    return data if isinstance(data, dict) else {}


def collect_signals(path: Path) -> tuple[list[str], list[str]]:
    """Return (curated_signals, derived_keywords) from article frontmatter."""
    fm = frontmatter(path)
    curated: list[str] = []
    keywords: list[str] = []
    for value in fm.get("signals") or []:
        if isinstance(value, str) and value.strip():
            curated.append(value.strip())
    for value in fm.get("keywords") or []:
        if isinstance(value, str) and value.strip():
            keywords.append(value.strip())
    return curated, keywords


def normalize(value: str) -> str:
    return " ".join(value.lower().split())


def _has_cjk(value: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in value)


def is_routable(value: str) -> bool:
    key = normalize(value)
    if not key:
        return False
    if _has_cjk(key):
        return True
    if len(key) < MIN_SIGNAL_LEN:
        return False
    return key not in STOPWORDS


def merge_entry(entry: dict, techniques_dir: Path, board: str) -> tuple[dict, list[str]]:
    """Return (new_entry, dropped_files)."""
    del board
    kept_files: list[str] = []
    dropped: list[str] = []
    signals: list[str] = []
    seen: set[str] = set()
    for raw_sig in entry.get("signals") or []:
        if not isinstance(raw_sig, str) or not raw_sig.strip():
            continue
        key = normalize(raw_sig)
        if key not in seen:
            seen.add(key)
            signals.append(raw_sig.strip())

    for rel in entry.get("files") or []:
        if not isinstance(rel, str):
            continue
        if ".." in rel:
            # Cross-board reference: the target board's own index already
            # carries an entry for this article, and kb_read_file refuses a
            # path that resolves outside the board root.
            dropped.append(rel)
            continue
        kept_files.append(rel)
        target = techniques_dir / rel
        if not target.is_file() or target.name.lower() in SKIP_NAMES:
            continue
        curated, keywords = collect_signals(target)
        for sig in curated:
            key = normalize(sig)
            if key in seen:
                continue
            seen.add(key)
            signals.append(sig)
        for kw in keywords:
            if not is_routable(kw):
                continue
            key = normalize(kw)
            if key in seen:
                continue
            seen.add(key)
            signals.append(kw)

    new_entry = dict(entry)
    new_entry["signals"] = signals
    new_entry["files"] = kept_files
    if not kept_files:
        # Distinguish "this topic is planned but unwritten" from "this entry
        # used to point at another board". The router surfaces the flag so an
        # agent does not read a zero-file hit as a routing bug.
        new_entry["status"] = entry.get("status", "planned")
    return new_entry, dropped


def _dump_index(data: dict) -> str:
    """Serialize keeping short string lists on one line.

    The indexes were hand-formatted with mixed styles; plain json.dumps(indent=2)
    reflows every array and turns a one-signal addition into a 1600-line diff.
    Lists that fit the original ~200 column budget stay inline.
    """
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
        lines.append(f'  {json.dumps(key, ensure_ascii=False)}: '
                     f'{json.dumps(value, ensure_ascii=False)}{comma}')
    lines.append("}")
    return "\n".join(lines) + "\n"


def rebuild(board: str, write: bool) -> dict:
    techniques_dir = KB_ROOT / board / "techniques"
    index_path = techniques_dir / "kb-index.json"
    data = json.loads(index_path.read_text(encoding="utf-8"))

    before_signals = sum(len(e.get("signals") or []) for e in data["entries"])
    dropped_total: list[str] = []
    removed_entries: list[str] = []
    empty_entries: list[str] = []

    new_entries = []
    for entry in data["entries"]:
        had_files = bool(entry.get("files"))
        new_entry, dropped = merge_entry(entry, techniques_dir, board)
        dropped_total.extend(f"{entry.get('id')} -> {d}" for d in dropped)
        if not new_entry["files"]:
            if had_files:
                # Every file was a cross-board pointer. The owning board's
                # index has its own entry, so keeping this one would only
                # produce a hit the reader cannot open.
                removed_entries.append(new_entry.get("id", "?"))
                continue
            empty_entries.append(new_entry.get("id", "?"))
        new_entries.append(new_entry)

    data["entries"] = new_entries
    after_signals = sum(len(e.get("signals") or []) for e in data["entries"])

    if write:
        index_path.write_text(_dump_index(data), encoding="utf-8")

    return {
        "board": board,
        "entries": len(new_entries),
        "signals_before": before_signals,
        "signals_after": after_signals,
        "dropped_files": dropped_total,
        "removed_entries": removed_entries,
        "empty_entries": empty_entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()

    for board in BOARDS:
        report = rebuild(board, write=args.write)
        print(
            f"{board}: entries={report['entries']} "
            f"signals {report['signals_before']} -> {report['signals_after']}"
        )
        for item in report["dropped_files"]:
            print(f"    dropped cross-board file: {item}")
        for item in report["removed_entries"]:
            print(f"    removed entry (all files were cross-board): {item}")
        for item in report["empty_entries"]:
            print(f"    marked planned (no article yet): {item}")

    if args.dry_run:
        print("\n(dry run — nothing written)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
