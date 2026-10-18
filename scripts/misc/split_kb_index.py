#!/usr/bin/env python3
"""Split coarse kb-index entries into one entry per article.

A coarse entry like ctf-website/dos lists 13 files, so a signal hit returns
"read these 13 articles" instead of "read this one". The per-article signals
are already in the frontmatter; this script lifts them into first-class
entries.

Usage:
    python scripts/misc/split_kb_index.py --dry-run
    python scripts/misc/split_kb_index.py --write
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
KB_ROOT = ROOT / "kb"

# entry_id -> board. Only entries whose files live in a single category and
# that carry several articles are split; single-article entries stay as-is.
SPLIT_TARGETS = {
    "ctf-website": ["jwt", "payment", "signature", "dos", "paywall-bypass", "database-attacks"],
    "apk-reverse": ["native", "packer"],
    "pe-reverse": ["static-analysis", "dynamic-analysis", "license-keygen"],
    "general": ["cheating"],
}

SKIP_NAMES = {"readme.md", "attack-network.md"}

# Signals too generic to identify a single article. Same rationale as
# rebuild_kb_index: the router matches by substring, so these pull in the
# whole category.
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


def normalize(value: str) -> str:
    return " ".join(value.lower().split())


def is_routable(value: str) -> bool:
    key = normalize(value)
    return len(key) >= MIN_SIGNAL_LEN and key not in STOPWORDS


def article_signals(path: Path) -> list[str]:
    fm = frontmatter(path)
    out: list[str] = []
    seen: set[str] = set()
    for field in ("signals", "keywords"):
        for value in fm.get(field) or []:
            if not isinstance(value, str) or not is_routable(value):
                continue
            key = normalize(value)
            if key in seen:
                continue
            seen.add(key)
            out.append(value.strip())
    return out


def split_entry(
    entry: dict, techniques_dir: Path, used_ids: set[str], claimed_files: set[str]
) -> list[dict]:
    """Return the per-article entries replacing `entry`.

    `used_ids` is board-scoped: ids must stay unique across the whole index,
    not just within one entry. `claimed_files` holds paths already owned by
    another (non-split) entry — re-listing them here would produce two entries
    for one article.
    """
    entry_id = entry.get("id", "")
    priority = entry.get("priority", 0)
    pieces: list[dict] = []

    for rel in entry.get("files") or []:
        if not isinstance(rel, str):
            continue
        if rel.endswith("README.md") or Path(rel).name.lower() in SKIP_NAMES:
            continue
        if rel in claimed_files:
            continue
        path = techniques_dir / rel
        if not path.is_file():
            continue
        stem = path.stem
        # The first article in the category is its entry point, so it keeps the
        # original entry id. Without this, a query for `jwt` or `dos` stops
        # hitting the topic entry and instead ranks whichever article happens
        # to repeat the word most.
        category = rel.split("/")[0] if "/" in rel else ""
        is_entry_point = not pieces and entry_id not in used_ids
        if is_entry_point:
            new_id = entry_id
        else:
            new_id = stem
            if new_id in used_ids:
                new_id = f"{category}-{stem}" if category else f"{entry_id}-{stem}"
                while new_id in used_ids:
                    new_id += "-x"
        used_ids.add(new_id)
        pieces.append(
            {
                "id": new_id,
                "signals": article_signals(path),
                "files": [rel],
                "priority": priority,
            }
        )
    return pieces


def process_board(board: str, write: bool) -> dict:
    techniques_dir = KB_ROOT / board / "techniques"
    index_path = techniques_dir / "kb-index.json"
    data = json.loads(index_path.read_text(encoding="utf-8"))

    targets = set(SPLIT_TARGETS.get(board, []))
    new_entries: list[dict] = []
    reports: list[dict] = []
    used_ids: set[str] = {
        e.get("id", "") for e in data["entries"] if e.get("id") not in targets
    }
    claimed_files: set[str] = {
        rel
        for e in data["entries"]
        if e.get("id") not in targets
        for rel in e.get("files") or []
        if isinstance(rel, str)
    }

    for entry in data["entries"]:
        entry_id = entry.get("id", "")
        if entry_id not in targets:
            new_entries.append(entry)
            continue
        pieces = split_entry(entry, techniques_dir, used_ids, claimed_files)
        if not pieces:
            # Every article is already owned by a standalone entry. Keeping the
            # coarse entry would only duplicate those paths in the index.
            reports.append({"entry": entry_id, "pieces": 0, "kept": False, "dropped": True})
            continue
        if len(pieces) < 2:
            # A single remaining article: keep the original id and its entry
            # shape rather than creating a near-duplicate.
            entry = dict(entry)
            entry["files"] = [pieces[0]["files"][0]]
            entry["signals"] = pieces[0]["signals"]
            used_ids.add(entry_id)
            new_entries.append(entry)
            reports.append({"entry": entry_id, "pieces": 1, "kept": True})
            continue
        new_entries.extend(pieces)
        reports.append({"entry": entry_id, "pieces": len(pieces), "kept": False})

    data["entries"] = new_entries
    if write:
        from rebuild_kb_index import _dump_index  # noqa: E402

        index_path.write_text(_dump_index(data), encoding="utf-8")

    return {"board": board, "reports": reports, "entries": len(new_entries)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()

    if args.write:
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent))

    for board in SPLIT_TARGETS:
        result = process_board(board, write=args.write)
        print(f"{board}: {result['entries']} entries")
        for r in result["reports"]:
            if r.get("dropped"):
                print(f"    dropped {r['entry']} (articles already have entries)")
            elif r["kept"]:
                print(f"    kept {r['entry']} (single article)")
            else:
                print(f"    split {r['entry']} -> {r['pieces']} entries")

    if args.dry_run:
        print("\n(dry run — nothing written)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
