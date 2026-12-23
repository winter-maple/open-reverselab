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
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARDS  # noqa: E402
from reverselab_core.kb_index_sync import (  # noqa: E402, F401
    MIN_SIGNAL_LEN,
    SKIP_NAMES,
    STOPWORDS,
    collect_article_signals as collect_signals,
    dump_kb_index as _dump_index,
    has_cjk as _has_cjk,
    is_routable,
    merge_entry,
    normalize_signal as normalize,
    parse_article_frontmatter as frontmatter,
    rebuild_board as _core_rebuild_board,
)

KB_ROOT = ROOT / "kb"
BOARDS = KB_BOARDS


def rebuild(board: str, write: bool) -> dict:
    return _core_rebuild_board(board, root=ROOT, kb_root=KB_ROOT, write=write)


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
