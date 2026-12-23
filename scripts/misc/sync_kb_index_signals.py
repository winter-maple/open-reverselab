#!/usr/bin/env python3
"""Synchronize YAML frontmatter `signals` from KB markdown files into `kb-index.json`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARDS  # noqa: E402
from reverselab_core.kb_index_sync import (  # noqa: E402, F401
    EXTRA_BOARD_SIGNALS,
    extract_frontmatter_signals as _extract_frontmatter_signals,
    sync_board as _core_sync_board,
)
from reverselab_core.stdio import configure_utf8_stdio as _configure_stdio  # noqa: E402

BOARDS = KB_BOARDS


def sync_board(board: str, check: bool = False) -> int:
    return _core_sync_board(board, root=ROOT, check=check)


def main() -> int:
    _configure_stdio()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="exit 1 if any kb-index.json is missing frontmatter signals")
    args = ap.parse_args()

    total = 0
    for board in BOARDS:
        added = sync_board(board, check=args.check)
        if added:
            print(f"{board}: {'missing' if args.check else 'added'} {added} signal(s)")
        total += added

    if args.check and total > 0:
        return 1
    if total == 0:
        print("OK — all kb-index.json files include frontmatter signals")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
