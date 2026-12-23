"""Shared stdio encoding configuration helper for CLI scripts."""

from __future__ import annotations

import sys


def _stream_is_tty(stream: object) -> bool:
    try:
        isatty = getattr(stream, "isatty", None)
        return bool(callable(isatty) and isatty())
    except Exception:
        return False


def configure_utf8_stdio() -> None:
    """Force UTF-8 on piped stdout/stderr while preserving native tty encoding.

    Always sets ``errors="replace"`` so CJK or box-drawing characters never abort
    a CLI script under Windows cp936 pipes/redirects.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            reconfigure = getattr(stream, "reconfigure", None)
            if not callable(reconfigure):
                continue
            if _stream_is_tty(stream):
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
