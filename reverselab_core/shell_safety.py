"""Shared Windows batch / cmd.exe metacharacter safety guards."""

from __future__ import annotations

import os
from collections.abc import Sequence

# cmd.exe metacharacters that MSVCRT argv quoting does not neutralize when
# Windows launches a .bat/.cmd script via implicit `cmd.exe /c`.
CMD_METACHARS = frozenset("&|^<>()%!\n\r\x00")


def is_windows_batch(executable: str) -> bool:
    """True when `executable` is a Windows .bat/.cmd script invoked via cmd.exe."""
    return os.name == "nt" and executable.strip().lower().endswith((".bat", ".cmd"))


def reject_cmd_metachars(arg_list: Sequence[str]) -> str | None:
    """Return an error description if any arg contains cmd.exe metacharacters."""
    for arg in arg_list:
        bad = sorted({ch for ch in arg if ch in CMD_METACHARS})
        if bad:
            rendered = " ".join(repr(ch) for ch in bad)
            return f"argument {arg!r} contains cmd.exe metacharacter(s) {rendered}"
    return None
