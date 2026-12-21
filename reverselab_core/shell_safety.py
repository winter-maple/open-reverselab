"""Shared Windows batch / cmd.exe metacharacter safety guards."""

from __future__ import annotations

import ntpath
import os
import shutil
from collections.abc import Sequence

# cmd.exe metacharacters that MSVCRT argv quoting does not neutralize when
# Windows launches a .bat/.cmd script via implicit `cmd.exe /c` (including `"`
# per BatBadBut / CVE-2024-24576).
CMD_METACHARS = frozenset('&|^<>()%!"\n\r\x00')


def _is_windows() -> bool:
    return os.name == "nt"


def is_windows_batch(executable: str) -> bool:
    """True when `executable` is a Windows .bat/.cmd script invoked via cmd.exe."""
    if not _is_windows():
        return False
    cleaned = executable.strip().strip('"').strip().rstrip(". ").lower()
    return cleaned.endswith((".bat", ".cmd"))


def is_windows_cmd_shell(executable: str) -> bool:
    """True when `executable` refers to Windows `cmd` / `cmd.exe` (or `COMSPEC`)."""
    if not _is_windows():
        return False
    cleaned = executable.strip().strip('"').strip().rstrip(". ")
    if not cleaned:
        return False
    name = ntpath.basename(cleaned).lower()
    if name in {"cmd", "cmd.exe"}:
        return True
    comspec = os.environ.get("COMSPEC", "").strip().strip('"').strip().rstrip(". ")
    return bool(comspec and cleaned.lower() == comspec.lower())


_CMD_EXEC_SWITCHES = ("/c", "/k", "/r")


def _extract_cmd_shell_args(args: Sequence[str]) -> Sequence[str]:
    """Return the command and arguments parsed by cmd.exe after `/c`, `/k`, or `/r`.

    Only skips leading `/flag` options (stopping at the first non-switch or
    metachar-bearing token) so payloads placed before a later `/c` cannot hide
    behind it.
    """
    tail = args[1:]
    for idx, arg in enumerate(tail):
        stripped = arg.strip()
        lowered = stripped.lower()
        if lowered in _CMD_EXEC_SWITCHES:
            return tail[idx + 1 :]
        if lowered.startswith(_CMD_EXEC_SWITCHES) and len(lowered) > 2:
            return [stripped[2:], *tail[idx + 1 :]]
        if not stripped.startswith("/") or any(ch in stripped for ch in CMD_METACHARS):
            return tail
    return tail


def reject_cmd_metachars(arg_list: Sequence[str]) -> str | None:
    """Return an error description if any arg contains cmd.exe metacharacters."""
    for arg in arg_list:
        bad = sorted({ch for ch in arg if ch in CMD_METACHARS})
        if bad:
            rendered = " ".join(repr(ch) for ch in bad)
            return f"argument {arg!r} contains cmd.exe metacharacter(s) {rendered}"
    return None


def windows_cmd_unsafe_reason(
    args: Sequence[str],
    *,
    search_path: str | None = None,
) -> tuple[str, str] | None:
    """Check whether `args` invokes cmd.exe or a .bat/.cmd script with unsafe metachars.

    Covers:
    1. Explicit `cmd` / `cmd.exe` wrappers (inspecting the command after `/c` or `/k`
       and all subsequent arguments).
    2. Direct `.bat` / `.cmd` executable paths in `args[0]`.
    3. Bare or extensionless commands resolved to `.bat`/`.cmd` (or `cmd.exe`) via `shutil.which`.

    Returns `(kind, rejection)` where `kind` is `"cmd.exe"` or `"batch"`, or `None` if safe.
    """
    if not _is_windows() or not args:
        return None
    exe = args[0].strip()
    if not exe:
        return None
    if is_windows_cmd_shell(exe):
        rejection = reject_cmd_metachars(_extract_cmd_shell_args(args))
        return ("cmd.exe", rejection) if rejection else None
    if is_windows_batch(exe):
        rejection = reject_cmd_metachars(args)
        return ("batch", rejection) if rejection else None
    resolved = shutil.which(exe, path=search_path)
    if resolved:
        if is_windows_cmd_shell(resolved):
            rejection = reject_cmd_metachars(_extract_cmd_shell_args(args))
            return ("cmd.exe", rejection) if rejection else None
        if is_windows_batch(resolved):
            rejection = reject_cmd_metachars(args)
            return ("batch", rejection) if rejection else None
    return None
