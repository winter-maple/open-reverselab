"""Cross-version Windows reparse point, junction, and WinError-448 safe path helpers.

Centralizes Win32 reparse point tags/attributes and OSError-safe filesystem probes
(surviving Windows RedirectionTrust WinError 448 on user NTFS junctions) across
`reverselab_core`, `reverselab_mcp`, and `scripts/`.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

# Windows filesystem attributes and reparse tags
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # NTFS Junction point
_WIN_MISSING_ERRORS = frozenset({2, 3})  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND


def _is_missing_error(exc: OSError) -> bool:
    """True only when `exc` definitively reports a missing file/path.

    Windows maps WinError 448 (ERROR_UNTRUSTED_MOUNT_POINT) to `errno.EINVAL`,
    so `errno.EINVAL` must never be treated as a missing path (fail-closed).
    """
    if os.name == "nt":
        winerror = getattr(exc, "winerror", None)
        if winerror is not None:
            return winerror in _WIN_MISSING_ERRORS
        return isinstance(exc, FileNotFoundError)
    return isinstance(exc, FileNotFoundError) or getattr(exc, "errno", None) == errno.ENOENT


def safe_exists(path: Path) -> bool:
    """`Path.exists()` that treats Windows RedirectionTrust / OSError as False."""
    try:
        return path.exists()
    except OSError:
        return False


def safe_is_dir(path: Path) -> bool:
    """`Path.is_dir()` that treats Windows RedirectionTrust / OSError as False."""
    try:
        return path.is_dir()
    except OSError:
        return False


def safe_is_file(path: Path) -> bool:
    """`Path.is_file()` that treats Windows RedirectionTrust / OSError as False."""
    try:
        return path.is_file()
    except OSError:
        return False


def is_reparse_point(path: str | Path | os.DirEntry) -> bool:
    """True for junctions, symlinks, and any Windows reparse point."""
    if os.name != "nt":
        try:
            if isinstance(path, os.DirEntry):
                return path.is_symlink()
            return Path(path).is_symlink()
        except OSError as exc:
            return False if _is_missing_error(exc) else True

    try:
        if isinstance(path, os.DirEntry):
            if path.is_symlink():
                return True
            s = path.stat(follow_symlinks=False)
        elif isinstance(path, Path):
            if path.is_symlink():
                return True
            s = path.stat(follow_symlinks=False)
        else:
            p = Path(path)
            if p.is_symlink():
                return True
            s = p.stat(follow_symlinks=False)
        return bool(getattr(s, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError as exc:
        return False if _is_missing_error(exc) else True


def is_junction(path: str | Path | os.DirEntry) -> bool:
    """True specifically for NTFS directory junctions (mount points).

    Uses `stat(follow_symlinks=False)` directly instead of `os.path.isjunction` /
    `Path.is_junction`, which swallow `OSError` (including WinError 448
    ERROR_UNTRUSTED_MOUNT_POINT) and return `False`, inverting fail-closed safety.
    """
    if os.name != "nt":
        return False

    try:
        if isinstance(path, os.DirEntry):
            s = path.stat(follow_symlinks=False)
        elif isinstance(path, Path):
            s = path.stat(follow_symlinks=False)
        else:
            s = Path(path).stat(follow_symlinks=False)

        return (
            getattr(s, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT != 0
            and getattr(s, "st_reparse_tag", 0) == IO_REPARSE_TAG_MOUNT_POINT
        )
    except OSError as exc:
        return False if _is_missing_error(exc) else True


def is_link_or_junction(path: str | Path | os.DirEntry) -> bool:
    """True for symlinks (files/dirs) or NTFS directory junctions."""
    try:
        if isinstance(path, os.DirEntry):
            return path.is_symlink() or is_junction(path)
        p = Path(path)
        return p.is_symlink() or is_junction(p)
    except OSError as exc:
        return False if _is_missing_error(exc) else True
