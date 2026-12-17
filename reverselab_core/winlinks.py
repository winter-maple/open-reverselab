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


def _is_missing_error(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or getattr(exc, "errno", None) in (errno.ENOENT, errno.EINVAL)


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
    """True specifically for NTFS directory junctions (mount points)."""
    if os.name != "nt":
        return False

    try:
        is_junc = getattr(os.path, "isjunction", None)
        if callable(is_junc):
            return bool(is_junc(path))
        path_is_junc = getattr(path, "is_junction", None)
        if callable(path_is_junc):
            return bool(path_is_junc())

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
