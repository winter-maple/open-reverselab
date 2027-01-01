"""Cross-version Windows reparse point, junction, and WinError-448 safe path helpers.

Centralizes Win32 reparse point tags/attributes and OSError-safe filesystem probes
(surviving Windows RedirectionTrust WinError 448 on user NTFS junctions) across
`reverselab_core`, `reverselab_mcp`, and `scripts/`.
"""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable, Iterator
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


def _strip_win_extended_prefix(text: str) -> str:
    """Strip Windows `\\\\?\\` / `\\\\?\\UNC\\` extended-length prefixes for lexical comparison."""
    if os.name != "nt":
        return text
    if text.startswith("\\\\?\\UNC\\") or text.startswith("\\\\?\\unc\\"):
        return "\\\\" + text[8:]
    if text.startswith("\\\\?\\"):
        return text[4:]
    return text


def _anchor_lexical_path(raw_text: str) -> Path:
    """Anchor relative paths to CWD lexically (without dereferencing links or collapsing `..`)."""
    cleaned = _strip_win_extended_prefix(raw_text)
    p = Path(cleaned)
    if p.is_absolute():
        return p
    if os.name == "nt" and p.drive and not p.root:
        # Drive-relative Windows path like `E:sub\file`: anchor to that drive's CWD lexically
        drive_cwd = os.path.abspath(p.drive + ".")
        rel_part = cleaned[len(p.drive) :].lstrip("\\/")
        return Path(drive_cwd) / rel_part if rel_part else Path(drive_cwd)
    return Path(os.getcwd()) / p


def _prefixes_for_reparse_check(
    raw: Path,
    stop_norm_parts: tuple[str, ...] | None,
    stop_norm_str: str | None,
) -> list[Path]:
    parts = raw.parts
    if not parts:
        return []

    if (
        stop_norm_parts is not None
        and len(parts) >= len(stop_norm_parts)
        and tuple(os.path.normcase(p) for p in parts[: len(stop_norm_parts)]) == stop_norm_parts
    ):
        start_idx = len(stop_norm_parts)
    else:
        start_idx = 1 if (raw.is_absolute() or raw.anchor) else 0

    candidates: list[Path] = []
    for idx in range(start_idx, len(parts)):
        prefix = Path(*parts[: idx + 1])
        if stop_norm_str is not None:
            if os.path.normcase(os.path.normpath(str(prefix))) == stop_norm_str:
                continue
        candidates.append(prefix)
    return candidates


def has_reparse_ancestor(
    path: str | Path,
    stop_at: str | Path | None = None,
    *,
    check_fn: Callable[[Path], bool] | None = None,
) -> bool:
    """Return True if `path` or any intermediate parent up to `stop_at` is a reparse point/link.

    Anchors relative paths to CWD lexically and strips `\\\\?\\` prefixes consistently so
    relative paths inside a junctioned CWD and extended-length Windows paths cannot bypass
    ancestor checks or break `stop_at` matching.
    """
    raw_text = os.fspath(path)
    if not raw_text:
        return False
    raw = _anchor_lexical_path(raw_text)
    probe = is_reparse_point if check_fn is None else check_fn

    stop_norm_parts: tuple[str, ...] | None = None
    stop_norm_str: str | None = None
    if stop_at is not None:
        stop_clean = os.path.normpath(_strip_win_extended_prefix(os.fspath(stop_at)))
        stop_norm_str = os.path.normcase(stop_clean)
        stop_norm_parts = tuple(os.path.normcase(p) for p in Path(stop_clean).parts)

    seen: set[str] = set()
    to_check = _prefixes_for_reparse_check(raw, stop_norm_parts, stop_norm_str)
    if ".." in raw.parts:
        norm_path = Path(os.path.normpath(str(raw)))
        to_check.extend(_prefixes_for_reparse_check(norm_path, stop_norm_parts, stop_norm_str))

    for candidate in to_check:
        key = os.path.normcase(str(candidate))
        if key in seen:
            continue
        seen.add(key)
        if probe(candidate):
            return True
    return False


def safe_walk(
    root: str | Path,
    *,
    skip_dirs: set[str] | frozenset[str] | None = None,
    max_depth: int | None = None,
) -> Iterator[tuple[str, list[str], list[str]]]:
    """`os.walk`-compatible top-down directory walker that never traverses reparse points.

    Actively prunes `is_reparse_point` on `root`, on every popped subdirectory (closing
    TOCTOU races), and on every `DirEntry`, plus `skip_dirs` (case-insensitive on Windows).
    """
    if max_depth is not None and max_depth < 0:
        return

    skip_raw = skip_dirs or ()
    skip_lower = {s.lower() for s in skip_raw} if os.name == "nt" else set()
    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]
    while stack:
        current, depth = stack.pop()
        if is_reparse_point(current):
            continue
        dirnames: list[str] = []
        filenames: list[str] = []
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if is_reparse_point(entry):
                            continue
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_dir:
                        if (entry.name.lower() in skip_lower) if os.name == "nt" else (entry.name in skip_raw):
                            continue
                        dirnames.append(entry.name)
                    else:
                        filenames.append(entry.name)
        except OSError:
            continue

        dirnames.sort()
        filenames.sort()
        if max_depth is not None and depth >= max_depth:
            dirnames[:] = []

        yield current, dirnames, filenames

        if max_depth is None or depth < max_depth:
            for name in reversed(dirnames):
                stack.append((os.path.join(current, name), depth + 1))


def _remove_reparse_point(target: Path) -> None:
    """Remove a symlink or NTFS junction itself without descending into its target."""
    if os.name == "nt":
        try:
            os.rmdir(target)
            return
        except OSError:
            pass
    os.unlink(target)


def _unlink_regular_file(target: Path) -> None:
    """Unlink a regular (non-reparse) file, clearing Windows read-only bit on PermissionError."""
    try:
        os.unlink(target)
    except PermissionError:
        if os.name == "nt":
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            os.unlink(target)
        else:
            raise


def _rmdir_regular_dir(target: Path) -> None:
    """Remove an empty regular (non-reparse) directory, clearing Windows read-only bit if needed."""
    try:
        os.rmdir(target)
    except PermissionError:
        if os.name == "nt":
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            os.rmdir(target)
        else:
            raise


def safe_rmtree(path: str | Path) -> None:
    """Safely delete a directory tree without ever entering reparse points or NTFS junctions.

    When encountering a child `is_reparse_point`, removes only the link/junction entry
    (using `os.rmdir` with `os.unlink` fallback on Windows) and leaves the external target
    untouched.
    """
    target = Path(path)
    if is_reparse_point(target):
        _remove_reparse_point(target)
        return

    st = target.stat(follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(target))

    stack: list[tuple[Path, bool]] = [(target, False)]
    while stack:
        current, visited = stack.pop()
        if is_reparse_point(current):
            _remove_reparse_point(current)
            continue
        if visited:
            _rmdir_regular_dir(current)
            continue
        stack.append((current, True))
        with os.scandir(current) as it:
            for entry in it:
                entry_path = Path(entry.path)
                if is_reparse_point(entry):
                    _remove_reparse_point(entry_path)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append((entry_path, False))
                else:
                    _unlink_regular_file(entry_path)
