"""Common environment discovery, resilient scandir globbing, and executable helpers."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

from ..winlinks import safe_exists, safe_is_dir


def discover_data_root(reverse_root: Path) -> Path | None:
    """Resolve `REVERSELAB_DATA_ROOT` or an adjacent `<parent>/lab-data` directory."""
    raw_data_root = os.environ.get("REVERSELAB_DATA_ROOT", "").strip()
    if raw_data_root:
        return Path(raw_data_root).expanduser().resolve()
    sibling = reverse_root.parent / "lab-data"
    if safe_is_dir(sibling):
        return sibling.resolve()
    return None


def discover_mumu_cli(
    reverse_root: Path,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Discover `mumu-cli` via env var, PATH, or sibling MuMuPlayer directory."""
    win = (os.name == "nt") if is_windows is None else is_windows
    env_cli = os.environ.get("MUMU_CLI_EXE", "").strip()
    if env_cli:
        return Path(env_cli).expanduser()
    which_cli = which_fn("mumu-cli")
    if which_cli:
        return Path(which_cli)
    if win:
        return reverse_root.parent / "MuMuPlayer" / "nx_main" / "mumu-cli.exe"
    return Path("mumu-cli")


def _python_dir_version(path: Path) -> tuple[int, str]:
    name = path.parent.name
    suffix = name[6:] if name.lower().startswith("python") else ""
    try:
        return int(suffix), name
    except ValueError:
        return -1, name


def _scandir_entries_resilient(directory: Path) -> list[tuple[str, Path]]:
    """List `(name, path)` entries under `directory`, isolating per-entry OSError.

    Preserves valid NTFS junctions (such as `tools/common/ghidra_*_PUBLIC` and
    `tools/windows/Cutter`) while ensuring a single unreadable/broken entry
    does not zero out sibling matches.
    """
    entries: list[tuple[str, Path]] = []
    try:
        with os.scandir(directory) as it:
            while True:
                try:
                    entry = next(it)
                except StopIteration:
                    break
                except OSError:
                    continue
                try:
                    name = entry.name
                    path = Path(entry.path)
                except OSError:
                    continue
                entries.append((name, path))
    except OSError:
        return entries
    return entries


def _resilient_glob(base: Path, pattern: str) -> list[Path]:
    """Segment-by-segment non-recursive glob using `os.scandir()` with per-entry OSError isolation.

    Unlike `bounded_glob()`, this preserves valid NTFS junctions for tool discovery
    while preventing one broken sibling entry from zeroing out the entire directory.
    """
    normalized = pattern.replace("\\", "/").strip("/")
    if not normalized:
        return []
    parts = [p for p in normalized.split("/") if p and p != "."]
    if not parts or "**" in parts or ".." in parts:
        return []
    current: list[Path] = [base]
    for idx, part in enumerate(parts):
        is_last = idx == len(parts) - 1
        has_glob = any(ch in part for ch in "*?[")
        nxt: list[Path] = []
        for parent in current:
            if not has_glob:
                cand = parent / part
                if is_last:
                    if safe_exists(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
                continue
            if not safe_is_dir(parent):
                continue
            for name, cand in _scandir_entries_resilient(parent):
                if not fnmatch.fnmatch(name, part):
                    continue
                if is_last:
                    if safe_exists(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
        current = nxt
        if not current:
            break
    return current


def discover_host_python(is_windows: bool | None = None) -> Path:
    """Discover host Python via env var, Windows Python install dir, or `sys.executable`."""
    win = (os.name == "nt") if is_windows is None else is_windows
    env_python = os.environ.get("REVERSELAB_HOST_PYTHON", "").strip()
    if env_python:
        candidate = Path(env_python).expanduser()
        if safe_exists(candidate):
            return candidate
    if win:
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            py_root = Path(local_app_data) / "Programs" / "Python"
            if safe_is_dir(py_root):
                candidates = sorted(
                    _resilient_glob(py_root, "Python3*/python.exe"),
                    key=_python_dir_version,
                    reverse=True,
                )
                for candidate in candidates:
                    if safe_exists(candidate):
                        return candidate
    return Path(sys.executable).resolve()


def _first_existing(*candidates: Path) -> Path:
    return next((candidate for candidate in candidates if safe_exists(candidate)), candidates[0])


def _natural_sort_key(value: Path | str) -> tuple[tuple[tuple[int, int | str], ...], str]:
    text = str(value)
    tokens = tuple(
        (1, int(part)) if part.isdigit() else (0, part.lower())
        for part in re.split(r"(\d+)", text)
        if part
    )
    return tokens, text


def find_glob_entry(
    dir_path: Path,
    pattern: str,
    name: str,
    *,
    reverse: bool = False,
) -> Path:
    """Find first match for a non-recursive glob pattern under `dir_path`, raising if absent."""
    candidates = sorted(_resilient_glob(dir_path, pattern), key=_natural_sort_key, reverse=reverse)
    if not candidates:
        raise FileNotFoundError(
            f"{name} not found at {dir_path / pattern}. "
            "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
        )
    return candidates[0]


def find_first_glob_entry(
    dir_path: Path,
    patterns: tuple[str, ...],
    name: str,
    *,
    reverse: bool = True,
) -> Path:
    """Try multiple glob patterns in order; return the first matching directory or file."""
    for pattern in patterns:
        candidates = sorted(_resilient_glob(dir_path, pattern), key=_natural_sort_key, reverse=reverse)
        if candidates:
            return candidates[0]
    raise FileNotFoundError(
        f"{name} not found under {dir_path} (patterns: {', '.join(patterns)}). "
        "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )


def find_executable_in_dir(
    base: Path,
    names: list[str],
    label: str,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Find executable inside `base` or on `PATH` by trying candidate names."""
    for name in names:
        candidate = base / name
        if safe_exists(candidate):
            return candidate
        path_candidate = which_fn(name)
        if path_candidate:
            return Path(path_candidate)
    raise FileNotFoundError(
        f"{label} not found in {base}. Tried: {names}. "
        "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )
