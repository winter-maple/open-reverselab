"""Shared zero-dependency environment, toolchain path, and registry helpers."""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .winlinks import safe_exists, safe_is_dir, safe_is_file, safe_walk

_REGISTRY_GLOB_MAX_DEPTH = 8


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
                try:
                    candidates = sorted(
                        py_root.glob("Python3*/python.exe"),
                        key=_python_dir_version,
                        reverse=True,
                    )
                except OSError:
                    candidates = []
                for candidate in candidates:
                    if safe_exists(candidate):
                        return candidate
    return Path(sys.executable).resolve()


def load_tool_registry(root: Path) -> dict[str, Any]:
    """Load `tools/ai-tool-registry.json` relative to `root`."""
    registry_path = root / "tools" / "ai-tool-registry.json"
    return json.loads(registry_path.read_text(encoding="utf-8"))


def find_tool_entry(tool_id: str, root: Path) -> dict[str, Any] | None:
    """Find a single tool entry by `id` in `tools/ai-tool-registry.json`."""
    registry = load_tool_registry(root)
    for item in registry.get("tools") or []:
        if isinstance(item, dict) and item.get("id") == tool_id:
            return item
    return None


def _glob_parts_match(rel_parts: tuple[str, ...], pattern_parts: list[str]) -> bool:
    """Match relative path segments against glob segments where `**` matches 0+ segments."""
    n = len(rel_parts)
    m = len(pattern_parts)
    dp = [False] * (m + 1)
    dp[0] = True
    for j in range(1, m + 1):
        if pattern_parts[j - 1] == "**":
            dp[j] = dp[j - 1]
    for i in range(1, n + 1):
        next_dp = [False] * (m + 1)
        part = rel_parts[i - 1]
        for j in range(1, m + 1):
            pat = pattern_parts[j - 1]
            if pat == "**":
                next_dp[j] = next_dp[j - 1] or dp[j]
            elif dp[j - 1] and fnmatch.fnmatch(part, pat):
                next_dp[j] = True
        dp = next_dp
    return dp[m]


def resolve_registry_path(value: str, root: Path) -> Path:
    """Resolve a registry path or version-agnostic glob relative to `root`.

    Supports `*`, `?`, and `**` globs under a non-wildcard prefix directory so
    version upgrades (e.g. Cutter, Burp JAR, frida-server) never break registry
    entries. Picks the newest matching file when multiple versions exist.
    Uses `safe_walk` (bounded depth) for `**` globs so NTFS junctions are never traversed.
    """
    normalized = value.replace("\\", "/")
    if not normalized:
        return Path("")
    if any(ch in normalized for ch in "*?["):
        raw_path = Path(normalized)
        prefix_parts: list[str] = []
        pattern_parts: list[str] = []
        in_pattern = False
        for part in raw_path.parts:
            if not in_pattern and not any(ch in part for ch in "*?["):
                prefix_parts.append(part)
            else:
                in_pattern = True
                pattern_parts.append(part)

        is_anchored = raw_path.is_absolute() or bool(raw_path.anchor)
        if is_anchored:
            base_dir = Path(*prefix_parts) if prefix_parts else Path(raw_path.anchor)
        else:
            base_dir = (root / Path(*prefix_parts)) if prefix_parts else root

        if pattern_parts and safe_is_dir(base_dir):
            matches: list[Path] = []
            if "**" in pattern_parts:
                for current, _dirnames, filenames in safe_walk(
                    base_dir, max_depth=_REGISTRY_GLOB_MAX_DEPTH
                ):
                    current_path = Path(current)
                    try:
                        rel_dir_parts = current_path.relative_to(base_dir).parts
                    except ValueError:
                        continue
                    for fname in filenames:
                        if _glob_parts_match((*rel_dir_parts, fname), pattern_parts):
                            candidate = current_path / fname
                            if safe_is_file(candidate):
                                matches.append(candidate)
            else:
                pattern = "/".join(pattern_parts)
                try:
                    matches = [p for p in base_dir.glob(pattern) if safe_is_file(p)]
                except OSError:
                    matches = []
            if matches:
                def _sort_key(p: Path) -> tuple[float, str]:
                    try:
                        return (p.stat().st_mtime, p.name)
                    except OSError:
                        return (0.0, p.name)

                matches.sort(key=_sort_key, reverse=True)
                return matches[0].resolve()
        return raw_path if is_anchored else (root / raw_path)

    path = Path(normalized)
    if not path.is_absolute() and "/" in normalized:
        return (root / path).resolve()
    return path
