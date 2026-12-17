"""Shared zero-dependency environment, toolchain path, and registry helpers."""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .winlinks import safe_exists, safe_is_dir, safe_is_file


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


def resolve_registry_path(value: str, root: Path) -> Path:
    """Resolve a registry path or version-agnostic glob relative to `root`.

    Supports `*`, `?`, and `**` globs under a non-wildcard prefix directory so
    version upgrades (e.g. Cutter, Burp JAR, frida-server) never break registry
    entries. Picks the newest matching file when multiple versions exist.
    """
    normalized = value.replace("\\", "/")
    if not normalized:
        return Path("")
    if any(ch in normalized for ch in "*?["):
        parts = [part for part in normalized.split("/") if part]
        prefix_parts: list[str] = []
        pattern_parts: list[str] = []
        in_pattern = False
        for part in parts:
            if not in_pattern and not any(ch in part for ch in "*?["):
                prefix_parts.append(part)
            else:
                in_pattern = True
                pattern_parts.append(part)
        base_dir = (root / Path(*prefix_parts)) if prefix_parts else root
        pattern = "/".join(pattern_parts)
        if pattern and safe_is_dir(base_dir):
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
        return (root / Path(normalized))

    path = Path(normalized)
    if not path.is_absolute() and "/" in normalized:
        return (root / path).resolve()
    return path
