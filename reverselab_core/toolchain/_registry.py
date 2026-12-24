"""Tool registry loader and junction-safe bounded path resolution helpers."""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
from typing import Any

from ..winlinks import is_link_or_junction, safe_is_dir, safe_is_file, safe_walk
from ._common import _natural_sort_key, _resilient_glob

_REGISTRY_GLOB_MAX_DEPTH = 8


def load_tool_registry(root: Path) -> dict[str, Any]:
    """Load `tools/ai-tool-registry.json` relative to `root`."""
    registry_path = root / "tools" / "ai-tool-registry.json"
    return json.loads(registry_path.read_text(encoding="utf-8"))


def find_tool_entry(tool_id: str, root: Path) -> dict[str, Any] | None:
    """Find a single tool entry by `id` in `tools/ai-tool-registry.json`."""
    registry = load_tool_registry(root)
    if not isinstance(registry, dict):
        return None
    tools = registry.get("tools")
    if not isinstance(tools, list):
        return None
    for item in tools:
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
            resolved_root = root.resolve()
            base_dir = (
                Path(os.path.normpath(resolved_root / Path(*prefix_parts)))
                if prefix_parts
                else resolved_root
            )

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
                matches = [p for p in _resilient_glob(base_dir, pattern) if safe_is_file(p)]
            if matches:
                def _sort_key(p: Path) -> tuple[float, tuple[tuple[tuple[int, int | str], ...], str]]:
                    try:
                        return (p.stat().st_mtime, _natural_sort_key(p.name))
                    except OSError:
                        return (0.0, _natural_sort_key(p.name))

                matches.sort(key=_sort_key, reverse=True)
                if is_anchored:
                    return matches[0].resolve()
                return Path(os.path.normpath(matches[0]))
        return raw_path if is_anchored else (root / raw_path)

    path = Path(normalized)
    if not path.is_absolute() and "/" in normalized:
        return Path(os.path.normpath(root.resolve() / path))
    return path


def bounded_glob(base: Path, rel_pattern: str) -> list[Path]:
    """Bounded segment-by-segment matcher that forbids `**` and never traverses junctions on wildcards."""
    parts = Path(rel_pattern).parts
    if not parts or "**" in parts:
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
                    if safe_is_file(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
                continue
            if not safe_is_dir(parent):
                continue
            try:
                with os.scandir(parent) as it:
                    entries = sorted(it, key=lambda e: e.name, reverse=True)
            except OSError:
                continue
            for entry in entries:
                if not fnmatch.fnmatch(entry.name, part):
                    continue
                if is_link_or_junction(entry):
                    continue
                cand = Path(entry.path)
                if is_last:
                    if safe_is_file(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
        current = nxt
        if not current:
            break
    return sorted(current, reverse=True)


def resolve_tool_by_id(tool_id: str, root: Path) -> Path | None:
    """Resolve an installed tool file from `tools/ai-tool-registry.json` by tool `id`."""
    try:
        entry = find_tool_entry(tool_id, root)
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return None
    if not entry:
        return None
    raw_paths: list[str] = []
    if isinstance(entry.get("path"), str) and entry["path"].strip():
        raw_paths.append(entry["path"].strip())
    for extra in entry.get("paths") or []:
        if isinstance(extra, str) and extra.strip():
            raw_paths.append(extra.strip())
    safe_probe = entry.get("safe_probe")
    if isinstance(safe_probe, dict):
        probe_path = safe_probe.get("path")
        if isinstance(probe_path, str) and probe_path.strip():
            raw_paths.append(probe_path.strip())
    cmd = entry.get("command")
    if isinstance(cmd, str) and cmd.strip():
        cmd_str = cmd.strip()
        if any(ch in cmd_str for ch in ("/", "\\", "*", "?", "[")):
            raw_paths.append(cmd_str)

    seen: set[str] = set()
    for raw in raw_paths:
        if raw in seen:
            continue
        seen.add(raw)
        resolved = resolve_registry_path(raw, root)
        candidates: list[Path] = [resolved]
        if os.name != "nt" and resolved.suffix.lower() in {".bat", ".cmd"}:
            candidates = [resolved.with_suffix(""), resolved.with_suffix(".sh"), resolved]
        for cand in candidates:
            if safe_is_file(cand):
                return cand
    return None
