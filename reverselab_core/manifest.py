"""Shared atomic manifest I/O and path boundary helpers for CTF/case manifests."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from .toolchain import discover_data_root
from .winlinks import safe_exists


def load_manifest(path: Path) -> dict[str, Any]:
    """Read a UTF-8 JSON manifest file into a dictionary."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"manifest must be a JSON object: {path}")
    return data


def save_manifest(path: Path, manifest: dict[str, Any]) -> None:
    """Atomically persist a JSON manifest via a sibling temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def allowed_manifest_roots(root: Path) -> list[Path]:
    """Return resolved workspace root plus optional external data root."""
    roots = [root.resolve()]
    data_root = discover_data_root(root)
    if data_root is not None and safe_exists(data_root):
        resolved = data_root.resolve()
        if resolved not in roots:
            roots.append(resolved)
    return roots


def resolve_workspace_subdir(
    raw_path: str | Path,
    root: Path,
    *,
    allow_root: bool = False,
) -> Path:
    """Resolve a relative or absolute path and enforce that it stays inside `root`."""
    text = str(raw_path).strip()
    if not text:
        raise ValueError("workspace path must not be empty")
    if "\x00" in text:
        raise ValueError("workspace path must not contain NUL bytes")
    resolved_root = root.resolve()
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = resolved_root / path
    resolved = path.resolve()
    if not resolved.is_relative_to(resolved_root):
        raise ValueError(f"path escapes workspace root ({resolved_root}): {resolved}")
    if not allow_root and resolved == resolved_root:
        raise ValueError(
            f"path must be a subdirectory of workspace root ({resolved_root}): {resolved}"
        )
    return resolved


def resolve_manifest_path(
    raw_path: str,
    root: Path,
    *,
    expected_name: str = "ai_manifest.json",
) -> Path:
    """Resolve and validate a manifest path against workspace/data roots."""
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        path = root / path
    path = path.resolve()
    if not path.exists():
        raise FileNotFoundError(f"manifest not found: {path}")
    if expected_name and path.name != expected_name:
        raise ValueError(f"expected {expected_name}, got: {path}")
    for allowed_root in allowed_manifest_roots(root):
        try:
            path.relative_to(allowed_root)
            return path
        except ValueError:
            continue
    raise ValueError(f"manifest is outside workspace root: {path}")
