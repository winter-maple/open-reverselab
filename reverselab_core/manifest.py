"""Shared atomic manifest I/O and path boundary helpers for CTF/case manifests."""

from __future__ import annotations

import json
import os
import secrets
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .toolchain import discover_data_root
from .winlinks import safe_exists

MANIFEST_SCHEMA_VERSION = 1


@contextmanager
def manifest_lock(path: Path, *, timeout_sec: float = 10.0) -> Generator[None, None, None]:
    """Cross-platform per-manifest advisory lock preventing concurrent read-modify-write lost updates."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f".{path.name}.lock")
    deadline = time.monotonic() + max(0.5, timeout_sec)
    fh = lock_path.open("a+b")
    locked = False
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"timed out waiting for manifest lock: {lock_path}") from None
                time.sleep(0.02)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def _replace_with_retry(src: Path, dst: Path, *, retries: int = 8) -> None:
    """`os.replace` with bounded Windows NTFS sharing-violation backoff."""
    delay = 0.015
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if os.name != "nt" or attempt + 1 >= retries:
                raise
            time.sleep(delay)
            delay = min(delay * 2.0, 0.25)


def schema_id_for_board(board: str) -> str:
    """Return canonical manifest schema identifier for a workspace board."""
    normalized = board.strip().lower().replace("-", "_") or "general"
    return f"reverselab.{normalized}.ai_manifest.v1"


def build_base_manifest(
    *,
    board: str,
    case: str,
    name: str,
    slug: str,
    paths: dict[str, str],
    target: dict[str, Any] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    next_actions: list[str] | None = None,
    loop_reason: str = "initial task",
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build the canonical ai_manifest.json skeleton shared across task/intake scripts."""
    return {
        "schema": schema_id_for_board(board),
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "case": case,
        "name": name,
        "slug": slug,
        "board": board,
        "created_at": created_at or datetime.now(UTC).isoformat(),
        "target": dict(target) if target is not None else {},
        "paths": dict(paths),
        "hypotheses": list(hypotheses) if hypotheses is not None else [],
        "unknowns": [],
        "next_actions": list(next_actions) if next_actions is not None else [],
        "next_round_focus": [],
        "attack_paths": [],
        "loop_status": {"status": "CONTINUE", "reason": loop_reason},
        "evidence": [],
        "dead_ends": [],
        "autopilot": {
            "last_round_id": "",
            "rounds": [],
        },
    }


def load_manifest(path: Path) -> dict[str, Any]:
    """Read a UTF-8 JSON manifest file into a dictionary."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"manifest must be a JSON object: {path}")
    return data


def save_manifest(path: Path, manifest: dict[str, Any]) -> None:
    """Atomically persist a JSON manifest via a sibling temp file + retry-safe os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        _replace_with_retry(tmp_path, path)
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
    """Resolve and validate a manifest path against workspace/data roots (boundary before existence)."""
    text = str(raw_path).strip()
    if not text:
        raise ValueError("manifest path must not be empty")
    if "\x00" in text:
        raise ValueError("manifest path must not contain NUL bytes")
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = root / path
    path = path.resolve()
    allowed_roots = allowed_manifest_roots(root)
    in_bounds = False
    for allowed_root in allowed_roots:
        try:
            path.relative_to(allowed_root)
            in_bounds = True
            break
        except ValueError:
            continue
    if not in_bounds:
        raise ValueError(f"manifest is outside workspace root: {path}")
    if expected_name and path.name != expected_name:
        raise ValueError(f"expected {expected_name}, got: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"manifest not found: {path}")
    return path
