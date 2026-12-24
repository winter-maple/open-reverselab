from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import safe_walk

from ..audit import append_audit, audit_log_path
from ..config import (
    ALLOWED_ROOTS,
    AUDIT_DIR,
    AUDIT_LOG,
    DATA_ROOT,
    REVERSE_ROOT,
    SAMPLES_DIR,
    SAMPLE_QUARANTINE_DIR,
)
from ..errors import ToolError
from ..evidence_ledger import EVIDENCE_DIR
from ..paths import ensure_under, is_relative_to, resolve_existing_under
from ..utils import slug
from .triage import hashes
from ..registry import _tool
from ..effects import DISCARDS, READ_ONLY
from ..profiles import COMMON, OPS_ONLY
from ..schemas import ListSamplesResult


def _resolve_any_file(path: str) -> Path:
    if not path:
        raise ToolError("file path is required")
    resolved = resolve_existing_under(path, ALLOWED_ROOTS, "source file")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    return resolved


def _resolve_sample_path(path: str) -> Path:
    if not path:
        raise ToolError("sample path is required")
    resolved = resolve_existing_under(path, [SAMPLES_DIR], "sample path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    return resolved


def _validate_name_component(raw: str, label: str) -> str:
    if "\x00" in raw:
        raise ToolError(f"invalid {label}: must not contain NUL bytes")
    cleaned = raw.strip()
    if not cleaned:
        raise ToolError(f"{label} must not be empty")
    if (
        cleaned in {".", ".."}
        or "/" in cleaned
        or "\\" in cleaned
        or Path(cleaned).is_absolute()
        or (len(cleaned) >= 2 and cleaned[1] == ":")
    ):
        raise ToolError(f"invalid {label}: {raw!r}")
    return slug(cleaned)


def _validate_subdir_segments(subdir: str, label: str = "sample subdir") -> list[str]:
    if "\x00" in subdir:
        raise ToolError(f"invalid {label}: must not contain NUL bytes")
    safe_parts: list[str] = []
    raw_subdir = subdir.strip()
    if not raw_subdir:
        return safe_parts
    if (
        raw_subdir.startswith("/")
        or raw_subdir.startswith("\\")
        or Path(raw_subdir).is_absolute()
        or (len(raw_subdir) >= 2 and raw_subdir[1] == ":")
    ):
        raise ToolError(f"invalid {label} (absolute path not allowed): {subdir!r}")
    for raw_segment in raw_subdir.replace("\\", "/").split("/"):
        segment = raw_segment.strip()
        if not segment:
            continue
        if (
            segment in {".", ".."}
            or not segment.strip("._")
            or (len(segment) >= 2 and segment[1] == ":")
        ):
            raise ToolError(f"invalid path segment {segment!r} in {label}: {subdir!r}")
        safe_parts.append(slug(segment))
    return safe_parts


def _sample_destination(name: str, subdir: str = "") -> Path:
    safe_name = _validate_name_component(name, "destination name")
    safe_parts = _validate_subdir_segments(subdir, "sample subdir")
    destination = SAMPLES_DIR.joinpath(*safe_parts, safe_name)
    return ensure_under(destination, [SAMPLES_DIR], "sample destination")


def _copy_or_move(source: Path, destination: Path, overwrite: bool, move: bool) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    backup: Path | None = None
    if destination.exists():
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
        if destination.is_dir():
            raise ToolError(f"destination must be a file path: {destination}")
        backup = destination.parent / f".{destination.name}.bak.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        destination.rename(backup)
    try:
        if move:
            shutil.move(str(source), str(destination))
        else:
            shutil.copy2(source, destination)
    except BaseException:
        if backup is not None and backup.exists():
            try:
                if destination.exists():
                    destination.unlink()
                backup.rename(destination)
            except OSError:
                pass
        raise
    else:
        if backup is not None and backup.exists():
            backup.unlink(missing_ok=True)


_MOVABLE_REPO_TOP_DIRS: frozenset[str] = frozenset(
    {"samples", "exports", "patches", "projects", "cases", "tmp", "work", "downloads", "lab"}
)
_PROTECTED_SUBDIRS_REL: tuple[tuple[str, ...], ...] = (
    ("exports", "misc", "audit"),
    ("exports", "evidence"),
)


def _is_under_resolved(target: Path, base: Path) -> bool:
    try:
        return target.is_relative_to(base.resolve())
    except (OSError, RuntimeError, ValueError):
        return False


def _check_move_source_allowed(source: Path) -> None:
    """Prevent import_sample(move_source=True) from moving protected repo/data/audit/evidence files."""
    resolved_src = source.resolve()

    roots_to_check: list[Path] = [REVERSE_ROOT.resolve()]
    if DATA_ROOT is not None:
        try:
            data_resolved = DATA_ROOT.resolve()
            if data_resolved not in roots_to_check:
                roots_to_check.append(data_resolved)
        except (OSError, RuntimeError):
            pass
    roots_to_check.sort(key=lambda p: len(p.parts), reverse=True)

    protected_paths: list[Path] = [AUDIT_DIR, AUDIT_LOG, audit_log_path(), EVIDENCE_DIR]
    for root in roots_to_check:
        for rel_parts in _PROTECTED_SUBDIRS_REL:
            protected_paths.append(root.joinpath(*rel_parts))

    for protected in protected_paths:
        if _is_under_resolved(resolved_src, protected):
            raise ToolError(
                f"refusing to move protected audit/evidence file with import_sample(move_source=True): {source}; "
                "use move_source=False (copy) instead"
            )

    matched_root: Path | None = None
    for root in roots_to_check:
        if resolved_src.is_relative_to(root):
            matched_root = root
            break
    if matched_root is None:
        return
    rel = resolved_src.relative_to(matched_root)
    if len(rel.parts) < 2 or rel.parts[0].lower() not in _MOVABLE_REPO_TOP_DIRS:
        raise ToolError(
            f"refusing to move protected repository file with import_sample(move_source=True): {source}; "
            "use move_source=False (copy) or place staging files under samples/exports/cases/tmp/work"
        )


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=COMMON)
def import_sample(
    source_path: str,
    destination_name: str = "",
    destination_subdir: str = "",
    overwrite: bool = False,
    move_source: bool = False,
) -> dict[str, Any]:
    """导入文件到 samples，可选 move；适合把外部样本纳入工作台。"""
    source = _resolve_any_file(source_path)
    if move_source:
        _check_move_source_allowed(source)
    destination = _sample_destination(destination_name or source.name, destination_subdir)
    if source.resolve() == destination.resolve():
        raise ToolError("source and destination are identical")

    before_hashes = hashes(source)
    _copy_or_move(source, destination, overwrite=overwrite, move=move_source)
    after_hashes = hashes(destination)
    audit_record = append_audit(
        {
            "action": "import_sample",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "move_source": move_source,
            "overwrite": overwrite,
            "source_hashes": before_hashes,
            "destination_hashes": after_hashes,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "move_source": move_source,
        "overwrite": overwrite,
        "source_hashes": before_hashes,
        "destination_hashes": after_hashes,
        "audit_log": str(audit_log_path()),
    }


def _relative_to_samples(target: Path) -> Path:
    for candidate in (SAMPLES_DIR, SAMPLES_DIR.resolve()):
        try:
            return target.relative_to(candidate)
        except ValueError:
            pass
    if DATA_ROOT is not None and DATA_ROOT.exists():
        try:
            return target.resolve().relative_to((DATA_ROOT / "samples").resolve())
        except ValueError:
            pass
    raise ToolError(f"sample path is outside samples directory: {target}")


@_tool(effects=READ_ONLY, profiles=COMMON)
def list_samples(limit: int = 200, subdir: str = "") -> ListSamplesResult:
    """列出 samples 下样本，可按子目录过滤。"""
    if isinstance(limit, bool):
        raise ToolError("limit must be an integer")
    base = SAMPLES_DIR
    safe_parts = _validate_subdir_segments(subdir, "samples subdir")
    if safe_parts:
        base = SAMPLES_DIR.joinpath(*safe_parts)
    base = ensure_under(base, [SAMPLES_DIR], "samples subdir")
    if not base.exists():
        return {
            "root": str(base),
            "samples": [],
            "samples_returned": 0,
        }

    def _safe_mtime(item: Path) -> float:
        try:
            return item.stat().st_mtime
        except OSError:
            return 0.0

    discovered: list[Path] = []
    for current, _dirnames, filenames in safe_walk(base, skip_dirs={".git"}):
        current_path = Path(current)
        for name in filenames:
            discovered.append(current_path / name)

    items = []
    for path in sorted(discovered, key=_safe_mtime, reverse=True):
        if len(items) >= max(0, limit):
            break
        if ".git" in path.parts:
            continue
        try:
            stat = path.stat()
            rel_path = _relative_to_samples(path)
        except (OSError, ToolError):
            continue
        items.append(
            {
                "path": str(path),
                "relative_path": str(rel_path),
                "name": path.name,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
                "sha256": hashes(path)["sha256"] if stat.st_size <= 32 * 1024 * 1024 else "",
            }
        )
    return {
        "root": str(base),
        "samples": items,
        "samples_returned": len(items),
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def rename_sample(path: str, new_name: str, overwrite: bool = False) -> dict[str, Any]:
    """重命名 samples 下的样本文件。"""
    source = _resolve_sample_path(path)
    safe_new_name = _validate_name_component(new_name, "new_name")
    destination = ensure_under(source.with_name(safe_new_name), [SAMPLES_DIR], "renamed sample")
    if source.resolve() == destination.resolve():
        raise ToolError("new_name resolves to the same path")
    _copy_or_move(source, destination, overwrite=overwrite, move=True)
    audit_record = append_audit(
        {
            "action": "rename_sample",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "overwrite": overwrite,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def copy_sample(path: str, destination_name: str = "", destination_subdir: str = "", overwrite: bool = False) -> dict[str, Any]:
    """复制 samples 下的样本到另一个 samples 位置。"""
    source = _resolve_sample_path(path)
    destination = _sample_destination(destination_name or source.name, destination_subdir)
    if source.resolve() == destination.resolve():
        raise ToolError("source and destination are identical")
    _copy_or_move(source, destination, overwrite=overwrite, move=False)
    audit_record = append_audit(
        {
            "action": "copy_sample",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "overwrite": overwrite,
            "source_hashes": hashes(source),
            "destination_hashes": hashes(destination),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "overwrite": overwrite,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def move_sample(path: str, destination_name: str = "", destination_subdir: str = "", overwrite: bool = False) -> dict[str, Any]:
    """移动或整理 samples 下的样本。"""
    source = _resolve_sample_path(path)
    destination = _sample_destination(destination_name or source.name, destination_subdir)
    if source.resolve() == destination.resolve():
        raise ToolError("source and destination are identical")
    _copy_or_move(source, destination, overwrite=overwrite, move=True)
    audit_record = append_audit(
        {
            "action": "move_sample",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "overwrite": overwrite,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def quarantine_sample(path: str, overwrite: bool = False) -> dict[str, Any]:
    """把 samples 下样本移入 samples\\_quarantine。"""
    source = _resolve_sample_path(path)
    if is_relative_to(source, SAMPLE_QUARANTINE_DIR.resolve()):
        raise ToolError("sample is already in quarantine")
    relative_parent = _relative_to_samples(source.parent)
    destination = ensure_under(
        (SAMPLE_QUARANTINE_DIR / relative_parent / source.name).resolve(),
        [SAMPLES_DIR],
        "quarantine path",
    )
    _copy_or_move(source, destination, overwrite=overwrite, move=True)
    audit_record = append_audit(
        {
            "action": "quarantine_sample",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "overwrite": overwrite,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=DISCARDS, profiles=OPS_ONLY)
def delete_sample(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除 samples 下样本；默认 dry_run=True。

    dry_run=True（默认）只报告将要删除什么，不动任何文件。传 dry_run=False 才真删 ——
    **文件从磁盘移除，无法从本工具恢复**（仓库外的备份不算）。删除动作写入 mutation audit log。
    删除前如需保留证据，先用 quarantine_sample 移入 samples/_quarantine。"""
    source = _resolve_sample_path(path)
    if is_relative_to(source, SAMPLE_QUARANTINE_DIR.resolve()):
        target_class = "quarantine_sample"
    else:
        target_class = "sample"
    sha256 = hashes(source)["sha256"]
    if not dry_run:
        source.unlink()
    audit_record = append_audit(
        {
            "action": "delete_sample",
            "status": "dry_run" if dry_run else "ok",
            "source_path": str(source),
            "target_class": target_class,
            "sha256": sha256,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "dry_run": dry_run,
        "deleted": not dry_run,
        "target_class": target_class,
        "sha256": sha256,
        "audit_log": str(audit_log_path()),
    }
