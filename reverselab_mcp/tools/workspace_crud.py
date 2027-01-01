from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import has_reparse_ancestor, is_reparse_point, safe_rmtree, safe_walk

from ..audit import append_audit, audit_log_path
from ..config import DATA_ROOT, EXPORTS_ROOT, NOTES_DIR, PATCHES_DIR, PROJECTS_DIR, REPORTS_DIR, REVERSE_ROOT, SCRIPTS_DIR
from ..errors import ToolError
from ..paths import (
    anchor_path,
    check_not_protected_ledger_or_audit,
    ensure_under,
    is_junction_path,
    is_relative_to,
    is_root_itself,
)
from ..registry import _tool
from ..effects import DISCARDS, READ_ONLY
from ..profiles import COMMON, OPS_ONLY


TEXT_ROOTS = [
    NOTES_DIR,
    REPORTS_DIR,
    SCRIPTS_DIR,
    EXPORTS_ROOT,
]

ARTIFACT_ROOTS = [
    NOTES_DIR,
    REPORTS_DIR,
    SCRIPTS_DIR,
    EXPORTS_ROOT,
    PATCHES_DIR,
    PROJECTS_DIR,
]

PROTECTED_SCRIPT_DIRS = [
    SCRIPTS_DIR / d
    for d in ("misc", "ctf-website", "_shared", "general", "electron", "android", "windows", "embedded")
]

ALLOWED_SCRIPT_OVERRIDE_DIRS = [
    SCRIPTS_DIR / "windows" / "debug",
    SCRIPTS_DIR / "windows" / "procmon",
    SCRIPTS_DIR / "frida",
    SCRIPTS_DIR / "crypto_replay",
]


def _check_script_protection(target: Path, action: str) -> None:
    resolved_target = target.resolve()
    scripts_root = SCRIPTS_DIR.resolve()
    if not is_relative_to(resolved_target, scripts_root):
        return
    if is_root_itself(resolved_target, ALLOWED_SCRIPT_OVERRIDE_DIRS):
        raise ToolError(f"refusing to {action} protected script directory itself: {target}")
    for allowed in ALLOWED_SCRIPT_OVERRIDE_DIRS:
        if is_relative_to(resolved_target, allowed.resolve()):
            return
    raise ToolError(f"refusing to {action} protected core script path: {target}")
TEXT_EXTENSIONS = {
    ".cmd",
    ".csv",
    ".java",
    ".js",
    ".json",
    ".md",
    ".ps1",
    ".py",
    ".sh",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
    ".yar",
}

MAX_WORKSPACE_TEXT_BYTES = 32 * 1024 * 1024  # 32 MiB cap before loading text into memory


def _resolve_text_target(path: str, must_exist: bool = False) -> Path:
    if not path:
        raise ToolError("path is required")
    if "\x00" in path:
        raise ToolError("path must not contain NUL bytes")
    anchored = anchor_path(path)
    ensure_under(anchored, TEXT_ROOTS, "workspace text path")
    try:
        resolved = anchored.resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise ToolError(f"path does not exist: {path}") from exc
    except (PermissionError, RuntimeError, OSError, ValueError) as exc:
        raise ToolError(f"cannot resolve path {path}: {exc}") from exc
    resolved = ensure_under(resolved, TEXT_ROOTS, "workspace text path")
    if resolved.suffix.lower() not in TEXT_EXTENSIONS:
        allowed = ", ".join(sorted(TEXT_EXTENSIONS))
        raise ToolError(f"unsupported text extension: {resolved.suffix}; allowed: {allowed}")
    if must_exist and not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    return resolved


def _resolve_artifact_target(path: str, must_exist: bool = False) -> Path:
    if not path:
        raise ToolError("path is required")
    if "\x00" in path:
        raise ToolError("path must not contain NUL bytes")
    anchored = anchor_path(path)
    preliminary = ensure_under(anchored, ARTIFACT_ROOTS, "workspace artifact path")
    if is_root_itself(preliminary, ARTIFACT_ROOTS):
        raise ToolError(f"refusing to operate on artifact root itself: {preliminary}")
    try:
        resolved = anchored.resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise ToolError(f"path does not exist: {path}") from exc
    except (PermissionError, RuntimeError, OSError, ValueError) as exc:
        raise ToolError(f"cannot resolve path {path}: {exc}") from exc
    resolved = ensure_under(resolved, ARTIFACT_ROOTS, "workspace artifact path")
    if is_root_itself(resolved, ARTIFACT_ROOTS):
        raise ToolError(f"refusing to operate on artifact root itself: {resolved}")
    if must_exist and not resolved.exists():
        raise ToolError(f"path does not exist: {resolved}")
    return resolved


def _safe_copytree(source: Path, destination: Path) -> None:
    """Copy a directory tree without following symlinks or NTFS junctions."""
    destination.mkdir(parents=True, exist_ok=True)
    for current, dirnames, filenames in safe_walk(source):
        current_path = Path(current)
        rel = current_path.relative_to(source)
        dest_dir = destination / rel if rel != Path(".") else destination
        dest_dir.mkdir(parents=True, exist_ok=True)
        for dname in dirnames:
            (dest_dir / dname).mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            src_file = current_path / fname
            if is_reparse_point(src_file):
                continue
            shutil.copy2(src_file, dest_dir / fname)


def _atomic_write_text(target: Path, content: str) -> None:
    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(target)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _remove_path(target: Path) -> None:
    if is_reparse_point(target) or is_junction_path(target):
        if os.name == "nt":
            try:
                os.rmdir(target)
                return
            except OSError:
                pass
        target.unlink()
    elif target.is_dir():
        safe_rmtree(target)
    else:
        target.unlink()


def _stash_for_overwrite(destination: Path) -> Path | None:
    if not destination.exists():
        return None
    backup = destination.parent / f".{destination.name}.bak.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    destination.rename(backup)
    return backup


def _restore_stash(backup: Path | None, destination: Path) -> None:
    if backup is None or not backup.exists():
        return
    try:
        if destination.exists():
            _remove_path(destination)
        backup.rename(destination)
    except OSError:
        pass


@_tool(effects=READ_ONLY, profiles=COMMON)
def workspace_read_text(path: str, max_chars: int = 12000, offset: int = 0) -> dict[str, Any]:
    """读取 notes/reports/scripts/exports 下的文本文件内容，适合 AI 后续处理。

    只读，不修改任何文件。单次返回上限由 max_chars 控制（默认 12000 字符）。
    文件更长时用 offset 分段续读 —— 响应里的 next_offset 就是下一次的 offset，
    读到底时为 null。这主要是给 clip_response 溢出落盘的完整响应用的
    （exports/misc/spill/response-*.json，常有几百 KB）。
    路径必须落在白名单目录内，扩展名必须是文本类，越界或二进制拒绝。"""
    if isinstance(max_chars, bool) or isinstance(offset, bool):
        raise ToolError("max_chars and offset must be integers")
    target = _resolve_text_target(path, must_exist=True)
    stat = target.stat()
    if stat.st_size > MAX_WORKSPACE_TEXT_BYTES:
        raise ToolError(
            f"file too large for workspace_read_text ({stat.st_size} bytes > "
            f"max {MAX_WORKSPACE_TEXT_BYTES} bytes): {target}"
        )
    limit = max(1, max_chars)
    start = max(0, offset)
    text = target.read_text(encoding="utf-8", errors="replace")
    total = len(text)
    window = text[start : start + limit]
    consumed = start + len(window)
    return {
        "path": str(target),
        "size": stat.st_size,
        "mtime": stat.st_mtime,
        "content": window,
        "offset": start,
        "total_chars": total,
        "returned_chars": len(window),
        "truncated": consumed < total,
        "next_offset": consumed if consumed < total else None,
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def workspace_write_text(
    path: str,
    content: str,
    mode: str = "replace",
    create_dirs: bool = True,
    overwrite: bool = True,
) -> dict[str, Any]:
    """在 notes/reports/scripts/exports 下创建或更新文本文件。"""
    target = _resolve_text_target(path, must_exist=False)
    _check_script_protection(target, "write")
    check_not_protected_ledger_or_audit(target, "write")
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"replace", "append", "prepend"}:
        raise ToolError("mode must be one of: replace, append, prepend")

    existed_before = target.exists()
    if existed_before and not target.is_file():
        raise ToolError(f"target exists and is not a file: {target}")
    if existed_before and not overwrite and normalized_mode == "replace":
        raise ToolError(f"target already exists and overwrite=False: {target}")

    if create_dirs:
        target.parent.mkdir(parents=True, exist_ok=True)
    elif not target.parent.exists():
        raise ToolError(f"parent directory does not exist: {target.parent}")

    if existed_before:
        before_size = target.stat().st_size
        if normalized_mode == "replace":
            final_content = content
        else:
            if before_size > MAX_WORKSPACE_TEXT_BYTES:
                raise ToolError(
                    f"file too large for workspace_write_text {normalized_mode} ({before_size} bytes > "
                    f"max {MAX_WORKSPACE_TEXT_BYTES} bytes): {target}"
                )
            before_content = target.read_text(encoding="utf-8", errors="replace")
            final_content = (
                before_content + content if normalized_mode == "append" else content + before_content
            )
    else:
        before_size = 0
        final_content = content

    _atomic_write_text(target, final_content)
    stat = target.stat()
    audit_record = append_audit(
        {
            "action": "workspace_write_text",
            "status": "ok",
            "path": str(target),
            "mode": normalized_mode,
            "existed_before": existed_before,
            "size_before": before_size,
            "size_after": stat.st_size,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "path": str(target),
        "mode": normalized_mode,
        "existed_before": existed_before,
        "size_after": stat.st_size,
        "audit_log": str(audit_log_path()),
    }


def _check_not_same_or_nested(source: Path, destination: Path, action: str) -> None:
    if source == destination:
        raise ToolError(f"refusing to {action} artifact onto itself: {source}")
    if source.is_dir() and is_relative_to(destination, source):
        raise ToolError(f"refusing to {action} directory into its own subtree: {destination}")


def _stop_at_for_reparse_check(raw_candidate: Path) -> Path | None:
    cand_norm = os.path.normcase(os.path.normpath(str(raw_candidate)))
    for boundary in (REVERSE_ROOT, DATA_ROOT):
        if boundary is None:
            continue
        b_norm = os.path.normcase(os.path.normpath(str(boundary)))
        if cand_norm == b_norm or cand_norm.startswith(b_norm + os.sep):
            return boundary
    for root in ARTIFACT_ROOTS:
        r_norm = os.path.normcase(os.path.normpath(str(root)))
        if cand_norm == r_norm or cand_norm.startswith(r_norm + os.sep):
            return root.parent
    return None


def _check_not_junction_mount(raw_path: str, action: str) -> None:
    raw_candidate = anchor_path(raw_path)
    stop_at = _stop_at_for_reparse_check(raw_candidate)
    if is_junction_path(raw_candidate) or has_reparse_ancestor(
        raw_candidate,
        stop_at=stop_at,
        check_fn=lambda p: is_junction_path(p) or is_reparse_point(p),
    ):
        raise ToolError(f"refusing to {action} junction/symlink mount point directly: {raw_candidate}")


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def workspace_copy_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """复制 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    source = _resolve_artifact_target(path, must_exist=True)
    destination = _resolve_artifact_target(destination_path, must_exist=False)
    _check_script_protection(destination, "overwrite")
    check_not_protected_ledger_or_audit(destination, "overwrite")
    _check_not_same_or_nested(source, destination, "copy")
    if destination.exists():
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
        _check_not_junction_mount(destination_path, "overwrite")
    destination.parent.mkdir(parents=True, exist_ok=True)

    backup: Path | None = None
    try:
        if destination.exists() and overwrite:
            backup = _stash_for_overwrite(destination)
        if source.is_dir():
            _safe_copytree(source, destination)
            kind = "directory"
        else:
            shutil.copy2(source, destination)
            kind = "file"
    except BaseException:
        _restore_stash(backup, destination)
        raise
    else:
        if backup is not None and backup.exists():
            _remove_path(backup)

    audit_record = append_audit(
        {
            "action": "workspace_copy_artifact",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "kind": kind,
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "kind": kind,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False}, profiles=OPS_ONLY)
def workspace_move_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """移动或重命名 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    _check_not_junction_mount(path, "move")
    source = _resolve_artifact_target(path, must_exist=True)
    _check_script_protection(source, "move")
    check_not_protected_ledger_or_audit(source, "move")
    destination = _resolve_artifact_target(destination_path, must_exist=False)
    _check_script_protection(destination, "overwrite")
    check_not_protected_ledger_or_audit(destination, "overwrite")
    _check_not_same_or_nested(source, destination, "move")
    backup: Path | None = None
    if destination.exists():
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
        _check_not_junction_mount(destination_path, "overwrite")
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        if destination.exists() and overwrite:
            backup = _stash_for_overwrite(destination)
        shutil.move(str(source), str(destination))
    except BaseException:
        _restore_stash(backup, destination)
        raise
    else:
        if backup is not None and backup.exists():
            _remove_path(backup)
    kind = "directory" if destination.is_dir() else "file"

    audit_record = append_audit(
        {
            "action": "workspace_move_artifact",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "kind": kind,
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "kind": kind,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=DISCARDS, profiles=OPS_ONLY)
def workspace_delete_artifact(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除 notes/reports/scripts/exports/patches/projects 下的文件或目录；默认 dry_run=True。

dry_run=True（默认）只报告将要删除什么，不动任何文件。传 dry_run=False 才真删 ——
**手写的 notes/ 与 reports/ 同样在删除范围内，且无法从本工具恢复**。
这是本仓库唯一能删掉人工产物的工具；删除前确认目标不是唯一的分析记录。
越界路径拒绝；删除动作写入 audit log。"""
    _check_not_junction_mount(path, "delete")
    target = _resolve_artifact_target(path, must_exist=True)
    _check_script_protection(target, "delete")
    check_not_protected_ledger_or_audit(target, "delete")
    kind = "directory" if target.is_dir() else "file"
    if not dry_run:
        _remove_path(target)

    audit_record = append_audit(
        {
            "action": "workspace_delete_artifact",
            "status": "dry_run" if dry_run else "ok",
            "target_path": str(target),
            "kind": kind,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "target_path": str(target),
        "kind": kind,
        "dry_run": dry_run,
        "deleted": not dry_run,
        "audit_log": str(audit_log_path()),
    }
