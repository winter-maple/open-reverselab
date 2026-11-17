from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from ..audit import append_audit, audit_log_path
from ..config import EXPORTS_ROOT, NOTES_DIR, PATCHES_DIR, PROJECTS_DIR, REPORTS_DIR, SCRIPTS_DIR
from ..errors import ToolError
from ..paths import anchor_path, ensure_under, is_junction_path, is_relative_to
from ..registry import _tool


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
    for allowed in ALLOWED_SCRIPT_OVERRIDE_DIRS:
        if is_relative_to(target, allowed.resolve()):
            return
    if target.parent == SCRIPTS_DIR.resolve():
        raise ToolError(f"refusing to {action} protected core script path: {target}")
    for protected in PROTECTED_SCRIPT_DIRS:
        if is_relative_to(target, protected.resolve()):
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


def _resolve_text_target(path: str, must_exist: bool = False) -> Path:
    if not path:
        raise ToolError("path is required")
    try:
        resolved = anchor_path(path).resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise ToolError(f"path does not exist: {path}") from exc
    ensure_under(resolved, TEXT_ROOTS, "workspace text path")
    if resolved.suffix.lower() not in TEXT_EXTENSIONS:
        allowed = ", ".join(sorted(TEXT_EXTENSIONS))
        raise ToolError(f"unsupported text extension: {resolved.suffix}; allowed: {allowed}")
    if must_exist and not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    return resolved


def _resolve_artifact_target(path: str, must_exist: bool = False) -> Path:
    if not path:
        raise ToolError("path is required")
    try:
        resolved = anchor_path(path).resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise ToolError(f"path does not exist: {path}") from exc
    ensure_under(resolved, ARTIFACT_ROOTS, "workspace artifact path")
    if any(resolved == r.resolve() for r in ARTIFACT_ROOTS):
        raise ToolError(f"refusing to operate on artifact root itself: {resolved}")
    if must_exist and not resolved.exists():
        raise ToolError(f"path does not exist: {resolved}")
    return resolved


@_tool()
def workspace_read_text(path: str, max_chars: int = 12000, offset: int = 0) -> dict[str, Any]:
    """读取 notes/reports/scripts/exports 下的文本文件内容，适合 AI 后续处理。

    只读，不修改任何文件。单次返回上限由 max_chars 控制（默认 12000 字符）。
    文件更长时用 offset 分段续读 —— 响应里的 next_offset 就是下一次的 offset，
    读到底时为 null。这主要是给 clip_response 溢出落盘的完整响应用的
    （exports/misc/spill/response-*.json，常有几百 KB）。
    路径必须落在白名单目录内，扩展名必须是文本类，越界或二进制拒绝。"""
    target = _resolve_text_target(path, must_exist=True)
    stat = target.stat()
    limit = max(1, max_chars)
    start = max(0, int(offset))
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


@_tool()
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

    before_content = target.read_text(encoding="utf-8", errors="replace") if existed_before else ""
    if normalized_mode == "replace":
        final_content = content
    elif normalized_mode == "append":
        final_content = before_content + content
    else:
        final_content = content + before_content

    target.write_text(final_content, encoding="utf-8")
    stat = target.stat()
    audit_record = append_audit(
        {
            "action": "workspace_write_text",
            "status": "ok",
            "path": str(target),
            "mode": normalized_mode,
            "existed_before": existed_before,
            "size_before": len(before_content.encode("utf-8")),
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


def _check_not_junction_mount(raw_path: str, action: str) -> None:
    raw_candidate = anchor_path(raw_path)
    if is_junction_path(raw_candidate):
        raise ToolError(f"refusing to {action} junction/symlink mount point directly: {raw_candidate}")


@_tool()
def workspace_copy_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """复制 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    source = _resolve_artifact_target(path, must_exist=True)
    destination = _resolve_artifact_target(destination_path, must_exist=False)
    _check_script_protection(destination, "overwrite")
    _check_not_same_or_nested(source, destination, "copy")
    if destination.exists():
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
        _check_not_junction_mount(destination_path, "overwrite")
    destination.parent.mkdir(parents=True, exist_ok=True)

    if source.is_dir():
        if destination.exists() and overwrite:
            if destination.is_dir():
                shutil.rmtree(destination)
            else:
                destination.unlink()
        shutil.copytree(source, destination)
        kind = "directory"
    else:
        if destination.exists() and destination.is_dir():
            if not overwrite:
                raise ToolError(f"destination already exists and is a directory: {destination}")
            shutil.rmtree(destination)
        shutil.copy2(source, destination)
        kind = "file"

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


@_tool()
def workspace_move_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """移动或重命名 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    _check_not_junction_mount(path, "move")
    source = _resolve_artifact_target(path, must_exist=True)
    _check_script_protection(source, "move")
    destination = _resolve_artifact_target(destination_path, must_exist=False)
    _check_script_protection(destination, "overwrite")
    _check_not_same_or_nested(source, destination, "move")
    if destination.exists():
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
        _check_not_junction_mount(destination_path, "overwrite")
        if destination.is_dir():
            shutil.rmtree(destination)
        else:
            destination.unlink()
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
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


@_tool()
def workspace_delete_artifact(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除 notes/reports/scripts/exports/patches/projects 下的文件或目录；默认 dry_run=True。

dry_run=True（默认）只报告将要删除什么，不动任何文件。传 dry_run=False 才真删 ——
**手写的 notes/ 与 reports/ 同样在删除范围内，且无法从本工具恢复**。
这是本仓库唯一能删掉人工产物的工具；删除前确认目标不是唯一的分析记录。
越界路径拒绝；删除动作写入 audit log。"""
    _check_not_junction_mount(path, "delete")
    target = _resolve_artifact_target(path, must_exist=True)
    _check_script_protection(target, "delete")
    kind = "directory" if target.is_dir() else "file"
    if not dry_run:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()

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
