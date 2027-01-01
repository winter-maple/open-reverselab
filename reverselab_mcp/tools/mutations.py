from __future__ import annotations

import os
import re
import shutil
import stat
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.patch import parse_hex_bytes as _core_parse_hex_bytes
from reverselab_core.winlinks import has_reparse_ancestor, is_reparse_point, safe_rmtree, safe_walk

from ..audit import append_audit, audit_log_path, read_audit_tail
from ..config import DATA_ROOT, GENERATED_ROOTS, PATCHES_DIR, PROJECTS_DIR, REPORTS_DIR, REVERSE_ROOT
from ..errors import ToolError
from ..paths import (
    anchor_path,
    check_not_protected_ledger_or_audit,
    ensure_under,
    is_junction_path,
    resolve_file,
    resolve_generated_artifact,
    resolve_patch_output,
)
from ..pe import address_to_offset
from ..utils import slug
from .triage import hashes
from ..registry import _tool
from ..effects import DISCARDS, MUTATES_ARTIFACT_COPY, READ_ONLY
from ..profiles import OPS_ONLY, PE_FULL_ONLY, SHARED_PATCHING
from ..schemas import PeAddressToOffsetResult, SearchPatternResult


def _hash_or_none(path: Path) -> dict[str, Any] | None:
    if path.exists() and path.is_file():
        return hashes(path)
    return None


def _case_dir(source: Path, case_name: str = "") -> Path:
    source_hash = hashes(source)["sha256"][:12]
    name = slug(case_name) if case_name else f"{slug(source.stem)}_{source_hash}"
    return ensure_under(PATCHES_DIR / name, [PATCHES_DIR], "patch case dir")


def _strip_win_ext(raw: str) -> str:
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def _is_same_target_file(source: Path, destination: Path) -> bool:
    try:
        if source.exists() and destination.exists():
            return os.path.samefile(source, destination)
    except OSError:
        pass
    s_norm = os.path.normcase(os.path.normpath(_strip_win_ext(str(source.resolve()))))
    d_norm = os.path.normcase(os.path.normpath(_strip_win_ext(str(destination.resolve()))))
    return s_norm == d_norm


def _stage_writable_copy(source: Path, staged: Path) -> None:
    shutil.copyfile(source, staged)
    try:
        os.chmod(staged, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def _safe_unlink(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _copy_file(source: Path, destination: Path, overwrite: bool) -> None:
    if destination.exists():
        if destination.is_dir():
            raise ToolError(f"destination must be a file path: {destination}")
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    try:
        os.chmod(destination, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


@_tool(effects=MUTATES_ARTIFACT_COPY, profiles=SHARED_PATCHING)
def copy_sample_to_patches(path: str, case_name: str = "", output_name: str = "", overwrite: bool = False) -> dict[str, Any]:
    """复制样本到 patches 目录，原始样本不变，并写入 audit log。"""
    source = resolve_file(path)
    destination_dir = _case_dir(source, case_name)
    destination = destination_dir / (slug(output_name) if output_name else source.name)
    if _is_same_target_file(source, destination):
        raise ToolError(f"source and destination are identical: {destination}")
    _copy_file(source, destination, overwrite=overwrite)

    source_hashes = hashes(source)
    destination_hashes = hashes(destination)
    audit_record = append_audit(
        {
            "action": "copy_sample_to_patches",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "source_hashes": source_hashes,
            "destination_hashes": destination_hashes,
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "source_hashes": source_hashes,
        "destination_hashes": destination_hashes,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=MUTATES_ARTIFACT_COPY, profiles=SHARED_PATCHING)
def patch_bytes(
    path: str,
    offset: int,
    new_bytes_hex: str,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """复制输入文件到 patches 后修改指定 offset 的字节；不原地修改样本。

**原样本一个字节都不动** —— 先把输入复制到 patches/<case>/ 下的副本，再在副本上写字节。
offset 是文件偏移（不是 RVA/VA），越界即报错。new_bytes_hex 是十六进制串，长度不限。
副本名可复现，重复调用会按 overwrite 决定是否覆盖既有副本。
改动写入 mutation audit log，可用 generate_patch_report 汇总。"""
    source = resolve_file(path)
    if isinstance(offset, bool) or offset < 0:
        raise ToolError("offset must be a non-negative integer")

    new_bytes = _parse_hex_bytes(new_bytes_hex)

    source_size = source.stat().st_size
    if offset + len(new_bytes) > source_size:
        raise ToolError(f"patch exceeds file size: offset={offset}, length={len(new_bytes)}, size={source_size}")

    if output_path:
        raw_out = anchor_path(output_path)
        if is_reparse_point(raw_out):
            raise ToolError(f"refusing to write patch output to symlink/reparse point: {raw_out}")
        destination = resolve_patch_output(output_path)
    else:
        destination_dir = _case_dir(source, case_name or f"{source.stem}_patch_{offset:x}")
        destination = destination_dir / f"{source.stem}.patched{source.suffix}"

    if _is_same_target_file(source, destination):
        raise ToolError(f"source and destination are identical: {destination}")
    if destination.exists():
        if destination.is_dir():
            raise ToolError(f"destination must be a file path: {destination}")
        if not overwrite:
            raise ToolError(f"destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staged = destination.parent / f".{destination.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    _stage_writable_copy(source, staged)
    try:
        with staged.open("r+b") as f:
            f.seek(offset)
            old_bytes = f.read(len(new_bytes))
            f.seek(offset)
            f.write(new_bytes)
        os.replace(staged, destination)
    finally:
        _safe_unlink(staged)

    source_hashes = hashes(source)
    patched_hashes = hashes(destination)
    audit_record = append_audit(
        {
            "action": "patch_bytes",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "offset": offset,
            "old_bytes_hex": old_bytes.hex().upper(),
            "new_bytes_hex": new_bytes.hex().upper(),
            "source_hashes": source_hashes,
            "patched_hashes": patched_hashes,
            "overwrite": overwrite,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "offset": offset,
        "old_bytes_hex": old_bytes.hex().upper(),
        "new_bytes_hex": new_bytes.hex().upper(),
        "source_hashes": source_hashes,
        "patched_hashes": patched_hashes,
        "audit_log": str(audit_log_path()),
    }


def _parse_pattern(pattern: str) -> tuple[list[int], list[bool]]:
    tokens = pattern.replace(",", " ").split()
    if not tokens:
        raise ToolError("pattern is required")
    if len(tokens) == 1 and len(tokens[0]) > 2 and len(tokens[0]) % 2 == 0:
        raw = tokens[0]
        pairs = [raw[i:i + 2] for i in range(0, len(raw), 2)]
        if all(p == "??" or all(ch in "0123456789abcdefABCDEF" for ch in p) for p in pairs):
            tokens = pairs
    values = []
    masks = []
    for token in tokens:
        if token in ("?", "??", "**"):
            values.append(0)
            masks.append(False)
            continue
        if len(token) != 2:
            raise ToolError(f"invalid pattern token: {token}")
        try:
            values.append(int(token, 16))
        except ValueError as exc:
            raise ToolError(f"invalid pattern token: {token}") from exc
        masks.append(True)
    return values, masks


def _parse_hex_bytes(hex_text: str) -> bytes:
    try:
        return _core_parse_hex_bytes(hex_text)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _compile_pattern_regex(values: list[int], masks: list[bool]) -> re.Pattern[bytes]:
    parts = [
        re.escape(bytes([expected])) if mask else b"."
        for expected, mask in zip(values, masks, strict=True)
    ]
    return re.compile(b"".join(parts), re.DOTALL)


@_tool(effects=READ_ONLY, profiles=SHARED_PATCHING)
def search_pattern(path: str, pattern: str, start_offset: int = 0, max_matches: int = 50) -> SearchPatternResult:
    """按十六进制 pattern 搜索文件，支持 ?? 通配。"""
    import mmap

    source = resolve_file(path)
    if isinstance(start_offset, bool) or start_offset < 0:
        raise ToolError("start_offset must be a non-negative integer")
    if isinstance(max_matches, bool):
        raise ToolError("max_matches must be an integer")
    values, masks = _parse_pattern(pattern)
    pattern_len = len(values)
    pattern_re = _compile_pattern_regex(values, masks)

    matches: list[Any] = []
    limit = max(0, max_matches)
    file_size = source.stat().st_size
    end = file_size - pattern_len
    if limit > 0 and file_size > 0 and start_offset <= end:
        with source.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            pos = start_offset
            while pos <= end:
                m = pattern_re.search(mm, pos)
                if m is None:
                    break
                offset = m.start()
                matches.append(
                    {
                        "offset": offset,
                        "offset_hex": f"0x{offset:X}",
                        "matched_bytes_hex": mm[offset:offset + pattern_len].hex().upper(),
                    }
                )
                if len(matches) >= limit:
                    break
                pos = offset + 1
    return {
        "path": str(source),
        "pattern": pattern,
        "pattern_length": pattern_len,
        "start_offset": start_offset,
        "matches": matches,
        "matches_returned": len(matches),
    }


@_tool(effects=MUTATES_ARTIFACT_COPY, profiles=SHARED_PATCHING)
def patch_pattern(
    path: str,
    pattern: str,
    new_bytes_hex: str,
    occurrence: int = 0,
    require_unique: bool = False,
    start_offset: int = 0,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """按十六进制 pattern 定位后 patch 副本字节；pattern 支持 ?? 通配。"""
    source = resolve_file(path)
    values, _ = _parse_pattern(pattern)
    new_bytes = _parse_hex_bytes(new_bytes_hex)
    if len(new_bytes) != len(values):
        raise ToolError(f"new bytes length ({len(new_bytes)}) must equal pattern length ({len(values)})")
    if isinstance(occurrence, bool) or occurrence < 0:
        raise ToolError("occurrence must be a non-negative integer")
    if isinstance(start_offset, bool) or start_offset < 0:
        raise ToolError("start_offset must be a non-negative integer")

    if require_unique:
        if occurrence != 0:
            raise ToolError("occurrence must be 0 when require_unique=True")
        all_matches = search_pattern(str(source), pattern, start_offset=start_offset, max_matches=2)["matches"]
        if len(all_matches) != 1:
            raise ToolError(f"require_unique=True expected exactly 1 match, got {len(all_matches)}")
        match = all_matches[0]
    else:
        matches = search_pattern(str(source), pattern, start_offset=start_offset, max_matches=occurrence + 1)["matches"]
        if len(matches) <= occurrence:
            raise ToolError(f"pattern occurrence not found: occurrence={occurrence}, matches={len(matches)}")
        match = matches[occurrence]

    result = patch_bytes(
        str(source),
        offset=match["offset"],
        new_bytes_hex=new_bytes_hex,
        output_path=output_path,
        case_name=case_name or f"{source.stem}_pattern_{match['offset']:x}",
        overwrite=overwrite,
    )
    if "error" in result:
        return result

    audit_record = append_audit(
        {
            "action": "patch_pattern",
            "status": "ok",
            "source_path": str(source),
            "destination_path": result.get("destination_path"),
            "pattern": pattern,
            "occurrence": occurrence,
            "require_unique": require_unique,
            "offset": match["offset"],
            "matched_bytes_hex": match["matched_bytes_hex"],
            "old_bytes_hex": result.get("old_bytes_hex"),
            "new_bytes_hex": result.get("new_bytes_hex"),
            "patch_bytes_operation_id": result.get("operation_id"),
        }
    )
    return {
        **result,
        "operation_id": audit_record["operation_id"],
        "patch_bytes_operation_id": result.get("operation_id"),
        "pattern": pattern,
        "occurrence": occurrence,
        "require_unique": require_unique,
        "offset": match["offset"],
        "offset_hex": match["offset_hex"],
        "matched_bytes_hex": match["matched_bytes_hex"],
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READ_ONLY, profiles=PE_FULL_ONLY)
def pe_address_to_offset(path: str, address: str, address_type: str = "auto") -> PeAddressToOffsetResult:
    """将 PE 的 file offset/RVA/VA 映射为文件偏移。"""
    source = resolve_file(path)
    mapping: Any = address_to_offset(source, address, address_type)
    return {
        "path": str(source),
        **mapping,
        "file_offset_hex": f"0x{mapping['file_offset']:X}",
        "rva_hex": f"0x{mapping['rva']:X}" if "rva" in mapping else "",
        "image_base_hex": f"0x{mapping['image_base']:X}",
    }


@_tool(effects=MUTATES_ARTIFACT_COPY, profiles=PE_FULL_ONLY)
def patch_pe_bytes(
    path: str,
    address: str,
    new_bytes_hex: str,
    address_type: str = "auto",
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """按 PE file offset/RVA/VA 定位后 patch 副本字节；不原地修改样本。

**原样本一个字节都不动** —— 复制到 patches/ 后在副本上改。address_type 决定 address 怎么解释：
"auto" 按取值猜，"file" / "rva" / "va" 强制指定。VA 需要读 PE 的 ImageBase 才能换算，
所以对已映射/未映射的地址语义不同 —— 拿不准时先用 pe_address_to_offset 验证换算结果。
改动写入 mutation audit log。"""
    source = resolve_file(path)
    new_bytes = _parse_hex_bytes(new_bytes_hex)
    mapping = address_to_offset(source, address, address_type)
    max_raw = mapping.get("max_contiguous_raw_bytes")
    if isinstance(max_raw, int) and len(new_bytes) > max_raw:
        raise ToolError(
            f"patch length ({len(new_bytes)} bytes) exceeds contiguous raw section data "
            f"({max_raw} bytes remaining in {mapping.get('section', 'section')})"
        )
    result = patch_bytes(
        str(source),
        offset=mapping["file_offset"],
        new_bytes_hex=new_bytes_hex,
        output_path=output_path,
        case_name=case_name or f"{source.stem}_{mapping['address_type']}_{mapping['address']:x}",
        overwrite=overwrite,
    )
    if "error" in result:
        return result

    audit_record = append_audit(
        {
            "action": "patch_pe_bytes",
            "status": "ok",
            "source_path": str(source),
            "destination_path": result.get("destination_path"),
            "address": mapping["address"],
            "address_type": mapping["address_type"],
            "rva": mapping.get("rva"),
            "file_offset": mapping["file_offset"],
            "section": mapping.get("section", ""),
            "new_bytes_hex": result.get("new_bytes_hex"),
            "old_bytes_hex": result.get("old_bytes_hex"),
            "patch_bytes_operation_id": result.get("operation_id"),
        }
    )
    return {
        **result,
        "operation_id": audit_record["operation_id"],
        "patch_bytes_operation_id": result.get("operation_id"),
        "address": mapping["address"],
        "address_type": mapping["address_type"],
        "address_hex": f"0x{mapping['address']:X}",
        "rva": mapping.get("rva"),
        "rva_hex": f"0x{mapping['rva']:X}" if "rva" in mapping else "",
        "file_offset": mapping["file_offset"],
        "file_offset_hex": f"0x{mapping['file_offset']:X}",
        "section": mapping.get("section", ""),
        "image_base": mapping["image_base"],
        "image_base_hex": f"0x{mapping['image_base']:X}",
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READ_ONLY, profiles=OPS_ONLY)
def list_generated_artifacts(root: str = "patches", limit: int = 100) -> dict[str, Any]:
    """列出 exports/patches/projects/reports 中的工具生成物。"""
    root_map = {
        "exports": GENERATED_ROOTS[0],
        "patches": PATCHES_DIR,
        "projects": PROJECTS_DIR,
        "reports": REPORTS_DIR,
    }
    base = root_map.get(root.lower())
    if base is None:
        raise ToolError(f"unknown root: {root}; expected one of: {', '.join(root_map)}")
    if not base.exists():
        return {
            "root": str(base),
            "artifacts": [],
            "artifacts_returned": 0,
        }

    def _safe_mtime(item: Path) -> float:
        try:
            return item.stat().st_mtime
        except OSError:
            return 0.0

    discovered: list[Path] = []
    for current, dirnames, filenames in safe_walk(base):
        current_path = Path(current)
        for name in dirnames:
            discovered.append(current_path / name)
        for name in filenames:
            discovered.append(current_path / name)

    items = []
    for path in sorted(discovered, key=_safe_mtime, reverse=True):
        if len(items) >= max(0, limit):
            break
        try:
            stat = path.stat()
        except OSError:
            continue
        items.append(
            {
                "path": str(path),
                "name": path.name,
                "type": "directory" if path.is_dir() else "file",
                "size": stat.st_size if path.is_file() else None,
                "mtime": stat.st_mtime,
            }
        )
    return {
        "root": str(base),
        "artifacts": items,
        "artifacts_returned": len(items),
    }


def _stop_at_for_generated(raw_candidate: Path) -> Path | None:
    cand_norm = os.path.normcase(os.path.normpath(str(raw_candidate)))
    for boundary in (REVERSE_ROOT, DATA_ROOT):
        if boundary is None:
            continue
        b_norm = os.path.normcase(os.path.normpath(str(boundary)))
        if cand_norm == b_norm or cand_norm.startswith(b_norm + os.sep):
            return boundary
    for root in GENERATED_ROOTS:
        r_norm = os.path.normcase(os.path.normpath(str(root)))
        if cand_norm == r_norm or cand_norm.startswith(r_norm + os.sep):
            return root.parent
    return None


@_tool(effects=DISCARDS, profiles=OPS_ONLY)
def delete_generated_artifact(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除工具生成目录内的文件/目录；默认 dry_run=True。

dry_run=True（默认）只报告将要删除什么。传 dry_run=False 才真删 ——
**exports/patches/projects/reports 下的产物会被移除，无法从本工具恢复**。
只允许删除工具生成目录内的路径，越界拒绝。删除动作写入 audit log。
若要保留某次分析的产物，先复制到 notes/ 或别处再删。"""
    raw_candidate = anchor_path(path)
    stop_at = _stop_at_for_generated(raw_candidate)
    if is_junction_path(raw_candidate) or has_reparse_ancestor(
        raw_candidate,
        stop_at=stop_at,
        check_fn=lambda p: is_junction_path(p) or is_reparse_point(p),
    ):
        raise ToolError(f"refusing to delete junction/symlink mount point directly: {raw_candidate}")
    target = resolve_generated_artifact(path)
    check_not_protected_ledger_or_audit(target, "delete")
    before_hashes = _hash_or_none(target)
    target_type = "directory" if target.is_dir() else "file"

    if not dry_run:
        if target.is_dir():
            safe_rmtree(target)
        else:
            target.unlink()

    audit_record = append_audit(
        {
            "action": "delete_generated_artifact",
            "status": "dry_run" if dry_run else "ok",
            "target_path": str(target),
            "target_type": target_type,
            "before_hashes": before_hashes,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "target_path": str(target),
        "target_type": target_type,
        "dry_run": dry_run,
        "deleted": not dry_run,
        "before_hashes": before_hashes,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READ_ONLY, profiles=OPS_ONLY)
def mutation_audit_tail(limit: int = 50) -> dict[str, Any]:
    """读取 mutation audit log 尾部记录。"""
    return read_audit_tail(limit)
