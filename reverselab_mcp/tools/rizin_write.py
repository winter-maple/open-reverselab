from __future__ import annotations

import os
import re
import shutil
import stat
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.patch import parse_hex_bytes as _core_parse_hex_bytes
from reverselab_core.winlinks import is_reparse_point

from ..audit import append_audit, audit_log_path
from .. import config as _config
from ..config import PATCHES_DIR
from ..errors import ToolError
from ..paths import anchor_path, check_tool, ensure_under, resolve_file, resolve_patch_output
from ..runner import run
from ..utils import slug
from .triage import hashes
from ..registry import _tool
from ..effects import MUTATES_ARTIFACT_COPY_WITH_PROCESS, READS_WITH_IDEMPOTENT_PROCESS
from ..profiles import SHARED_PATCHING

RIZIN_EXE: Path | None = None
RZ_ASM_EXE: Path | None = None


def _rizin_exe() -> Path:
    return RIZIN_EXE if RIZIN_EXE is not None else _config.get_rizin_exe()


def _rz_asm_exe() -> Path:
    return RZ_ASM_EXE if RZ_ASM_EXE is not None else _config.get_rz_asm_exe()


_ASM_FLAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:+-]*$")


def _validate_asm_flag(value: str, label: str, *, required: bool = False) -> str:
    cleaned = value.strip()
    if not cleaned:
        if required:
            raise ToolError(f"{label} is required")
        return ""
    if cleaned.startswith("-"):
        raise ToolError(f"{label} must not start with '-' (option injection guard)")
    if not _ASM_FLAG_RE.fullmatch(cleaned):
        raise ToolError(f"invalid {label}: {value!r}")
    return cleaned


def _case_output(source: Path, case_name: str, suffix: str = "") -> Path:
    name = slug(case_name) if case_name else f"{slug(source.stem)}_rizin_patch"
    filename = f"{source.stem}{suffix or '.patched'}{source.suffix}"
    return ensure_under(PATCHES_DIR / name / filename, [PATCHES_DIR], "rizin patch output")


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


def _resolve_write_destination(source: Path, output_path: str, case_name: str, overwrite: bool, suffix: str = "") -> Path:
    if output_path:
        raw_out = anchor_path(output_path)
        if is_reparse_point(raw_out):
            raise ToolError(f"refusing to write rizin patch output to symlink/reparse point: {raw_out}")
        destination = resolve_patch_output(output_path)
    else:
        destination = _case_output(source, case_name, suffix)
    if _is_same_target_file(source, destination):
        raise ToolError(f"source and destination resolve to the same file: {destination}")
    if destination.exists() and destination.is_dir():
        raise ToolError(f"destination must be a file path: {destination}")
    if destination.exists() and not overwrite:
        raise ToolError(f"destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def _copy_to_output(source: Path, output_path: str, case_name: str, overwrite: bool, suffix: str = "") -> Path:
    destination = _resolve_write_destination(source, output_path, case_name, overwrite, suffix)
    shutil.copyfile(source, destination)
    try:
        os.chmod(destination, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    return destination


def _normalize_hex_bytes(new_bytes_hex: str) -> str:
    try:
        return _core_parse_hex_bytes(new_bytes_hex).hex().upper()
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _read_old_bytes(path: Path, offset: int, size: int) -> str:
    with path.open("rb") as f:
        f.seek(offset)
        return f.read(size).hex().upper()


def _run_rizin_write(path: Path, offset: int, command: str, timeout: int) -> dict[str, Any]:
    rizin = _rizin_exe()
    check_tool(rizin, "rizin")
    if isinstance(offset, bool) or offset < 0:
        raise ToolError("offset must be a non-negative integer")
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    args = [str(rizin), "-n", "-q", "-w", "-c", f"s {offset}; {command}", str(path)]
    code, stdout, stderr = run(args, timeout=max(5, timeout))
    if code != 0 or "ERROR:" in stderr.upper():
        raise ToolError(f"rizin write failed: returncode={code}; stderr={stderr or stdout}")
    return {
        "args": args,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
    }


@_tool(effects=MUTATES_ARTIFACT_COPY_WITH_PROCESS, profiles=SHARED_PATCHING)
def rizin_write_bytes(
    path: str,
    offset: int,
    new_bytes_hex: str,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """使用 Rizin raw write 在 patches 副本上写入十六进制字节。"""
    source = resolve_file(path)
    if isinstance(offset, bool) or offset < 0:
        raise ToolError("offset must be a non-negative integer")
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    compact = _normalize_hex_bytes(new_bytes_hex)
    write_len = len(compact) // 2
    size = source.stat().st_size
    if offset > size or offset + write_len > size:
        raise ToolError(f"write range [{offset}, {offset + write_len}) exceeds file size {size}")
    check_tool(_rizin_exe(), "rizin")
    destination = _resolve_write_destination(
        source, output_path, case_name or f"{source.stem}_rizin_wx_{offset:x}", overwrite
    )
    staged = destination.parent / f".{destination.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    shutil.copyfile(source, staged)
    try:
        os.chmod(staged, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    try:
        old_bytes_hex = _read_old_bytes(staged, offset, write_len)
        run_result = _run_rizin_write(staged, offset, f"wx {compact}", timeout)
        os.replace(staged, destination)
    finally:
        _safe_unlink(staged)
    patched_hashes = hashes(destination)
    audit_record = append_audit(
        {
            "action": "rizin_write_bytes",
            "status": "ok",
            "source_path": str(source),
            "destination_path": str(destination),
            "offset": offset,
            "old_bytes_hex": old_bytes_hex,
            "new_bytes_hex": compact,
            "patched_hashes": patched_hashes,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "source_path": str(source),
        "destination_path": str(destination),
        "offset": offset,
        "offset_hex": f"0x{offset:X}",
        "old_bytes_hex": old_bytes_hex,
        "new_bytes_hex": compact,
        "patched_hashes": patched_hashes,
        "rizin": run_result,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_PATCHING)
def rizin_assemble_bytes(
    assembly: str,
    arch: str = "x86",
    bits: int = 64,
    cpu: str = "",
    syntax: str = "",
) -> dict[str, Any]:
    """调用 rz-asm 把汇编文本转成机器码。"""
    rz_asm = _rz_asm_exe()
    check_tool(rz_asm, "rz-asm")
    cleaned = assembly.strip()
    if not cleaned:
        raise ToolError("assembly is required")
    if cleaned.startswith("-"):
        raise ToolError("assembly must not start with '-' (option injection guard)")
    arch_val = _validate_asm_flag(arch, "arch", required=True)
    cpu_val = _validate_asm_flag(cpu, "cpu")
    syntax_val = _validate_asm_flag(syntax, "syntax")
    if isinstance(bits, bool) or bits <= 0:
        raise ToolError("bits must be a positive integer")
    args = [str(rz_asm), "-a", arch_val, "-b", str(bits)]
    if cpu_val:
        args.extend(["-c", cpu_val])
    if syntax_val:
        args.extend(["-s", syntax_val])
    args.append(cleaned)
    code, stdout, stderr = run(args, timeout=30)
    if code != 0 or not stdout.strip():
        raise ToolError(f"rz-asm failed: returncode={code}; stderr={stderr or stdout}")
    hex_bytes = "".join(stdout.split()).upper()
    try:
        raw = bytes.fromhex(hex_bytes)
    except ValueError as exc:
        raise ToolError(f"rz-asm returned non-hex output: {stdout}") from exc
    return {
        "arch": arch,
        "bits": bits,
        "cpu": cpu,
        "syntax": syntax,
        "assembly": assembly,
        "hex_bytes": hex_bytes,
        "size": len(raw),
        "args": args,
    }


@_tool(effects=MUTATES_ARTIFACT_COPY_WITH_PROCESS, profiles=SHARED_PATCHING)
def rizin_assemble_patch(
    path: str,
    offset: int,
    assembly: str,
    arch: str = "x86",
    bits: int = 64,
    cpu: str = "",
    syntax: str = "",
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """先用 rz-asm 汇编，再对 patches 副本做 patch。"""
    if isinstance(offset, bool) or offset < 0:
        raise ToolError("offset must be a non-negative integer")
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    assembled = rizin_assemble_bytes(assembly=assembly, arch=arch, bits=bits, cpu=cpu, syntax=syntax)
    result = rizin_write_bytes(
        path=path,
        offset=offset,
        new_bytes_hex=assembled["hex_bytes"],
        output_path=output_path,
        case_name=case_name or f"{Path(path).stem}_rizin_asm_{offset:x}",
        overwrite=overwrite,
        timeout=timeout,
    )
    audit_record = append_audit(
        {
            "action": "rizin_assemble_patch",
            "status": "ok",
            "source_path": result["source_path"],
            "destination_path": result["destination_path"],
            "offset": offset,
            "old_bytes_hex": result["old_bytes_hex"],
            "new_bytes_hex": result["new_bytes_hex"],
            "assembly": assembly,
            "arch": arch,
            "bits": bits,
            "cpu": cpu,
            "syntax": syntax,
            "assembled_hex": assembled["hex_bytes"],
            "rizin_write_operation_id": result["operation_id"],
        }
    )
    return {
        **result,
        "operation_id": audit_record["operation_id"],
        "rizin_write_operation_id": result["operation_id"],
        "assembly": assembly,
        "arch": arch,
        "bits": bits,
        "cpu": cpu,
        "syntax": syntax,
        "assembled_hex": assembled["hex_bytes"],
        "assembled_size": assembled["size"],
        "audit_log": str(audit_log_path()),
    }
