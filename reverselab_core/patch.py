"""Zero-dependency Copy-on-Write (CoW) binary & PE patch engine.

Strictly preserves the original sample on disk:
  - Refuses in-place overwrites (`output_path == sample_path`).
  - Supports raw file offsets as well as PE RVA/VA resolution via `address_to_offset`.
  - Supports fail-closed `--verify-orig` byte verification before writing.
  - Uses atomic staged write (`tmp` + `os.replace`) and re-hashes the source after write
    to prove `original_untouched=True`, emitting a deterministic `evidence_id`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Any

from .adapters.pe.address import address_to_offset
from .winlinks import _strip_win_extended_prefix, _unlink_regular_file, is_reparse_point

_HASH_CHUNK_BYTES = 1024 * 1024


def parse_int_or_hex(value: int | str, label: str = "offset") -> int:
    """Parse a non-negative integer or `0x...` hex string, rejecting booleans."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer or hex string, not bool")
    if isinstance(value, int):
        parsed = value
    else:
        text = value.strip()
        if not text:
            raise ValueError(f"{label} is required")
        try:
            parsed = int(text, 16) if text.lower().startswith("0x") else int(text, 0)
        except ValueError as exc:
            raise ValueError(f"invalid {label}: {value!r}") from exc
    if parsed < 0:
        raise ValueError(f"{label} must be >= 0, got {parsed}")
    return parsed


def parse_hex_bytes(raw: str, label: str = "patch_hex") -> bytes:
    """Parse a non-empty even-length hex string (spaces/commas/0x prefixes tolerated per token)."""
    tokens = raw.replace(",", " ").split()
    if not tokens:
        raise ValueError(f"{label} must contain a non-empty even number of hex digits")
    parts: list[str] = []
    for tok in tokens:
        if tok.lower().startswith("0x"):
            body = tok[2:]
            if not body or len(body) % 2 != 0:
                raise ValueError(
                    f"invalid {label} token {tok!r}: 0x-prefixed hex tokens must have an even number of digits"
                )
            parts.append(body)
        else:
            parts.append(tok)
    compact = "".join(parts)
    if not compact or len(compact) % 2 != 0:
        raise ValueError(f"{label} must contain a non-empty even number of hex digits")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise ValueError(f"invalid {label}: {raw!r}") from exc


def _is_same_target_file(source: Path, dest: Path) -> bool:
    """Return True if `dest` refers to the same file as `source` (including Windows `\\\\?\\` & case aliases)."""
    if dest == source:
        return True
    s_norm = os.path.normcase(os.path.normpath(_strip_win_extended_prefix(str(source))))
    d_norm = os.path.normcase(os.path.normpath(_strip_win_extended_prefix(str(dest))))
    if s_norm == d_norm:
        return True
    try:
        if dest.exists() and os.path.samefile(source, dest):
            return True
    except OSError:
        pass
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_with_overlay(path: Path, offset: int, patch_bytes: bytes) -> str:
    """Stream-hash `path` as if `patch_bytes` replaced `[offset, offset + len)` without touching disk."""
    h = hashlib.sha256()
    end = offset + len(patch_bytes)
    pos = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            chunk_end = pos + len(chunk)
            if chunk_end <= offset or pos >= end:
                h.update(chunk)
            else:
                buf = bytearray(chunk)
                ov_start = max(pos, offset)
                ov_end = min(chunk_end, end)
                buf[ov_start - pos : ov_end - pos] = patch_bytes[ov_start - offset : ov_end - offset]
                h.update(buf)
            pos = chunk_end
    return h.hexdigest()


def apply_cow_patch(
    sample_path: Path | str,
    output_path: Path | str | None = None,
    *,
    offset: int | str | None = None,
    rva: int | str | None = None,
    va: int | str | None = None,
    patch_hex: str,
    expected_orig_hex: str = "",
    overwrite: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Patch a copy of `sample_path` at `offset`, PE `rva`, or PE `va` without mutating the original."""
    specified = [name for name, val in (("offset", offset), ("rva", rva), ("va", va)) if val is not None]
    if len(specified) != 1:
        raise ValueError("specify exactly one of offset, rva, or va")

    source = Path(sample_path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(f"sample not found: {source}")

    new_bytes = parse_hex_bytes(patch_hex, "patch_hex")
    expected_bytes = parse_hex_bytes(expected_orig_hex, "expected_orig_hex") if expected_orig_hex.strip() else b""
    if expected_bytes and len(expected_bytes) != len(new_bytes):
        raise ValueError(
            f"expected_orig_hex length ({len(expected_bytes)} bytes) must match patch_hex length ({len(new_bytes)} bytes)"
        )

    section = ""
    resolved_rva: int | None = None
    resolved_va: int | None = None
    image_base: int | None = None
    max_contiguous_raw: int | None = None
    if offset is not None:
        file_offset = parse_int_or_hex(offset, "offset")
        address_type = "file_offset"
    elif rva is not None:
        mapping = address_to_offset(source, rva, "rva")
        file_offset = int(mapping["file_offset"])
        address_type = "rva"
        resolved_rva = int(mapping["rva"])
        image_base = int(mapping["image_base"])
        section = str(mapping.get("section") or "")
        if "max_contiguous_raw_bytes" in mapping:
            max_contiguous_raw = int(mapping["max_contiguous_raw_bytes"])
    else:
        assert va is not None
        mapping = address_to_offset(source, va, "va")
        file_offset = int(mapping["file_offset"])
        address_type = "va"
        resolved_va = int(mapping["address"])
        resolved_rva = int(mapping["rva"])
        image_base = int(mapping["image_base"])
        section = str(mapping.get("section") or "")
        if "max_contiguous_raw_bytes" in mapping:
            max_contiguous_raw = int(mapping["max_contiguous_raw_bytes"])

    source_size = source.stat().st_size
    if file_offset + len(new_bytes) > source_size:
        raise ValueError(
            f"patch exceeds file size: offset=0x{file_offset:X} ({file_offset}), "
            f"length={len(new_bytes)}, size={source_size}"
        )
    if max_contiguous_raw is not None and len(new_bytes) > max_contiguous_raw:
        raise ValueError(
            f"patch length ({len(new_bytes)} bytes) exceeds contiguous raw bounds of section "
            f"{section or 'Headers'} ({max_contiguous_raw} bytes remaining at RVA 0x{resolved_rva or 0:X})"
        )

    with source.open("rb") as fh:
        fh.seek(file_offset)
        orig_bytes = fh.read(len(new_bytes))

    if expected_bytes and orig_bytes != expected_bytes:
        raise ValueError(
            f"original bytes mismatch at 0x{file_offset:X}: "
            f"expected {expected_bytes.hex().upper()}, found {orig_bytes.hex().upper()}"
        )

    orig_sha256_before = _sha256_file(source)
    dest_str = ""

    if dry_run:
        if output_path:
            raw_dest = Path(output_path).expanduser()
            if is_reparse_point(raw_dest):
                raise ValueError(f"refusing to target symlink/reparse point output_path: {raw_dest}")
            dest_candidate = raw_dest.resolve()
            if _is_same_target_file(source, dest_candidate):
                raise ValueError(
                    f"refusing in-place patch: output_path must differ from sample_path ({source})"
                )
            dest_str = str(dest_candidate)
        patched_sha256 = _sha256_with_overlay(source, file_offset, new_bytes)
        orig_sha256_after = orig_sha256_before
    else:
        if not output_path or not str(output_path).strip():
            raise ValueError("output_path is required unless dry_run=True")
        raw_dest = Path(output_path).expanduser()
        if is_reparse_point(raw_dest):
            raise ValueError(f"refusing to write through symlink/reparse point output_path: {raw_dest}")
        dest = raw_dest.resolve()
        if _is_same_target_file(source, dest):
            raise ValueError(
                f"refusing in-place patch: output_path must differ from sample_path ({source})"
            )
        if dest.exists():
            if dest.is_dir():
                raise ValueError(f"output_path must be a file path, not a directory: {dest}")
            if not overwrite:
                raise FileExistsError(f"output already exists (pass overwrite=True / --overwrite): {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        staged = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        try:
            # Copy raw bytes (without copying read-only mode bits from read-only malware samples)
            shutil.copyfile(source, staged)
            os.chmod(staged, stat.S_IWRITE | stat.S_IREAD)
            with staged.open("r+b") as fh:
                fh.seek(file_offset)
                fh.write(new_bytes)
            os.replace(staged, dest)
        finally:
            if staged.exists() or staged.is_symlink():
                try:
                    _unlink_regular_file(staged)
                except OSError:
                    pass
        dest_str = str(dest)
        patched_sha256 = _sha256_file(dest)
        orig_sha256_after = _sha256_file(source)

    original_untouched = orig_sha256_before == orig_sha256_after
    if not original_untouched:
        raise RuntimeError(f"Copy-on-Write invariant violated: source sample hash changed ({source})")
    fp_blob = json.dumps(
        {
            "orig_sha256": orig_sha256_before,
            "patched_sha256": patched_sha256,
            "file_offset": file_offset,
            "before_hex": orig_bytes.hex().upper(),
            "after_hex": new_bytes.hex().upper(),
            "dry_run": dry_run,
        },
        sort_keys=True,
    ).encode("utf-8")
    evidence_id = f"ev_patch_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    result: dict[str, Any] = {
        "evidence_id": evidence_id,
        "sample_path": str(source),
        "output_path": dest_str,
        "dry_run": dry_run,
        "address_type": address_type,
        "file_offset": file_offset,
        "file_offset_hex": f"0x{file_offset:X}",
        "section": section,
        "patch_length": len(new_bytes),
        "before_hex": orig_bytes.hex().upper(),
        "after_hex": new_bytes.hex().upper(),
        "verified_orig": bool(expected_bytes),
        "orig_sha256": orig_sha256_before,
        "patched_sha256": patched_sha256,
        "original_untouched": original_untouched,
    }
    if resolved_rva is not None:
        result["rva"] = resolved_rva
        result["rva_hex"] = f"0x{resolved_rva:X}"
    if resolved_va is not None:
        result["va"] = resolved_va
        result["va_hex"] = f"0x{resolved_va:X}"
    if image_base is not None:
        result["image_base"] = image_base
        result["image_base_hex"] = f"0x{image_base:X}"
    return result


__all__ = [
    "apply_cow_patch",
    "parse_hex_bytes",
    "parse_int_or_hex",
]
