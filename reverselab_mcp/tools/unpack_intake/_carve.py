"""PE/DEX payload carving from memory dumps and decrypted buffers."""

from __future__ import annotations

import json
import shutil
import struct
from pathlib import Path
from typing import Any

from ...paths import ensure_child_path
from ...registry import _tool
from ...profiles import SHARED_BINARY_ANALYSIS
from ...utils import slug
from .. import triage
from ._common import (
    _entropy,
    _read_source,
    _stamp,
    _unpack_exports_dir,
    _unpacked_samples_dir,
)


def _pe_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    if offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
        nt = offset + e_lfanew
        if nt + 24 > len(data) or data[nt:nt + 4] != b"PE\x00\x00":
            return None
        machine, section_count, _timestamp, _ptrsym, _numsym, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, nt + 4
        )
        optional_offset = nt + 24
        section_table = optional_offset + opt_size
        if opt_size < 64 or section_table > len(data):
            return None
        magic = struct.unpack_from("<H", data, optional_offset)[0]
        if magic not in (0x10B, 0x20B):
            return None
        size_of_image = struct.unpack_from("<I", data, optional_offset + 56)[0]
        size_of_headers = struct.unpack_from("<I", data, optional_offset + 60)[0]
        max_raw_end = size_of_headers
        sections: list[dict[str, Any]] = []
        for index in range(section_count):
            base = section_table + index * 40
            if base + 40 > len(data):
                break
            raw_name = data[base:base + 8].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
            if raw_ptr and raw_size:
                max_raw_end = max(max_raw_end, raw_ptr + raw_size)
            sections.append(
                {
                    "name": name,
                    "virtual_size": virtual_size,
                    "virtual_address": virtual_address,
                    "raw_size": raw_size,
                    "raw_ptr": raw_ptr,
                }
            )
        expected_size = max(max_raw_end, size_of_headers, 0x200)
        available_size = len(data) - offset
        candidate_size = min(available_size, expected_size)
        return candidate_size, {
            "type": "pe",
            "machine": f"0x{machine:04x}",
            "characteristics": f"0x{characteristics:04x}",
            "bits": 64 if magic == 0x20B else 32,
            "section_count": section_count,
            "size_of_image": size_of_image,
            "size_of_headers": size_of_headers,
            "expected_file_size": expected_size,
            "available_size": available_size,
            "truncated": available_size < expected_size,
            "e_lfanew": e_lfanew,
            "sections": sections[:16],
        }
    except Exception:
        return None


def _dex_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    if offset + 0x70 > len(data) or data[offset:offset + 4] != b"dex\n" or data[offset + 7] != 0:
        return None
    version = data[offset + 4:offset + 7].decode("ascii", errors="replace")
    if len(version) != 3 or not version.isdigit():
        return None
    try:
        file_size = struct.unpack_from("<I", data, offset + 0x20)[0]
        header_size = struct.unpack_from("<I", data, offset + 0x24)[0]
        if header_size not in (0x70, 0x78) or file_size < header_size or file_size > len(data) - offset:
            return None
        return file_size, {"type": "dex", "version": version, "file_size": file_size, "header_size": header_size}
    except Exception:
        return None


def _candidate_offsets(data: bytes) -> list[tuple[int, str]]:
    offsets: list[tuple[int, str]] = []
    for magic, kind in [(b"MZ", "pe"), (b"dex\n", "dex")]:
        start = 0
        while True:
            found = data.find(magic, start)
            if found < 0:
                break
            offsets.append((found, kind))
            start = found + 1
    return sorted(offsets)


def _output_path(source: Path, kind: str, offset: int, suffix: str, output_subdir: str = "") -> Path:
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpack_exports_dir(), "carved", safe_subdir, label="carved output dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / f"{slug(source.stem)}-{kind}-off{offset:x}-{_stamp()}{suffix}"


def _sample_path(source: Path, kind: str, offset: int, suffix: str, output_subdir: str = "") -> Path:
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpacked_samples_dir(), safe_subdir, label="unpacked sample dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / f"{slug(source.stem)}-{kind}-off{offset:x}{suffix}"


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'idempotent': False},
    profiles=SHARED_BINARY_ANALYSIS,
)
def carve_payloads_from_dump(
    source_path: str,
    output_subdir: str = "",
    import_to_samples: bool = True,
    max_candidates: int = 20,
    min_size: int = 256,
    run_triage: bool = True,
) -> dict[str, Any]:
    """从 dump/decrypted buffer 中自动 carve PE/DEX payload，并可导入 samples\\unpacked 供下一轮分析。"""
    source, data = _read_source(source_path)
    candidates: list[dict[str, Any]] = []
    for offset, kind in _candidate_offsets(data):
        if len(candidates) >= max(0, max_candidates):
            break
        parsed = _pe_candidate_size(data, offset) if kind == "pe" else _dex_candidate_size(data, offset)
        if not parsed:
            continue
        size, meta = parsed
        if size < max(0, min_size):
            continue
        suffix = ".exe" if kind == "pe" else ".dex"
        blob = data[offset:offset + size]
        carved_path = _output_path(source, kind, offset, suffix, output_subdir)
        carved_path.write_bytes(blob)
        sample_path = ""
        if import_to_samples:
            sample_dest = _sample_path(source, kind, offset, suffix, output_subdir)
            shutil.copy2(carved_path, sample_dest)
            sample_path = str(sample_dest)
        item: dict[str, Any] = {
            "kind": kind,
            "offset": offset,
            "offset_hex": f"0x{offset:x}",
            "size": size,
            "sha256": triage.hashes(carved_path)["sha256"],
            "entropy": _entropy(blob),
            "carved_path": str(carved_path),
            "sample_path": sample_path,
            "metadata": meta,
        }
        if run_triage and kind == "pe" and not bool(meta.get("truncated")):
            try:
                item["triage"] = triage.triage_pe(str(carved_path), True)
            except Exception as exc:
                item["triage_error"] = str(exc)
        elif kind == "pe" and bool(meta.get("truncated")):
            item["triage_skipped"] = "truncated PE candidate; dump a larger region before full reanalysis"
        elif run_triage and kind == "dex":
            try:
                from reverselab_core.adapters.apk import inspect_dex

                item["triage"] = inspect_dex(carved_path)
            except Exception as exc:
                item["triage_error"] = str(exc)
        candidates.append(item)

    manifest: dict[str, Any] = {
        "source_path": str(source),
        "source_size": len(data),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "next_actions": [
            "Run sample_full_workup on carved PE sample_path entries.",
            "Open carved DEX files with jadx/apktool or feed them into Android reverse workflow.",
            "Compare carved payload hashes across runs to determine whether unpacking is stable.",
        ],
    }
    manifest_path = _unpack_exports_dir() / f"{slug(source.stem)}-payload-carve-{_stamp()}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest
