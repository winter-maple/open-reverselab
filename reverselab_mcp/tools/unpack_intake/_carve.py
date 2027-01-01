"""PE/DEX/ELF/Mach-O/ZIP payload carving from memory dumps, minidumps and decrypted buffers."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from reverselab_core._binary import is_minidump_magic
from reverselab_core.adapters.minidump import inspect_minidump_bytes
from reverselab_core.carve import (
    carve_payloads_bytes,
    dex_candidate_size as _dex_candidate_size,
    elf_candidate_size as _elf_candidate_size,
    macho_candidate_size as _macho_candidate_size,
    pe_candidate_size as _pe_candidate_size,
    zip_candidate_size as _zip_candidate_size,
)

from ... import evidence_ledger
from ...paths import ensure_child_path
from ...profiles import SHARED_BINARY_ANALYSIS
from ...registry import _tool
from ...utils import slug
from .. import triage
from ._common import (
    _entropy,
    _read_source,
    _stamp,
    _unpack_exports_dir,
    _unpacked_samples_dir,
)


def _candidate_offsets(data: bytes) -> list[tuple[int, str]]:
    offsets: list[tuple[int, str]] = []
    for magic, kind in [(b"MZ", "pe"), (b"dex\n", "dex"), (b"\x7fELF", "elf")]:
        start = 0
        while True:
            found = data.find(magic, start)
            if found < 0:
                break
            offsets.append((found, kind))
            start = found + 1
    return sorted(offsets)


def _output_path(source: Path, kind: str, offset: int, suffix: str, output_subdir: str = "", tag: str = "") -> Path:
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpack_exports_dir(), "carved", safe_subdir, label="carved output dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    extra = f"-{slug(tag)}" if tag else ""
    return out_dir / f"{slug(source.stem)}-{kind}-off{offset:x}{extra}-{_stamp()}{suffix}"


def _sample_path(source: Path, kind: str, offset: int, suffix: str, output_subdir: str = "", tag: str = "") -> Path:
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpacked_samples_dir(), safe_subdir, label="unpacked sample dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    extra = f"-{slug(tag)}" if tag else ""
    return out_dir / f"{slug(source.stem)}-{kind}-off{offset:x}{extra}{suffix}"


@_tool(
    audit=True,
    effects={"writes_filesystem": True, "launches_process": True, "idempotent": False},
    profiles=SHARED_BINARY_ANALYSIS,
)
def carve_payloads_from_dump(
    source_path: str,
    output_subdir: str = "",
    import_to_samples: bool = True,
    max_candidates: int = 20,
    min_size: int = 256,
    run_triage: bool = True,
    decode_xor: bool = False,
    decompress_zlib: bool = False,
    kinds: str = "",
) -> dict[str, Any]:
    """从内存 dump、Windows Minidump (.dmp) 或解密缓冲区 carve 原始/zlib/单字节 XOR 载荷（PE/DEX/ELF/Mach-O/ZIP），并可导入 samples\\unpacked 供下一轮分析。"""
    source, data = _read_source(source_path)
    kind_filter = (
        [k.strip().lower() for k in kinds.split(",") if k.strip()]
        if kinds.strip()
        else ["pe", "dex", "elf", "macho", "zip"]
    )
    core_carved = carve_payloads_bytes(
        data,
        source_name=source.name,
        kinds=kind_filter,
        decode_xor=decode_xor,
        decompress_zlib=decompress_zlib,
        max_candidates=max_candidates,
        min_size=min_size,
        return_blobs=True,
    )

    candidates: list[dict[str, Any]] = []
    for raw_cand in core_carved["candidates"]:
        blob: bytes = raw_cand.pop("_blob")
        kind = str(raw_cand["kind"])
        offset = int(raw_cand["offset"])
        meta = raw_cand["metadata"]
        enc = str(raw_cand["encoding"])
        xor_key = str(raw_cand.get("xor_key") or "")

        if kind == "pe":
            suffix = ".dll" if meta.get("is_dll") else ".exe"
        elif kind == "dex":
            suffix = ".dex"
        elif kind == "elf":
            suffix = ".elf"
        elif kind == "macho":
            suffix = ".macho"
        elif kind == "zip":
            suffix = ".zip"
        else:
            suffix = ".bin"

        tag = f"xor{xor_key[2:]}" if xor_key else (enc if enc != "raw" else "")
        carved_path = _output_path(source, kind, offset, suffix, output_subdir, tag=tag)
        carved_path.write_bytes(blob)
        sample_path = ""
        if import_to_samples:
            sample_dest = _sample_path(source, kind, offset, suffix, output_subdir, tag=tag)
            shutil.copy2(carved_path, sample_dest)
            sample_path = str(sample_dest)

        item: dict[str, Any] = {
            "kind": kind,
            "encoding": enc,
            "xor_key": xor_key,
            "offset": offset,
            "offset_hex": f"0x{offset:x}",
            "size": len(blob),
            "sha256": triage.hashes(carved_path)["sha256"],
            "entropy": _entropy(blob),
            "carved_path": str(carved_path),
            "sample_path": sample_path,
            "metadata": meta,
        }
        if "compressed_size" in raw_cand:
            item["compressed_size"] = raw_cand["compressed_size"]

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
        elif run_triage and kind == "elf" and not bool(meta.get("truncated")):
            try:
                from reverselab_core.adapters.elf import inspect_elf

                item["triage"] = inspect_elf(carved_path)
            except Exception as exc:
                item["triage_error"] = str(exc)
        elif kind == "elf" and bool(meta.get("truncated")):
            item["triage_skipped"] = "truncated ELF candidate; dump a larger region before full reanalysis"
        elif run_triage and kind == "macho" and not bool(meta.get("truncated")):
            try:
                from reverselab_core.adapters.macho import inspect_macho

                item["triage"] = inspect_macho(carved_path)
            except Exception as exc:
                item["triage_error"] = str(exc)
        candidates.append(item)

    minidump_info: dict[str, Any] | None = None
    if is_minidump_magic(data):
        md = inspect_minidump_bytes(data, name=source.name, carve_memory=False)
        minidump_info = {
            "system_info": md.get("system_info", {}),
            "misc_info": md.get("misc_info", {}),
            "exception": md.get("exception", {}),
            "module_count": md.get("module_count", 0),
            "suspicious_modules": md.get("suspicious_modules", []),
            "rwx_regions": md.get("rwx_regions", []),
            "unbacked_exec_regions": md.get("unbacked_exec_regions", []),
            "risk_level": md.get("risk_level", "low"),
            "risk_reasons": md.get("risk_reasons", []),
        }

    manifest: dict[str, Any] = {
        "core_evidence_id": core_carved["evidence_id"],
        "source_path": str(source),
        "source_size": len(data),
        "candidate_count": len(candidates),
        "by_kind": core_carved["by_kind"],
        "by_encoding": core_carved["by_encoding"],
        "candidates": candidates,
        "next_actions": [
            "Run sample_full_workup on carved PE sample_path entries.",
            "Open carved DEX files with jadx/apktool or feed them into Android reverse workflow.",
            "Compare carved payload hashes across runs to determine whether unpacking is stable.",
        ],
    }
    if minidump_info is not None:
        manifest["minidump"] = minidump_info
    manifest_path = _unpack_exports_dir() / f"{slug(source.stem)}-payload-carve-{_stamp()}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest["manifest_path"] = str(manifest_path)
    ev_id = evidence_ledger.record_evidence(
        target=source.name,
        operation="carve_payloads_from_dump",
        data=manifest,
        metadata={
            "source_path": str(source),
            "candidate_count": len(candidates),
            "core_evidence_id": core_carved["evidence_id"],
        },
    )
    manifest["evidence_id"] = ev_id
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


__all__ = [
    "_candidate_offsets",
    "_dex_candidate_size",
    "_elf_candidate_size",
    "_macho_candidate_size",
    "_pe_candidate_size",
    "_zip_candidate_size",
    "carve_payloads_from_dump",
]
