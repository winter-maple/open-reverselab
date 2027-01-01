"""Zero-dependency Windows Minidump (`MDMP`) memory & crash forensics adapter.

Pure-Python parser for Microsoft `MINIDUMP` (`.dmp` / `.mdmp`) files:
  - Header & Stream Directory (`MINIDUMP_HEADER`, `MINIDUMP_DIRECTORY`)
  - `SystemInfoStream` (CPU architecture, OS major/minor/build)
  - `MiscInfoStream` (PID, process creation time)
  - `ModuleListStream` & `UnloadedModuleListStream` (loaded/unloaded DLL/EXE ranges,
    file versions, suspicious temp/user-writable paths)
  - `ThreadListStream` & `ExceptionStream` (crashing thread, exception code name, fault VA)
  - `MemoryInfoListStream` (detects `PAGE_EXECUTE_READWRITE` RWX & `MEM_PRIVATE` unbacked
    executable memory regions indicative of shellcode/reflective DLL injection)
  - `MemoryListStream` & `Memory64ListStream` (in-memory raw/zlib/XOR payload carving
    correlated against loaded module ranges to flag unbacked injected payloads)
"""

from __future__ import annotations

import hashlib
import mmap
import re
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from .._binary import MDMP_MAGIC, u16_le, u32_le, u64_le
from ..carve import carve_payloads_bytes

_MAX_FILE_BYTES = 8 * 1024 * 1024 * 1024  # 8 GiB (streamed via mmap in inspect_minidump)
_MAX_STREAMS = 64
_MAX_MODULES = 512
_MAX_THREADS = 256
_MAX_MEMORY_INFO = 65536
_MAX_MEMORY_RANGES = 16384
_MAX_CARVE_MEMORY_BYTES = 16 * 1024 * 1024
_MAX_STRINGS = 120

_STREAM_NAMES: dict[int, str] = {
    3: "ThreadListStream",
    4: "ModuleListStream",
    5: "MemoryListStream",
    6: "ExceptionStream",
    7: "SystemInfoStream",
    8: "ThreadExListStream",
    9: "Memory64ListStream",
    10: "CommentStreamA",
    11: "CommentStreamW",
    12: "HandleDataStream",
    13: "FunctionTableStream",
    14: "UnloadedModuleListStream",
    15: "MiscInfoStream",
    16: "MemoryInfoListStream",
    17: "ThreadInfoListStream",
    18: "HandleOperationListStream",
    19: "TokenStream",
}

_ARCH_NAMES: dict[int, str] = {
    0: "x86",
    5: "arm",
    6: "ia64",
    9: "x86_64",
    12: "arm64",
    0xFFFF: "unknown",
}

_EXCEPTION_NAMES: dict[int, str] = {
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
    0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0x80000003: "STATUS_BREAKPOINT",
    0x80000004: "STATUS_SINGLE_STEP",
    0xE06D7363: "MSVC_CPP_EXCEPTION",
    0xE0434352: "CLR_DOTNET_EXCEPTION",
}

_PROTECT_NAMES: dict[int, str] = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
}

_MEM_TYPE_NAMES: dict[int, str] = {
    0x20000: "MEM_PRIVATE",
    0x40000: "MEM_MAPPED",
    0x1000000: "MEM_IMAGE",
}

_SUSPICIOUS_PATH_TOKENS: tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
)

_HIGH_SIGNAL_STR_RE = re.compile(
    rb"(?:https?://[^\x00-\x20\"'<>]{6,200}|HKEY_[A-Z_]+\\[^\x00-\x1f\"']{4,160}|[A-Za-z]:\\(?:Users|ProgramData|Windows\\Temp|Temp)\\[^\x00-\x1f\"']{3,160})",
    re.IGNORECASE,
)


def _format_utc(ts: int) -> str:
    if ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=UTC).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def _read_minidump_string(data: bytes, rva: int) -> str:
    if rva <= 0 or rva + 4 > len(data):
        return ""
    byte_len = u32_le(data, rva)
    if byte_len == 0 or byte_len > 4096 or rva + 4 + byte_len > len(data):
        return ""
    return data[rva + 4 : rva + 4 + byte_len].decode("utf-16-le", errors="replace").rstrip("\x00")


def _protect_label(prot: int) -> str:
    base = prot & 0xFF
    name = _PROTECT_NAMES.get(base, f"0x{prot:x}")
    if prot & 0x100:
        name += "|PAGE_GUARD"
    return name


def _is_exec_protect(prot: int) -> bool:
    return (prot & 0xF0) != 0


def _is_rwx_protect(prot: int) -> bool:
    return (prot & 0xFF) in (0x40, 0x80)


def _is_suspicious_module_path(path_text: str) -> bool:
    low = path_text.replace("/", "\\").lower()
    if low.startswith("\\\\"):
        return True
    return any(tok in low for tok in _SUSPICIOUS_PATH_TOKENS)


def _parse_system_info(data: bytes, rva: int, size: int) -> dict[str, Any]:
    if size < 32 or rva + 32 > len(data):
        return {}
    arch_id, level, rev, num_procs, prod_type = struct.unpack_from("<HHHBB", data, rva)
    major, minor, build, platform_id, csd_rva = struct.unpack_from("<IIIII", data, rva + 8)
    return {
        "arch": _ARCH_NAMES.get(arch_id, f"0x{arch_id:x}"),
        "arch_id": arch_id,
        "processor_level": level,
        "processor_revision": rev,
        "processor_count": num_procs,
        "product_type": prod_type,
        "os_version": f"{major}.{minor}.{build}",
        "major_version": major,
        "minor_version": minor,
        "build_number": build,
        "platform_id": platform_id,
        "service_pack": _read_minidump_string(data, csd_rva),
    }


def _parse_misc_info(data: bytes, rva: int, size: int) -> dict[str, Any]:
    if size < 12 or rva + 12 > len(data):
        return {}
    _info_sz, flags1, pid = struct.unpack_from("<III", data, rva)
    out: dict[str, Any] = {"flags1": f"0x{flags1:x}"}
    if flags1 & 0x1:  # MINIDUMP_MISC1_PROCESS_ID
        out["pid"] = pid
    if (flags1 & 0x2) and size >= 24 and rva + 24 <= len(data):  # MINIDUMP_MISC1_PROCESS_TIMES
        create_ts, user_t, kernel_t = struct.unpack_from("<III", data, rva + 12)
        out["process_create_time"] = create_ts
        out["process_create_utc"] = _format_utc(create_ts)
        out["user_time_sec"] = user_t
        out["kernel_time_sec"] = kernel_t
    return out


def _parse_exception(data: bytes, rva: int, size: int) -> dict[str, Any]:
    if size < 40 or rva + 40 > len(data):
        return {}
    thread_id, _align, exc_code, exc_flags, _exc_rec, exc_addr, num_params = struct.unpack_from(
        "<IIIIQQI", data, rva
    )
    return {
        "thread_id": thread_id,
        "code": exc_code,
        "code_hex": f"0x{exc_code:08x}",
        "code_name": _EXCEPTION_NAMES.get(exc_code, f"0x{exc_code:08x}"),
        "flags": exc_flags,
        "address": exc_addr,
        "address_hex": f"0x{exc_addr:x}",
        "parameter_count": num_params,
    }


def _parse_modules(data: bytes, rva: int, size: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if size < 4 or rva + 4 > len(data):
        return [], []
    count = min(u32_le(data, rva), _MAX_MODULES)
    modules: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    pos = rva + 4
    limit = min(len(data), rva + size)
    for _ in range(count):
        if pos + 108 > limit:
            break
        base_addr, mod_size, checksum, ts, name_rva = struct.unpack_from("<QIIII", data, pos)
        # VS_FIXEDFILEINFO starts at pos + 24 (52 bytes)
        file_ver = ""
        if u32_le(data, pos + 24) == 0xFEEF04BD:
            fv_ms, fv_ls = struct.unpack_from("<II", data, pos + 32)
            file_ver = f"{(fv_ms >> 16) & 0xFFFF}.{fv_ms & 0xFFFF}.{(fv_ls >> 16) & 0xFFFF}.{fv_ls & 0xFFFF}"
        mod_path = _read_minidump_string(data, name_rva)
        mod_name = Path(mod_path.replace("\\", "/")).name if mod_path else ""
        is_susp = _is_suspicious_module_path(mod_path)
        item = {
            "name": mod_name,
            "path": mod_path,
            "base_address": base_addr,
            "base_address_hex": f"0x{base_addr:x}",
            "size": mod_size,
            "checksum": f"0x{checksum:08x}",
            "timestamp": ts,
            "timestamp_utc": _format_utc(ts),
            "file_version": file_ver,
            "suspicious_path": is_susp,
        }
        modules.append(item)
        if is_susp:
            suspicious.append(item)
        pos += 108
    return modules, suspicious


def _parse_unloaded_modules(data: bytes, rva: int, size: int) -> list[dict[str, Any]]:
    if size < 12 or rva + 12 > len(data):
        return []
    hdr_sz, entry_sz, num_entries = struct.unpack_from("<III", data, rva)
    if hdr_sz < 12 or entry_sz < 24:
        return []
    out: list[dict[str, Any]] = []
    pos = rva + hdr_sz
    limit = min(len(data), rva + size)
    for _ in range(min(num_entries, _MAX_MODULES)):
        if pos + 24 > limit:
            break
        base_addr, mod_size, checksum, ts, name_rva = struct.unpack_from("<QIIII", data, pos)
        mod_path = _read_minidump_string(data, name_rva)
        out.append(
            {
                "name": Path(mod_path.replace("\\", "/")).name if mod_path else "",
                "path": mod_path,
                "base_address_hex": f"0x{base_addr:x}",
                "size": mod_size,
                "checksum": f"0x{checksum:08x}",
                "timestamp_utc": _format_utc(ts),
                "suspicious_path": _is_suspicious_module_path(mod_path),
            }
        )
        pos += entry_sz
    return out


def _parse_threads(data: bytes, rva: int, size: int) -> list[dict[str, Any]]:
    if size < 4 or rva + 4 > len(data):
        return []
    count = min(u32_le(data, rva), _MAX_THREADS)
    threads: list[dict[str, Any]] = []
    pos = rva + 4
    limit = min(len(data), rva + size)
    for _ in range(count):
        if pos + 48 > limit:
            break
        tid, suspend, prio_cls, prio, teb, stack_va, stack_sz, _stack_rva = struct.unpack_from(
            "<IIIIQQII", data, pos
        )
        threads.append(
            {
                "thread_id": tid,
                "suspend_count": suspend,
                "priority_class": prio_cls,
                "priority": prio,
                "teb_hex": f"0x{teb:x}",
                "stack_va_hex": f"0x{stack_va:x}",
                "stack_size": stack_sz,
            }
        )
        pos += 48
    return threads


def _parse_memory_info(
    data: bytes,
    rva: int,
    size: int,
    module_ranges: list[tuple[int, int, str]],
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    if size < 16 or rva + 16 > len(data):
        return 0, [], []
    hdr_sz, entry_sz, num_entries = struct.unpack_from("<IIQ", data, rva)
    if hdr_sz < 16 or entry_sz < 48:
        return 0, [], []
    rwx_regions: list[dict[str, Any]] = []
    unbacked_exec: list[dict[str, Any]] = []
    pos = rva + hdr_sz
    limit = min(len(data), rva + size)
    scanned = min(num_entries, _MAX_MEMORY_INFO)

    def _module_for_va(va: int) -> str:
        for start, end, mname in module_ranges:
            if start <= va < end:
                return mname
        return ""

    for _ in range(scanned):
        if pos + 48 > limit:
            break
        base_va, alloc_base, alloc_prot, _al1, reg_size, state, protect, mem_type, _al2 = struct.unpack_from(
            "<QQIIQIIII", data, pos
        )
        pos += entry_sz
        if state != 0x1000:  # MEM_COMMIT only
            continue
        is_rwx = _is_rwx_protect(protect)
        is_exec = _is_exec_protect(protect)
        backed = _module_for_va(base_va)
        rec = {
            "base_address": base_va,
            "base_address_hex": f"0x{base_va:x}",
            "allocation_base_hex": f"0x{alloc_base:x}",
            "size": reg_size,
            "protect": _protect_label(protect),
            "allocation_protect": _protect_label(alloc_prot),
            "type": _MEM_TYPE_NAMES.get(mem_type, f"0x{mem_type:x}"),
            "backed_module": backed,
        }
        if is_rwx:
            rwx_regions.append(rec)
        if is_exec and mem_type in {0x20000, 0x40000, 0x1000000} and not backed:
            unbacked_exec.append(rec)
    return int(num_entries), rwx_regions, unbacked_exec


def _collect_memory_ranges(data: bytes, streams: dict[int, tuple[int, int]]) -> list[tuple[int, int, int]]:
    """Return deduplicated `(va_start, file_offset, byte_size)` preferring Memory64List."""
    ranges: list[tuple[int, int, int]] = []
    seen_spans: set[tuple[int, int]] = set()

    # Prefer Memory64ListStream (9) when present (full-memory dumps)
    if 9 in streams:
        rva, size = streams[9]
        if size >= 16 and rva + 16 <= len(data):
            count, base_rva = struct.unpack_from("<QQ", data, rva)
            pos = rva + 16
            cur_off = base_rva
            limit = min(len(data), rva + size)
            for _ in range(min(count, _MAX_MEMORY_RANGES)):
                if pos + 16 > limit:
                    break
                va_start, mem_sz = struct.unpack_from("<QQ", data, pos)
                pos += 16
                if mem_sz > 0 and cur_off + mem_sz <= len(data):
                    span_key = (va_start, mem_sz)
                    if span_key not in seen_spans:
                        seen_spans.add(span_key)
                        ranges.append((va_start, cur_off, mem_sz))
                cur_off += mem_sz

    # MemoryListStream (5)
    if 5 in streams:
        rva, size = streams[5]
        if size >= 4 and rva + 4 <= len(data):
            count = min(u32_le(data, rva), _MAX_MEMORY_RANGES)
            pos = rva + 4
            limit = min(len(data), rva + size)
            for _ in range(count):
                if pos + 16 > limit:
                    break
                va_start, mem_sz, mem_rva = struct.unpack_from("<QII", data, pos)
                pos += 16
                if mem_sz > 0 and mem_rva + mem_sz <= len(data):
                    span_key = (va_start, mem_sz)
                    if span_key not in seen_spans:
                        seen_spans.add(span_key)
                        ranges.append((va_start, mem_rva, mem_sz))
    return ranges


def inspect_minidump_bytes(
    data: bytes,
    name: str = "",
    *,
    carve_memory: bool = True,
    precomputed_hashes: tuple[str, str, str] | None = None,
) -> dict[str, Any]:
    """Parse Windows Minidump (`MDMP`) bytes with zero external dependencies."""
    file_size = len(data)
    if precomputed_hashes is not None:
        md5, sha1, sha256 = precomputed_hashes
    else:
        md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
        sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
        sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 32 or data[:4] != MDMP_MAGIC:
        return {
            "is_minidump": False,
            "format": "unknown",
            "name": name,
            "file_size": file_size,
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "unknowns": [],
        }

    version = u16_le(data, 4)
    impl_version = u16_le(data, 6)
    num_streams = u32_le(data, 8)
    dir_rva = u32_le(data, 12)
    checksum = u32_le(data, 16)
    timestamp = u32_le(data, 20)
    flags = u64_le(data, 24)

    streams: dict[int, tuple[int, int]] = {}
    stream_list: list[dict[str, Any]] = []
    for idx in range(min(num_streams, _MAX_STREAMS)):
        e_off = dir_rva + idx * 12
        if e_off + 12 > file_size:
            break
        s_type, s_size, s_rva = struct.unpack_from("<III", data, e_off)
        if s_type == 0:
            continue
        streams[s_type] = (s_rva, s_size)
        stream_list.append(
            {
                "type_id": s_type,
                "name": _STREAM_NAMES.get(s_type, f"Stream_{s_type}"),
                "rva": s_rva,
                "size": s_size,
            }
        )

    system_info = _parse_system_info(data, *streams[7]) if 7 in streams else {}
    misc_info = _parse_misc_info(data, *streams[15]) if 15 in streams else {}
    exception = _parse_exception(data, *streams[6]) if 6 in streams else {}
    modules, suspicious_modules = _parse_modules(data, *streams[4]) if 4 in streams else ([], [])
    unloaded_modules = _parse_unloaded_modules(data, *streams[14]) if 14 in streams else []
    threads = _parse_threads(data, *streams[3]) if 3 in streams else []

    module_ranges: list[tuple[int, int, str]] = [
        (int(m["base_address"]), int(m["base_address"]) + int(m["size"]), str(m["name"]))
        for m in modules
        if int(m["size"]) > 0
    ]

    mem_info_count, rwx_regions, unbacked_exec_regions = (
        _parse_memory_info(data, *streams[16], module_ranges) if 16 in streams else (0, [], [])
    )

    mem_ranges = _collect_memory_ranges(data, streams)
    total_captured_mem = sum(sz for _va, _off, sz in mem_ranges)

    carved_payloads: list[dict[str, Any]] = []
    high_signal_strings: list[str] = []
    seen_strings: set[str] = set()

    def _module_for_va(va: int) -> str:
        for start, end, mname in module_ranges:
            if start <= va < end:
                return mname
        return ""

    module_bases: set[int] = {start for start, _end, _mname in module_ranges}
    priority_vas: list[tuple[int, int]] = [
        (int(r["base_address"]), int(r["base_address"]) + int(r["size"]))
        for r in (*unbacked_exec_regions, *rwx_regions)
        if int(r.get("size") or 0) > 0
    ]

    def _range_priority(item: tuple[int, int, int]) -> tuple[int, int]:
        va_s, _off, sz = item
        va_e = va_s + sz
        if any(va_s < pe and va_e > ps for ps, pe in priority_vas):
            return (0, va_s)
        if not _module_for_va(va_s):
            return (1, va_s)
        return (2, va_s)

    prioritized_ranges = sorted(mem_ranges, key=_range_priority)

    bytes_scanned = 0
    for va_start, file_off, mem_sz in prioritized_ranges:
        if bytes_scanned >= _MAX_CARVE_MEMORY_BYTES:
            break
        take = min(mem_sz, _MAX_CARVE_MEMORY_BYTES - bytes_scanned)
        blob = bytes(data[file_off : file_off + take])
        bytes_scanned += take

        if len(high_signal_strings) < _MAX_STRINGS:
            for m in _HIGH_SIGNAL_STR_RE.finditer(blob):
                s = m.group(0).decode("utf-8", errors="ignore").strip()
                if s and s not in seen_strings:
                    seen_strings.add(s)
                    high_signal_strings.append(s)
                    if len(high_signal_strings) >= _MAX_STRINGS:
                        break

        if carve_memory and len(carved_payloads) < 16 and take >= 256:
            is_backed_base = va_start in module_bases
            carved = carve_payloads_bytes(
                blob,
                source_name=f"{name or 'dump'}_va_{va_start:x}",
                decode_xor=True,
                decompress_zlib=True,
                skip_offset_zero=is_backed_base,
                max_candidates=8,
                min_size=256,
            )
            for cand in carved["candidates"]:
                payload_va = va_start + int(cand["offset"])
                backed = _module_for_va(payload_va)
                carved_payloads.append(
                    {
                        "kind": cand["kind"],
                        "encoding": cand["encoding"],
                        "xor_key": cand["xor_key"],
                        "file_offset": file_off + int(cand["offset"]),
                        "file_offset_hex": f"0x{file_off + int(cand['offset']):x}",
                        "memory_va": payload_va,
                        "memory_va_hex": f"0x{payload_va:x}",
                        "size": cand["size"],
                        "sha256": cand["sha256"],
                        "backed_module": backed,
                        "is_unbacked_injection": not bool(backed),
                    }
                )
                if len(carved_payloads) >= 16:
                    break

    unbacked_carved = [c for c in carved_payloads if c.get("is_unbacked_injection")]
    obfuscated_carved = [c for c in carved_payloads if c.get("encoding") != "raw"]

    risk_reasons: list[str] = []
    if unbacked_exec_regions:
        risk_reasons.append(f"{len(unbacked_exec_regions)} unbacked MEM_PRIVATE executable region(s)")
    if rwx_regions:
        risk_reasons.append(f"{len(rwx_regions)} PAGE_EXECUTE_READWRITE (RWX) region(s)")
    if unbacked_carved:
        risk_reasons.append(f"{len(unbacked_carved)} unbacked in-memory carved payload(s)")
    if obfuscated_carved:
        risk_reasons.append(f"{len(obfuscated_carved)} XOR/compressed hidden payload(s) in memory")
    if suspicious_modules:
        risk_reasons.append(f"{len(suspicious_modules)} module(s) loaded from temp/user-writable path")
    if exception:
        risk_reasons.append(f"exception {exception.get('code_name', '')} @ {exception.get('address_hex', '')}")

    if unbacked_exec_regions or unbacked_carved or obfuscated_carved or (rwx_regions and suspicious_modules):
        risk_level = "high"
    elif rwx_regions or suspicious_modules or exception:
        risk_level = "medium"
    else:
        risk_level = "low"

    is_full_memory = bool(flags & 0x00000002) or (9 in streams)
    unknowns: list[dict[str, str]] = []
    if not is_full_memory:
        unknowns.append(
            {
                "scope": "minidump_partial_memory",
                "detail": "Dump does not include MiniDumpWithFullMemory (Memory64ListStream); heap/private injected pages may be absent.",
            }
        )
    if unbacked_exec_regions or rwx_regions:
        unknowns.append(
            {
                "scope": "minidump_rwx_shellcode",
                "detail": "RWX or unbacked MEM_PRIVATE executable regions detected; carve payloads with open-reverselab carve and disassemble shellcode/reflective DLLs in IDA/Ghidra.",
            }
        )

    return {
        "is_minidump": True,
        "format": "minidump",
        "name": name,
        "file_size": file_size,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "version": f"0x{version:04x}",
        "impl_version": f"0x{impl_version:04x}",
        "checksum": f"0x{checksum:08x}",
        "timestamp": timestamp,
        "timestamp_utc": _format_utc(timestamp),
        "flags": f"0x{flags:x}",
        "is_full_memory": is_full_memory,
        "stream_count": len(stream_list),
        "streams": stream_list,
        "system_info": system_info,
        "misc_info": misc_info,
        "exception": exception,
        "thread_count": len(threads),
        "threads": threads[:64],
        "module_count": len(modules),
        "modules": modules[:128],
        "suspicious_modules": suspicious_modules,
        "unloaded_module_count": len(unloaded_modules),
        "unloaded_modules": unloaded_modules[:64],
        "memory_region_count": len(mem_ranges),
        "captured_memory_bytes": total_captured_mem,
        "memory_info_count": mem_info_count,
        "rwx_regions": rwx_regions[:64],
        "unbacked_exec_regions": unbacked_exec_regions[:64],
        "carved_payloads": carved_payloads,
        "high_signal_strings": high_signal_strings,
        "risk_level": risk_level,
        "risk_reasons": risk_reasons,
        "unknowns": unknowns,
    }


def _stream_file_hashes(path: Path, *, chunk_size: int = 4 * 1024 * 1024) -> tuple[str, str, str]:
    h_md5 = hashlib.md5(usedforsecurity=False)
    h_sha1 = hashlib.sha1(usedforsecurity=False)
    h_sha256 = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return h_md5.hexdigest().upper(), h_sha1.hexdigest().upper(), h_sha256.hexdigest()


def inspect_minidump(path: str | Path, *, carve_memory: bool = True) -> dict[str, Any]:
    """Inspect a Windows Minidump (`.dmp` / `.mdmp`) file from disk without external dependencies."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Minidump file does not exist: {target}")
    size = target.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"Minidump file exceeds {_MAX_FILE_BYTES} byte limit: {target}")
    if size == 0:
        return inspect_minidump_bytes(b"", name=target.name, carve_memory=carve_memory)
    hashes = _stream_file_hashes(target)
    with target.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        return inspect_minidump_bytes(
            cast(bytes, mm),
            name=target.name,
            carve_memory=carve_memory,
            precomputed_hashes=hashes,
        )
