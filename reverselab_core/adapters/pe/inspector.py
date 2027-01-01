"""Zero-dependency pure-Python PE32/PE32+ static analyzer."""

from __future__ import annotations

import hashlib
import re
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..._binary import shannon_entropy, u16_le, u32_le, u64_le
from .address import _section_for_rva, coff_string_table_bounds, resolve_coff_section_name
from .authenticode import parse_authenticode
from .resources import parse_pe_resources
from .tables import (
    _SUSPICIOUS_API_GROUPS,
    _parse_clr_metadata,
    _parse_delay_imports,
    _parse_exports,
    _parse_imports,
    _parse_pdb_path,
    _parse_rich_header,
    _parse_tls_callbacks,
)

_MAX_FILE_BYTES = 128 * 1024 * 1024
_MAX_SECTIONS = 96
_MAX_STRINGS = 500
_MIN_STRING_LEN = 6

_MACHINES: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x86_64",
    0x01C0: "arm",
    0x01C4: "arm",
    0xAA64: "arm64",
}

_SUBSYSTEMS: dict[int, str] = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

_PACKER_SECTION_PREFIXES: tuple[str, ...] = (
    "upx",
    ".upx",
    ".vmp",
    "vmp",
    ".themida",
    ".aspack",
    ".adata",
    ".petite",
    ".enigma",
    ".mpress",
    "pec1",
    "pec2",
    ".nsp",
    ".packed",
)

_ANTI_DEBUG_MARKERS: tuple[str, ...] = (
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "OutputDebugString",
    "GetTickCount64",
)

_X64_SYSCALL_STUB_RE = re.compile(rb"\x4c\x8b\xd1\xb8(?:....\x0f\x05|.{2}\x00\x00.{0,12}\x0f\x05)", re.DOTALL)
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{" + str(_MIN_STRING_LEN).encode("ascii") + rb",256}")


def _section_flags_and_perm(characteristics: int) -> tuple[str, list[str], bool]:
    readable = bool(characteristics & 0x40000000)
    writable = bool(characteristics & 0x80000000)
    executable = bool(characteristics & 0x20000000)
    perm = ("r" if readable else "-") + ("w" if writable else "-") + ("x" if executable else "-")
    flags: list[str] = []
    if characteristics & 0x00000020:
        flags.append("CODE")
    if characteristics & 0x00000040:
        flags.append("INITIALIZED_DATA")
    if characteristics & 0x00000080:
        flags.append("UNINITIALIZED_DATA")
    if readable:
        flags.append("READ")
    if writable:
        flags.append("WRITE")
    if executable:
        flags.append("EXECUTE")
    return perm, flags, (readable and writable and executable)


def inspect_pe_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Parse PE32/PE32+ binary bytes with zero external dependencies."""
    file_size = len(data)
    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}
    pe_offset = u32_le(data, 0x3C)
    if pe_offset < 0x40 or pe_offset + 24 > file_size or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    file_hdr = pe_offset + 4
    machine, num_sections, timestamp, sym_ptr, num_syms, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, file_hdr
    )
    strtab_off, strtab_size = coff_string_table_bounds(data, sym_ptr, num_syms)
    opt_off = pe_offset + 24
    if opt_size < 64 or opt_off + opt_size > file_size:
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    opt_magic = u16_le(data, opt_off)
    if opt_magic == 0x20B:
        is_64 = True
        bits = 64
        entry_point_rva = u32_le(data, opt_off + 16)
        image_base = u64_le(data, opt_off + 24)
        size_of_image = u32_le(data, opt_off + 56)
        size_of_headers = u32_le(data, opt_off + 60)
        subsystem_id = u16_le(data, opt_off + 68) if opt_size >= 70 else 0
        dll_chars = u16_le(data, opt_off + 70) if opt_size >= 72 else 0
        num_dd_off = opt_off + 108
        dd_base = opt_off + 112
    elif opt_magic == 0x10B:
        is_64 = False
        bits = 32
        entry_point_rva = u32_le(data, opt_off + 16)
        image_base = u32_le(data, opt_off + 28)
        size_of_image = u32_le(data, opt_off + 56)
        size_of_headers = u32_le(data, opt_off + 60)
        subsystem_id = u16_le(data, opt_off + 68) if opt_size >= 70 else 0
        dll_chars = u16_le(data, opt_off + 70) if opt_size >= 72 else 0
        num_dd_off = opt_off + 92
        dd_base = opt_off + 96
    else:
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    opt_end = opt_off + opt_size
    num_dd = min(u32_le(data, num_dd_off), 16) if num_dd_off + 4 <= opt_end else 0
    data_dirs: list[tuple[int, int]] = []
    for i in range(16):
        pos = dd_base + i * 8
        if i < num_dd and pos + 8 <= opt_end:
            data_dirs.append(struct.unpack_from("<II", data, pos))
        else:
            data_dirs.append((0, 0))

    mitigations = {
        "high_entropy_va": bool(dll_chars & 0x0020),
        "aslr": bool(dll_chars & 0x0040),
        "force_integrity": bool(dll_chars & 0x0080),
        "dep_nx": bool(dll_chars & 0x0100),
        "no_seh": bool(dll_chars & 0x0400),
        "cfg": bool(dll_chars & 0x4000),
    }

    rich_header = _parse_rich_header(data, pe_offset)

    sec_table_off = opt_off + opt_size
    bounded_sections = min(num_sections, _MAX_SECTIONS)
    sections: list[dict[str, Any]] = []
    high_entropy_sections: list[str] = []
    rwx_sections: list[str] = []
    packer_section_hits: list[str] = []
    max_raw_end = size_of_headers
    entropy_budget = 16 * 1024 * 1024
    entropy_cache: dict[tuple[int, int], float] = {}

    for idx in range(bounded_sections):
        entry = sec_table_off + idx * 40
        if entry + 40 > file_size:
            break
        sec_name = resolve_coff_section_name(data[entry : entry + 8], data, strtab_off, strtab_size)
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, entry + 8)
        sec_chars = u32_le(data, entry + 36)
        perm, flags, is_rwx = _section_flags_and_perm(sec_chars)
        sec_end = min(file_size, rptr + rsize) if rptr < file_size and rsize > 0 else rptr
        sample_len = min(max(0, sec_end - rptr), 1024 * 1024)
        cache_key = (rptr, sample_len)
        if sample_len <= 0:
            entropy = 0.0
        elif cache_key in entropy_cache:
            entropy = entropy_cache[cache_key]
        elif entropy_budget > 0:
            take = min(sample_len, entropy_budget)
            entropy_budget -= take
            entropy = shannon_entropy(data[rptr : rptr + take], decimals=4)
            entropy_cache[(rptr, take)] = entropy
        else:
            entropy = 0.0
        is_dwarf_debug = sec_name.startswith((".debug_", ".zdebug_"))
        is_high_entropy = entropy >= 7.0 and rsize >= 512 and not is_dwarf_debug
        name_low = sec_name.lower()
        packer_hit = any(name_low.startswith(prefix) for prefix in _PACKER_SECTION_PREFIXES)
        if is_high_entropy:
            high_entropy_sections.append(sec_name)
        if is_rwx:
            rwx_sections.append(sec_name)
        if packer_hit:
            packer_section_hits.append(sec_name)
        if rsize > 0 and rptr + rsize > max_raw_end:
            max_raw_end = rptr + rsize

        sections.append(
            {
                "name": sec_name,
                "virtual_address": vaddr,
                "virtual_address_hex": f"0x{vaddr:x}",
                "virtual_size": vsize,
                "raw_offset": rptr,
                "raw_offset_hex": f"0x{rptr:x}",
                "raw_size": rsize,
                "characteristics_hex": f"0x{sec_chars:08x}",
                "perm": perm,
                "flags": flags,
                "entropy": entropy,
                "is_rwx": is_rwx,
                "is_high_entropy": is_high_entropy,
                "packer_section_hit": packer_hit,
            }
        )

    entry_section = _section_for_rva(entry_point_rva, sections)
    export_dll_name, exports, export_count = _parse_exports(data, data_dirs[0][0], data_dirs[0][1], sections, size_of_headers)
    imports, imports_flat, import_count, imphash, suspicious_imports = _parse_imports(
        data, data_dirs[1][0], data_dirs[1][1], sections, size_of_headers, is_64=is_64
    )
    delay_imports, delay_import_count, delay_suspicious = _parse_delay_imports(
        data, data_dirs[13][0], data_dirs[13][1], sections, size_of_headers, image_base, is_64=is_64
    )
    for group, names in delay_suspicious.items():
        bucket = suspicious_imports.setdefault(group, [])
        for fn_name in names:
            if fn_name not in bucket:
                bucket.append(fn_name)
    sec_dir_off, sec_dir_size = data_dirs[4]
    authenticode = parse_authenticode(data, sec_dir_off, sec_dir_size)
    resources = parse_pe_resources(
        data,
        data_dirs[2][0],
        data_dirs[2][1],
        sections,
        size_of_headers,
        sample_name=name,
    )
    pdb_path = _parse_pdb_path(data, data_dirs[6][0], data_dirs[6][1], sections, size_of_headers)
    tls_callbacks = _parse_tls_callbacks(
        data, data_dirs[9][0], data_dirs[9][1], sections, size_of_headers, image_base, is_64=is_64
    )
    is_managed, clr_version, clr_streams, clr_entry_point_token, clr_ecma335 = _parse_clr_metadata(
        data, data_dirs[14][0], data_dirs[14][1], sections, size_of_headers
    )
    if clr_ecma335:
        for pinv in clr_ecma335.get("pinvoke_imports") or []:
            imp_name = str(pinv.get("import_name") or "")
            fn_low = imp_name.lower()
            for group, api_set in _SUSPICIOUS_API_GROUPS.items():
                if fn_low in api_set:
                    bucket = suspicious_imports.setdefault(group, [])
                    if imp_name not in bucket:
                        bucket.append(imp_name)

    overlay_offset = min(max_raw_end, file_size)
    overlay_size = max(0, file_size - overlay_offset)
    overlay = {
        "present": overlay_size > 0,
        "offset": overlay_offset if overlay_size > 0 else 0,
        "size": overlay_size,
        "entropy": shannon_entropy(
            data[overlay_offset : min(file_size, overlay_offset + 1024 * 1024)], decimals=4
        )
        if overlay_size > 0
        else 0.0,
    }

    has_syscall_stub = bool(_X64_SYSCALL_STUB_RE.search(data))
    imported_lower = {item["name"].lower() for item in imports_flat}
    for dll_funcs in delay_imports.values():
        imported_lower.update(fn.lower() for fn in dll_funcs)
    anti_debug_markers: list[str] = []
    for marker in _ANTI_DEBUG_MARKERS:
        if marker.lower() in imported_lower or marker.encode("ascii") in data:
            anti_debug_markers.append(marker)

    packed_indicators: list[str] = []
    if packer_section_hits:
        packed_indicators.append(f"packer section name(s): {', '.join(packer_section_hits)}")
    if high_entropy_sections:
        packed_indicators.append(f"high-entropy section(s): {', '.join(high_entropy_sections)}")
    if rwx_sections:
        packed_indicators.append(f"RWX section(s): {', '.join(rwx_sections)}")
    if entry_section and entry_section.lower() not in {".text", "code", ".textbss"}:
        packed_indicators.append(f"entry point in unusual section: {entry_section}")
    if (not is_managed) and sections and (import_count + delay_import_count) < 5:
        packed_indicators.append(f"native PE has sparse imports ({import_count + delay_import_count})")

    strings: list[str] = []
    seen_strings: set[str] = set()
    for match in _ASCII_STR_RE.finditer(data):
        text = match.group(0).decode("ascii", errors="ignore").strip()
        if text and text not in seen_strings:
            seen_strings.add(text)
            strings.append(text)
            if len(strings) >= _MAX_STRINGS:
                break

    timestamp_utc = ""
    if timestamp > 0:
        try:
            timestamp_utc = datetime.fromtimestamp(timestamp, tz=UTC).isoformat()
        except (OSError, OverflowError, ValueError):
            timestamp_utc = ""

    unknowns: list[dict[str, str]] = []
    if packer_section_hits or high_entropy_sections:
        unknowns.append(
            {
                "scope": "pe_packing",
                "detail": "Packer section names or high-entropy sections detected; dynamic OEP/memory dump is required to inspect unpacked code.",
            }
        )
    if tls_callbacks:
        unknowns.append(
            {
                "scope": "pe_tls_callback",
                "detail": f"{len(tls_callbacks)} TLS callback(s) execute before EntryPoint; set early breakpoints on LdrpCallTlsInitializers.",
            }
        )
    if not is_managed:
        unknowns.append(
            {
                "scope": "pe_decompilation",
                "detail": "Native PE binary requires IDA/Ghidra headless summary (static_headless_analyze) for function-level CFG/decompilation.",
            }
        )
    if (not is_managed) and (import_count + delay_import_count) == 0:
        unknowns.append(
            {
                "scope": "pe_imports",
                "detail": "Native PE exposes zero static imports; possible dynamic API resolution (PEB walk / API hashing) or packed IAT.",
            }
        )
    if authenticode.get("anomalies"):
        unknowns.append(
            {
                "scope": "pe_authenticode",
                "detail": (
                    f"Authenticode security directory anomalies detected ({', '.join(authenticode['anomalies'])}); "
                    "verify cryptographic signature chain offline and inspect trailing padding bytes for hidden payloads."
                ),
            }
        )
    if resources.get("suspicious_resources"):
        unknowns.append(
            {
                "scope": "pe_resources",
                "detail": (
                    f"{len(resources['suspicious_resources'])} suspicious/high-entropy or embedded-payload resource(s) "
                    "detected in .rsrc; carve and inspect extracted payloads with open-reverselab carve."
                ),
            }
        )

    return {
        "is_pe": True,
        "name": name,
        "file_size": file_size,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "pe_offset": pe_offset,
        "machine": f"0x{machine:04x}",
        "arch": _MACHINES.get(machine, hex(machine)),
        "bits": bits,
        "is_dll": bool(characteristics & 0x2000),
        "subsystem": _SUBSYSTEMS.get(subsystem_id, str(subsystem_id)),
        "timestamp": timestamp,
        "timestamp_utc": timestamp_utc,
        "image_base": image_base,
        "image_base_hex": f"0x{image_base:x}",
        "entry_point_rva": entry_point_rva,
        "entry_point_rva_hex": f"0x{entry_point_rva:x}",
        "entry_section": entry_section,
        "size_of_headers": size_of_headers,
        "size_of_image": size_of_image,
        "dll_characteristics": f"0x{dll_chars:04x}",
        "mitigations": mitigations,
        "rich_header": rich_header,
        "section_count": len(sections),
        "sections": sections,
        "high_entropy_sections": high_entropy_sections,
        "packed_indicators": packed_indicators,
        "import_count": import_count,
        "imphash": imphash,
        "imports": imports,
        "imports_flat": imports_flat,
        "delay_imports": delay_imports,
        "delay_import_count": delay_import_count,
        "suspicious_imports": suspicious_imports,
        "export_dll_name": export_dll_name,
        "export_count": export_count,
        "exports": exports,
        "tls_callbacks": tls_callbacks,
        "pdb_path": pdb_path,
        "authenticode": authenticode,
        "resources": resources,
        "overlay": overlay,
        "is_managed": is_managed,
        "clr_version": clr_version,
        "clr_streams": clr_streams,
        "clr_entry_point_token": clr_entry_point_token,
        "dotnet": clr_ecma335 if clr_ecma335 else {},
        "has_syscall_stub": has_syscall_stub,
        "anti_debug_markers": anti_debug_markers,
        "strings": strings,
        "unknowns": unknowns,
    }


def inspect_pe(path: str | Path) -> dict[str, Any]:
    """Inspect a PE32/PE32+ file from disk without external dependencies."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"PE file does not exist: {target}")
    size = target.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"PE file exceeds {_MAX_FILE_BYTES} byte limit: {target}")
    return inspect_pe_bytes(target.read_bytes(), name=target.name)
