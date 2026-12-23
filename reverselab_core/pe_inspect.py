"""Zero-dependency pure-Python PE32/PE32+ static analyzer.

Extracts DOS/NT headers, mitigations, Rich header, section table with Shannon
entropy and packer heuristics, IAT/EAT/imphash, TLS callbacks, CodeView RSDS
PDB path, Authenticode security directory metadata, overlay entropy, .NET CLR
`BSJB` metadata, direct syscall stubs, anti-debug markers, bounded ASCII strings,
and structured coverage `unknowns`.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_MAX_FILE_BYTES = 128 * 1024 * 1024
_MAX_SECTIONS = 96
_MAX_IMPORTS_FLAT = 1000
_MAX_EXPORTS = 512
_MAX_TLS_CALLBACKS = 32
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

_SUSPICIOUS_API_GROUPS: dict[str, frozenset[str]] = {
    "anti_debug": frozenset(
        {
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "ntqueryinformationprocess",
            "outputdebugstringa",
            "outputdebugstringw",
            "gettickcount64",
            "queryperformancecounter",
            "ntsetinformationthread",
        }
    ),
    "injection": frozenset(
        {
            "createremotethread",
            "createremotethreadex",
            "ntcreatethreadex",
            "queueuserapc",
            "setthreadcontext",
            "writeprocessmemory",
            "ntwritevirtualmemory",
            "rtlcreateuserthread",
        }
    ),
    "memory": frozenset(
        {
            "virtualalloc",
            "virtualallocex",
            "virtualprotect",
            "virtualprotectex",
            "ntallocatevirtualmemory",
            "ntprotectvirtualmemory",
            "mapviewoffile",
            "createtransaction",
        }
    ),
    "crypto": frozenset(
        {
            "cryptencrypt",
            "cryptdecrypt",
            "cryptacquirecontexta",
            "cryptacquirecontextw",
            "cryptimportkey",
            "cryptderivekey",
            "bcryptencrypt",
            "bcryptdecrypt",
            "bcryptgeneratekeypair",
        }
    ),
    "network": frozenset(
        {
            "internetopena",
            "internetopenw",
            "internetopenurla",
            "internetopenurlw",
            "winhttpopen",
            "winhttpsendrequest",
            "urldownloadtofilea",
            "urldownloadtofilew",
            "wsastartup",
            "connect",
            "send",
            "recv",
        }
    ),
    "persistence": frozenset(
        {
            "regsetvalueexa",
            "regsetvalueexw",
            "createservicea",
            "createservicew",
            "startservicea",
            "startservicew",
            "setwindowshookexa",
            "setwindowshookexw",
        }
    ),
}

_ANTI_DEBUG_MARKERS: tuple[str, ...] = (
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "OutputDebugString",
    "GetTickCount64",
)

_X64_SYSCALL_STUB_RE = re.compile(rb"\x4c\x8b\xd1\xb8....\x0f\x05", re.DOTALL)
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{" + str(_MIN_STRING_LEN).encode("ascii") + rb",256}")


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _shannon_entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    length = len(blob)
    counts = Counter(blob)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _cstr(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    limit = min(len(data), offset + max_len)
    end = data.find(b"\x00", offset, limit)
    raw = data[offset : limit if end < 0 else end]
    return raw.decode("utf-8", errors="replace")


def _rva_to_offset(
    rva: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> int | None:
    if rva < 0:
        return None
    first_section_rva = min(
        (int(s["virtual_address"]) for s in sections if int(s["virtual_address"]) > 0),
        default=0,
    )
    first_raw_offset = min(
        (
            int(s["raw_offset"])
            for s in sections
            if int(s["raw_size"]) > 0 and int(s["raw_offset"]) > 0
        ),
        default=0,
    )
    header_limit = size_of_headers
    if first_section_rva > 0:
        header_limit = min(header_limit, first_section_rva) if header_limit > 0 else first_section_rva
    if first_raw_offset > 0:
        header_limit = min(header_limit, first_raw_offset) if header_limit > 0 else first_raw_offset
    if rva < header_limit:
        return rva

    for sec in sections:
        start = int(sec["virtual_address"])
        vsize = int(sec["virtual_size"])
        rsize = int(sec["raw_size"])
        rptr = int(sec["raw_offset"])
        span = max(vsize, rsize)
        if start <= rva < start + span:
            delta = rva - start
            if delta >= rsize:
                return None
            return rptr + delta
    return None


def _section_for_rva(rva: int, sections: list[dict[str, Any]]) -> str:
    if rva <= 0:
        return ""
    for sec in sections:
        start = int(sec["virtual_address"])
        span = max(int(sec["virtual_size"]), int(sec["raw_size"]))
        if start <= rva < start + span:
            return str(sec["name"])
    return ""


def _parse_rich_header(data: bytes, pe_offset: int) -> dict[str, Any]:
    empty: dict[str, Any] = {"present": False, "xor_key": "", "rich_hash": "", "entries": []}
    if pe_offset <= 0x80 or pe_offset > len(data):
        return empty
    region = data[0x80:pe_offset]
    rich_pos = region.find(b"Rich")
    if rich_pos < 0 or rich_pos + 8 > len(region):
        return empty
    xor_key_bytes = region[rich_pos + 4 : rich_pos + 8]
    xor_key = struct.unpack_from("<I", xor_key_bytes, 0)[0]
    if rich_pos % 4 != 0:
        return empty

    decoded = bytearray()
    for pos in range(0, rich_pos, 4):
        word = struct.unpack_from("<I", region, pos)[0] ^ xor_key
        decoded.extend(struct.pack("<I", word))
    dans_pos = decoded.find(b"DanS")
    if dans_pos < 0:
        return empty
    clear_blob = bytes(decoded[dans_pos:])
    entries: list[dict[str, int]] = []
    # Skip DanS (4 bytes) + 12 bytes zero padding
    body_off = 16
    while body_off + 8 <= len(clear_blob) and len(entries) < 64:
        comp_id, count = struct.unpack_from("<II", clear_blob, body_off)
        build = comp_id & 0xFFFF
        prod_id = (comp_id >> 16) & 0xFFFF
        entries.append({"prod_id": prod_id, "build": build, "count": count})
        body_off += 8

    return {
        "present": True,
        "xor_key": f"0x{xor_key:08x}",
        "rich_hash": hashlib.md5(clear_blob, usedforsecurity=False).hexdigest(),
        "entries": entries,
    }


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


def _parse_imports(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    *,
    is_64: bool,
) -> tuple[dict[str, list[str]], list[dict[str, str]], int, str, dict[str, list[str]]]:
    imports: dict[str, list[str]] = {}
    imports_flat: list[dict[str, str]] = []
    imphash_tokens: list[str] = []
    suspicious: dict[str, list[str]] = {}
    if dd_rva == 0 or dd_size == 0:
        return imports, imports_flat, 0, "", suspicious

    desc_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if desc_off is None:
        return imports, imports_flat, 0, "", suspicious

    thunk_size = 8 if is_64 else 4
    ord_flag = (1 << 63) if is_64 else (1 << 31)
    total_imports = 0

    for idx in range(256):
        pos = desc_off + idx * 20
        if pos + 20 > len(data):
            break
        orig_thunk_rva, _ts, _fwd, name_rva, first_thunk_rva = struct.unpack_from("<IIIII", data, pos)
        if not any((orig_thunk_rva, name_rva, first_thunk_rva)):
            break
        name_off = _rva_to_offset(name_rva, sections, size_of_headers)
        dll_name = _cstr(data, name_off, 128) if name_off is not None else ""
        if not dll_name:
            continue
        dll_stem = dll_name.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll_stem.endswith(ext):
                dll_stem = dll_stem[: -len(ext)]
                break

        thunk_rva = orig_thunk_rva if orig_thunk_rva else first_thunk_rva
        thunk_off = _rva_to_offset(thunk_rva, sections, size_of_headers)
        dll_funcs = imports.setdefault(dll_name, [])
        if thunk_off is None:
            continue

        for t_idx in range(2048):
            t_pos = thunk_off + t_idx * thunk_size
            if t_pos + thunk_size > len(data):
                break
            val = _u64(data, t_pos) if is_64 else _u32(data, t_pos)
            if val == 0:
                break
            if val & ord_flag:
                ordinal = val & 0xFFFF
                func_name = f"ord{ordinal}"
            else:
                hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections, size_of_headers)
                if hint_off is None or hint_off + 2 >= len(data):
                    continue
                func_name = _cstr(data, hint_off + 2, 160)
                if not func_name:
                    continue
            total_imports += 1
            dll_funcs.append(func_name)
            imphash_tokens.append(f"{dll_stem}.{func_name.lower()}")
            if len(imports_flat) < _MAX_IMPORTS_FLAT:
                imports_flat.append({"dll": dll_name, "name": func_name})

            fn_low = func_name.lower()
            for group, api_set in _SUSPICIOUS_API_GROUPS.items():
                if fn_low in api_set:
                    bucket = suspicious.setdefault(group, [])
                    if func_name not in bucket:
                        bucket.append(func_name)

    imphash = (
        hashlib.md5(",".join(imphash_tokens).encode("ascii", errors="ignore"), usedforsecurity=False).hexdigest()
        if imphash_tokens
        else ""
    )
    return imports, imports_flat, total_imports, imphash, suspicious


def _parse_exports(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> tuple[str, list[dict[str, Any]], int]:
    if dd_rva == 0 or dd_size < 40:
        return "", [], 0
    exp_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if exp_off is None or exp_off + 40 > len(data):
        return "", [], 0

    (
        _chars,
        _ts,
        _maj,
        _min,
        name_rva,
        ordinal_base,
        num_funcs,
        num_names,
        addr_funcs_rva,
        addr_names_rva,
        addr_ords_rva,
    ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)
    dll_name_off = _rva_to_offset(name_rva, sections, size_of_headers)
    export_dll_name = _cstr(data, dll_name_off, 128) if dll_name_off is not None else ""

    funcs_off = _rva_to_offset(addr_funcs_rva, sections, size_of_headers)
    names_off = _rva_to_offset(addr_names_rva, sections, size_of_headers)
    ords_off = _rva_to_offset(addr_ords_rva, sections, size_of_headers)
    exports: list[dict[str, Any]] = []
    if funcs_off is not None and names_off is not None and ords_off is not None:
        bound = min(num_names, _MAX_EXPORTS)
        for i in range(bound):
            if names_off + (i + 1) * 4 > len(data) or ords_off + (i + 1) * 2 > len(data):
                break
            n_rva = _u32(data, names_off + i * 4)
            ord_idx = _u16(data, ords_off + i * 2)
            n_off = _rva_to_offset(n_rva, sections, size_of_headers)
            func_name = _cstr(data, n_off, 160) if n_off is not None else ""
            func_rva = 0
            if ord_idx < num_funcs and funcs_off + (ord_idx + 1) * 4 <= len(data):
                func_rva = _u32(data, funcs_off + ord_idx * 4)
            exports.append(
                {
                    "name": func_name,
                    "ordinal": ordinal_base + ord_idx,
                    "rva_hex": f"0x{func_rva:x}",
                }
            )
    return export_dll_name, exports, int(num_funcs)


def _parse_tls_callbacks(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    image_base: int,
    *,
    is_64: bool,
) -> list[str]:
    callbacks: list[str] = []
    min_size = 40 if is_64 else 24
    if dd_rva == 0 or dd_size < min_size:
        return callbacks
    tls_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if tls_off is None or tls_off + min_size > len(data):
        return callbacks

    callbacks_va = _u64(data, tls_off + 24) if is_64 else _u32(data, tls_off + 12)
    if callbacks_va < image_base:
        return callbacks
    cb_rva = callbacks_va - image_base
    cb_off = _rva_to_offset(cb_rva, sections, size_of_headers)
    if cb_off is None:
        return callbacks

    ptr_size = 8 if is_64 else 4
    for i in range(_MAX_TLS_CALLBACKS):
        pos = cb_off + i * ptr_size
        if pos + ptr_size > len(data):
            break
        va = _u64(data, pos) if is_64 else _u32(data, pos)
        if va == 0:
            break
        callbacks.append(f"0x{va:x}")
    return callbacks


def _parse_pdb_path(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> str:
    if dd_rva == 0 or dd_size < 28:
        return ""
    dbg_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if dbg_off is None:
        return ""
    entry_count = min(dd_size // 28, 16)
    for i in range(entry_count):
        pos = dbg_off + i * 28
        if pos + 28 > len(data):
            break
        _chars, _ts, _maj, _min, dbg_type, raw_size, _addr_raw, ptr_raw = struct.unpack_from(
            "<IIHHIIII", data, pos
        )
        # IMAGE_DEBUG_TYPE_CODEVIEW == 2
        if dbg_type == 2 and raw_size >= 24 and 0 < ptr_raw < len(data):
            cv_end = min(len(data), ptr_raw + min(raw_size, 512))
            if data[ptr_raw : ptr_raw + 4] == b"RSDS" and ptr_raw + 24 < cv_end:
                return _cstr(data, ptr_raw + 24, cv_end - (ptr_raw + 24))
    return ""


def _parse_clr_metadata(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> tuple[bool, str, list[str], str]:
    if dd_rva == 0 or dd_size < 72:
        return False, "", [], ""
    cli_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if cli_off is None or cli_off + 72 > len(data):
        return True, "", [], ""

    meta_rva = _u32(data, cli_off + 8)
    entry_token = _u32(data, cli_off + 20)
    entry_token_hex = f"0x{entry_token:08x}" if entry_token else ""
    meta_off = _rva_to_offset(meta_rva, sections, size_of_headers) if meta_rva else None
    if meta_off is None or meta_off + 16 > len(data) or data[meta_off : meta_off + 4] != b"BSJB":
        return True, "", [], entry_token_hex

    ver_len = _u32(data, meta_off + 12)
    ver_end = min(len(data), meta_off + 16 + min(ver_len, 256))
    clr_version = data[meta_off + 16 : ver_end].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()

    streams: list[str] = []
    pos = meta_off + 16 + ver_len
    if pos + 4 <= len(data):
        num_streams = min(_u16(data, pos + 2), 32)
        pos += 4
        for _ in range(num_streams):
            if pos + 8 > len(data):
                break
            pos += 8  # offset, size
            name_end = data.find(b"\x00", pos, min(len(data), pos + 64))
            if name_end < 0:
                break
            sname = data[pos:name_end].decode("ascii", errors="replace")
            if sname:
                streams.append(sname)
            # Align to 4-byte boundary including null terminator
            aligned = (name_end - pos + 1 + 3) & ~3
            pos += aligned
    return True, clr_version, streams, entry_token_hex


def inspect_pe_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Parse PE32/PE32+ binary bytes with zero external dependencies."""
    file_size = len(data)
    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}
    pe_offset = _u32(data, 0x3C)
    if pe_offset < 0x40 or pe_offset + 24 > file_size or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    file_hdr = pe_offset + 4
    machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, file_hdr
    )
    opt_off = pe_offset + 24
    if opt_size < 64 or opt_off + opt_size > file_size:
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    opt_magic = _u16(data, opt_off)
    if opt_magic == 0x20B:
        is_64 = True
        bits = 64
        entry_point_rva = _u32(data, opt_off + 16)
        image_base = _u64(data, opt_off + 24)
        size_of_image = _u32(data, opt_off + 56)
        size_of_headers = _u32(data, opt_off + 60)
        subsystem_id = _u16(data, opt_off + 68)
        dll_chars = _u16(data, opt_off + 70)
        num_dd_off = opt_off + 108
        dd_base = opt_off + 112
    elif opt_magic == 0x10B:
        is_64 = False
        bits = 32
        entry_point_rva = _u32(data, opt_off + 16)
        image_base = _u32(data, opt_off + 28)
        size_of_image = _u32(data, opt_off + 56)
        size_of_headers = _u32(data, opt_off + 60)
        subsystem_id = _u16(data, opt_off + 68)
        dll_chars = _u16(data, opt_off + 70)
        num_dd_off = opt_off + 92
        dd_base = opt_off + 96
    else:
        return {"is_pe": False, "name": name, "file_size": file_size, "md5": md5, "sha1": sha1, "sha256": sha256, "unknowns": []}

    num_dd = min(_u32(data, num_dd_off), 16) if num_dd_off + 4 <= opt_off + opt_size else 0
    data_dirs: list[tuple[int, int]] = []
    for i in range(16):
        pos = dd_base + i * 8
        if i < num_dd and pos + 8 <= file_size:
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

    for idx in range(bounded_sections):
        entry = sec_table_off + idx * 40
        if entry + 40 > file_size:
            break
        raw_name = data[entry : entry + 8].split(b"\x00", 1)[0]
        sec_name = raw_name.decode("utf-8", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, entry + 8)
        sec_chars = _u32(data, entry + 36)
        perm, flags, is_rwx = _section_flags_and_perm(sec_chars)
        sec_end = min(file_size, rptr + rsize) if rptr < file_size and rsize > 0 else rptr
        sec_blob = data[rptr:sec_end] if rptr < file_size and rsize > 0 else b""
        entropy = _shannon_entropy(sec_blob)
        is_high_entropy = entropy >= 7.0 and rsize >= 512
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
    sec_dir_off, sec_dir_size = data_dirs[4]
    authenticode = {
        "present": sec_dir_off > 0 and sec_dir_size > 0 and sec_dir_off < file_size,
        "offset": sec_dir_off if sec_dir_off > 0 and sec_dir_size > 0 else 0,
        "size": sec_dir_size if sec_dir_off > 0 and sec_dir_size > 0 else 0,
    }
    pdb_path = _parse_pdb_path(data, data_dirs[6][0], data_dirs[6][1], sections, size_of_headers)
    tls_callbacks = _parse_tls_callbacks(
        data, data_dirs[9][0], data_dirs[9][1], sections, size_of_headers, image_base, is_64=is_64
    )
    is_managed, clr_version, clr_streams, clr_entry_point_token = _parse_clr_metadata(
        data, data_dirs[14][0], data_dirs[14][1], sections, size_of_headers
    )

    overlay_offset = min(max_raw_end, file_size)
    overlay_size = max(0, file_size - overlay_offset)
    overlay = {
        "present": overlay_size > 0,
        "offset": overlay_offset if overlay_size > 0 else 0,
        "size": overlay_size,
        "entropy": _shannon_entropy(data[overlay_offset : min(file_size, overlay_offset + 1024 * 1024)])
        if overlay_size > 0
        else 0.0,
    }

    has_syscall_stub = bool(_X64_SYSCALL_STUB_RE.search(data))
    imported_lower = {item["name"].lower() for item in imports_flat}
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
    if (not is_managed) and sections and import_count < 5:
        packed_indicators.append(f"native PE has sparse imports ({import_count})")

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
    if (not is_managed) and import_count == 0:
        unknowns.append(
            {
                "scope": "pe_imports",
                "detail": "Native PE exposes zero static imports; possible dynamic API resolution (PEB walk / API hashing) or packed IAT.",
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
        "suspicious_imports": suspicious_imports,
        "export_dll_name": export_dll_name,
        "export_count": export_count,
        "exports": exports,
        "tls_callbacks": tls_callbacks,
        "pdb_path": pdb_path,
        "authenticode": authenticode,
        "overlay": overlay,
        "is_managed": is_managed,
        "clr_version": clr_version,
        "clr_streams": clr_streams,
        "clr_entry_point_token": clr_entry_point_token,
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
