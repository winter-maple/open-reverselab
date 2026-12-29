"""PE data-directory table parsers: Rich header, IAT, EAT, TLS, CodeView PDB, CLR."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from ..._binary import read_cstr, u16_le, u32_le, u64_le
from .address import _rva_to_offset, pe_info_bytes, rva_to_file_offset
from .dotnet import parse_ecma335_metadata

_MAX_IMPORTS_FLAT = 1000
_MAX_EXPORTS = 512
_MAX_TLS_CALLBACKS = 32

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
        dll_name = read_cstr(data, name_off, max_len=128) if name_off is not None else ""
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
            val = u64_le(data, t_pos) if is_64 else u32_le(data, t_pos)
            if val == 0:
                break
            if val & ord_flag:
                ordinal = val & 0xFFFF
                func_name = f"ord{ordinal}"
            else:
                hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections, size_of_headers)
                if hint_off is None or hint_off + 2 >= len(data):
                    continue
                func_name = read_cstr(data, hint_off + 2, max_len=160)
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


def _parse_delay_imports(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    image_base: int,
    *,
    is_64: bool,
) -> tuple[dict[str, list[str]], int, dict[str, list[str]]]:
    """Parse PE DataDirectory[13] Delay-Load Import Table (`ImgDelayDescr`).

    Supports both modern RVA-based descriptors (`grAttrs & 1`) and legacy VA-based
    descriptors (`grAttrs == 0`). Does not affect standard IAT `imphash`.
    """
    delay_imports: dict[str, list[str]] = {}
    suspicious: dict[str, list[str]] = {}
    total_delay_imports = 0
    if dd_rva == 0 or dd_size < 32:
        return delay_imports, 0, suspicious

    desc_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if desc_off is None:
        return delay_imports, 0, suspicious

    thunk_size = 8 if is_64 else 4
    ord_flag = (1 << 63) if is_64 else (1 << 31)

    for idx in range(128):
        pos = desc_off + idx * 32
        if pos + 32 > len(data):
            break
        gr_attrs, dll_name_ptr, _mod_handle, iat_ptr, int_ptr, _bound_iat, _unload_iat, _ts = (
            struct.unpack_from("<IIIIIIII", data, pos)
        )
        if not any((gr_attrs, dll_name_ptr, iat_ptr, int_ptr)):
            break

        def _to_rva(val: int, *, _is_rva: bool = bool(gr_attrs & 1)) -> int:
            if val == 0:
                return 0
            if _is_rva:
                return val
            return val - image_base if val >= image_base else 0

        name_rva = _to_rva(dll_name_ptr)
        name_off = _rva_to_offset(name_rva, sections, size_of_headers) if name_rva else None
        dll_name = read_cstr(data, name_off, max_len=128) if name_off is not None else ""
        if not dll_name:
            continue

        thunk_rva = _to_rva(int_ptr) or _to_rva(iat_ptr)
        thunk_off = _rva_to_offset(thunk_rva, sections, size_of_headers) if thunk_rva else None
        dll_funcs = delay_imports.setdefault(dll_name, [])
        if thunk_off is None:
            continue

        for t_idx in range(2048):
            t_pos = thunk_off + t_idx * thunk_size
            if t_pos + thunk_size > len(data):
                break
            val = u64_le(data, t_pos) if is_64 else u32_le(data, t_pos)
            if val == 0:
                break
            if val & ord_flag:
                func_name = f"ord{val & 0xFFFF}"
            else:
                hint_rva = _to_rva(val & 0x7FFFFFFF)
                hint_off = _rva_to_offset(hint_rva, sections, size_of_headers) if hint_rva else None
                if hint_off is None or hint_off + 2 >= len(data):
                    continue
                func_name = read_cstr(data, hint_off + 2, max_len=160)
                if not func_name:
                    continue
            total_delay_imports += 1
            dll_funcs.append(func_name)
            fn_low = func_name.lower()
            for group, api_set in _SUSPICIOUS_API_GROUPS.items():
                if fn_low in api_set:
                    bucket = suspicious.setdefault(group, [])
                    if func_name not in bucket:
                        bucket.append(func_name)

    return delay_imports, total_delay_imports, suspicious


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
    export_dll_name = read_cstr(data, dll_name_off, max_len=128) if dll_name_off is not None else ""

    funcs_off = _rva_to_offset(addr_funcs_rva, sections, size_of_headers)
    names_off = _rva_to_offset(addr_names_rva, sections, size_of_headers)
    ords_off = _rva_to_offset(addr_ords_rva, sections, size_of_headers)
    exports: list[dict[str, Any]] = []
    seen_ordinals: set[int] = set()

    def _export_entry(name: str, ord_idx: int, func_rva: int) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": name,
            "ordinal": ordinal_base + ord_idx,
            "rva_hex": f"0x{func_rva:x}",
        }
        if dd_rva <= func_rva < dd_rva + dd_size:
            fwd_off = _rva_to_offset(func_rva, sections, size_of_headers)
            forwarder = read_cstr(data, fwd_off, max_len=160) if fwd_off is not None else ""
            if forwarder:
                entry["forwarder"] = forwarder
        return entry

    if funcs_off is not None and names_off is not None and ords_off is not None:
        bound = min(num_names, _MAX_EXPORTS)
        for i in range(bound):
            if names_off + (i + 1) * 4 > len(data) or ords_off + (i + 1) * 2 > len(data):
                break
            n_rva = u32_le(data, names_off + i * 4)
            ord_idx = u16_le(data, ords_off + i * 2)
            n_off = _rva_to_offset(n_rva, sections, size_of_headers)
            func_name = read_cstr(data, n_off, max_len=160) if n_off is not None else ""
            func_rva = 0
            if ord_idx < num_funcs and funcs_off + (ord_idx + 1) * 4 <= len(data):
                func_rva = u32_le(data, funcs_off + ord_idx * 4)
            seen_ordinals.add(ord_idx)
            exports.append(_export_entry(func_name, ord_idx, func_rva))

    if funcs_off is not None and num_funcs > len(exports) and len(exports) < _MAX_EXPORTS:
        for ord_idx in range(min(num_funcs, _MAX_EXPORTS)):
            if len(exports) >= _MAX_EXPORTS:
                break
            if ord_idx in seen_ordinals:
                continue
            if funcs_off + (ord_idx + 1) * 4 > len(data):
                break
            func_rva = u32_le(data, funcs_off + ord_idx * 4)
            if func_rva == 0:
                continue
            exports.append(_export_entry(f"ord{ordinal_base + ord_idx}", ord_idx, func_rva))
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

    callbacks_va = u64_le(data, tls_off + 24) if is_64 else u32_le(data, tls_off + 12)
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
        va = u64_le(data, pos) if is_64 else u32_le(data, pos)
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
        if dbg_type == 2 and raw_size >= 16 and 0 < ptr_raw < len(data):
            cv_end = min(len(data), ptr_raw + min(raw_size, 512))
            sig = data[ptr_raw : ptr_raw + 4]
            if sig == b"RSDS" and raw_size >= 24 and ptr_raw + 24 < cv_end:
                return read_cstr(data, ptr_raw + 24, max_len=cv_end - (ptr_raw + 24))
            if sig == b"NB10" and ptr_raw + 16 < cv_end:
                return read_cstr(data, ptr_raw + 16, max_len=cv_end - (ptr_raw + 16))
    return ""


def _parse_clr_streams(data: bytes, meta_off: int, ver_len: int) -> list[str]:
    streams: list[str] = []
    pos = meta_off + 16 + ver_len
    if pos + 4 <= len(data):
        num_streams = min(u16_le(data, pos + 2), 32)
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
    return streams


def _parse_clr_metadata(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> tuple[bool, str, list[str], str, dict[str, Any]]:
    if dd_rva == 0 or dd_size < 72:
        return False, "", [], "", {}
    cli_off = _rva_to_offset(dd_rva, sections, size_of_headers)
    if cli_off is None or cli_off + 72 > len(data):
        return True, "", [], "", {}

    meta_rva = u32_le(data, cli_off + 8)
    entry_token = u32_le(data, cli_off + 20)
    entry_token_hex = f"0x{entry_token:08x}" if entry_token else ""
    meta_off = _rva_to_offset(meta_rva, sections, size_of_headers) if meta_rva else None
    if meta_off is None or meta_off + 16 > len(data) or data[meta_off : meta_off + 4] != b"BSJB":
        return True, "", [], entry_token_hex, {}

    ver_len = u32_le(data, meta_off + 12)
    ver_end = min(len(data), meta_off + 16 + min(ver_len, 256))
    clr_version = data[meta_off + 16 : ver_end].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    streams = _parse_clr_streams(data, meta_off, ver_len)
    ecma = parse_ecma335_metadata(data, meta_off, ver_len) if 0 < ver_len <= 256 else {}
    return True, clr_version, streams, entry_token_hex, ecma


def inspect_dotnet_metadata_bytes(data: bytes) -> dict[str, Any]:
    """Inspect .NET CLI header, BSJB metadata root, and ECMA-335 tables/user strings.

    Raises:
        ValueError: Invalid/truncated PE or COM descriptor headers.
        LookupError: CLI header or metadata root RVA points outside the readable image.
    """
    info = pe_info_bytes(data)
    section_names = [section["name"] for section in info["sections"]]
    if info["directory_count"] <= 14:
        return {
            "is_managed": False,
            "reason": "COM descriptor data directory is not declared",
            "bits": info["bits"],
            "sections": section_names,
        }
    if info["size_of_optional_header"] < info["directories_rel_offset"] + 15 * 8:
        raise ValueError("PE declares a COM descriptor outside the optional header")

    cli_dir = info["directories_offset"] + 14 * 8
    cli_rva = u32_le(data, cli_dir)
    cli_size = u32_le(data, cli_dir + 4)
    if not cli_rva or not cli_size:
        return {
            "is_managed": False,
            "reason": "COM descriptor directory is empty",
            "bits": info["bits"],
            "sections": section_names,
        }

    try:
        cli_offset = int(rva_to_file_offset(info, cli_rva)["file_offset"])
    except ValueError as exc:
        raise LookupError("CLI header points outside the readable image") from exc
    if cli_offset + 0x48 > len(data):
        raise LookupError("CLI header points outside the readable image")

    cli_magic = u32_le(data, cli_offset)
    metadata_rva = u32_le(data, cli_offset + 8)
    metadata_size = u32_le(data, cli_offset + 12)
    entry_value = u32_le(data, cli_offset + 20)
    try:
        metadata_offset = int(rva_to_file_offset(info, metadata_rva)["file_offset"])
    except ValueError as exc:
        raise LookupError("metadata root is outside the image") from exc
    if metadata_offset + 16 > len(data):
        raise LookupError("metadata root is outside the image")

    signature = data[metadata_offset : metadata_offset + 4]
    version = ""
    streams: list[str] = []
    ecma: dict[str, Any] = {}
    if signature == b"BSJB":
        version_length = u32_le(data, metadata_offset + 12)
        if 0 < version_length <= 256 and metadata_offset + 16 + version_length <= len(data):
            version = (
                data[metadata_offset + 16 : metadata_offset + 16 + version_length]
                .split(b"\x00", 1)[0]
                .decode("latin-1", errors="replace")
            )
            streams = _parse_clr_streams(data, metadata_offset, version_length)
            ecma = parse_ecma335_metadata(data, metadata_offset, version_length)

    result: dict[str, Any] = {
        "is_managed": signature == b"BSJB",
        "cli_header": {
            "magic": hex(cli_magic),
            "metadata_rva": hex(metadata_rva),
            "metadata_size": metadata_size,
            "entry_point_token": hex(entry_value),
        },
        "metadata_root": {
            "signature": signature.decode("latin-1"),
            "runtime_version": version,
            "streams": streams,
        },
        "bits": info["bits"],
        "sections": section_names,
    }
    if ecma:
        result["ecma335"] = ecma
        result["assembly"] = ecma.get("assembly") or {}
        result["type_count"] = int(ecma.get("type_count") or 0)
        result["pinvoke_imports"] = ecma.get("pinvoke_imports") or []
        result["user_strings"] = ecma.get("user_strings") or []
        result["obfuscators"] = ecma.get("obfuscators") or []
    return result
