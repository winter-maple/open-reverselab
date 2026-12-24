"""Direct static inspection of Go binaries without decompilation.

Extracts Go version, module path, dependencies, build settings, and pclntab function symbols.
Pure Python, zero external dependencies.
"""

from __future__ import annotations

import os
import re
import struct
from typing import Any

BUILDINFO_MAGIC = b"\xff Go buildinf:"
PCLNTAB_MAGICS = {
    b"\xf1\xff\xff\xff": "go1.20+",
    b"\xf0\xff\xff\xff": "go1.18-1.19",
    b"\xfa\xff\xff\xff": "go1.16-1.17",
    b"\xfb\xff\xff\xff": "go1.2-1.15",
}
MODULE_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
MODULE_END = bytes.fromhex("f932433186182072008242104116d8f2")
MAX_GO_BINARY_BYTES = 128 * 1024 * 1024  # 128 MiB

_ELF_MACHINE_MAP = {
    3: "x86",
    40: "arm",
    62: "x64",
    183: "arm64",
}

_PE_MACHINE_MAP = {
    0x14C: "x86",
    0x1C0: "arm",
    0x1C4: "arm",
    0x8664: "x64",
    0xAA64: "arm64",
}

_MACHO_CPU_MAP = {
    7: "x86",
    0x01000007: "x64",
    12: "arm",
    0x0100000C: "arm64",
}


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    idx = 0
    while idx < 10:
        if offset + idx >= len(data):
            break
        byte = data[offset + idx]
        result |= (byte & 0x7F) << shift
        idx += 1
        if not (byte & 0x80):
            return result, idx
        shift += 7
    return result, idx


def parse_module_text(text: str) -> dict[str, Any]:
    module_path: str | None = None
    main_mod: dict[str, Any] | None = None
    deps: list[dict[str, Any]] = []
    settings: dict[str, str] = {}
    last_mod: dict[str, Any] | None = None

    for line in text.splitlines():
        line = line.strip("\r")
        if not line:
            continue
        parts = line.split("\t")
        prefix = parts[0]
        if prefix == "path" and len(parts) >= 2:
            module_path = parts[1]
        elif prefix == "mod" and len(parts) >= 3:
            main_mod = {
                "path": parts[1],
                "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else None,
            }
            last_mod = main_mod
        elif prefix == "dep" and len(parts) >= 3:
            dep_entry: dict[str, Any] = {
                "path": parts[1],
                "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else None,
                "replacement": None,
            }
            deps.append(dep_entry)
            last_mod = dep_entry
        elif prefix == "=>" and len(parts) >= 3 and last_mod is not None:
            last_mod["replacement"] = {
                "path": parts[1],
                "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else None,
            }
            last_mod = None
        elif prefix == "build" and len(parts) >= 2:
            kv = parts[1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                settings[k] = v

    return {
        "module_path": module_path or (main_mod["path"] if main_mod else None),
        "main_module": main_mod,
        "dependencies": deps,
        "build_settings": settings,
    }


def parse_go_buildinfo(data: bytes) -> dict[str, Any] | None:
    fallback: dict[str, Any] | None = None
    idx = 0
    while True:
        pos = data.find(BUILDINFO_MAGIC, idx)
        if pos == -1:
            break
        idx = pos + 1
        if pos + 32 > len(data):
            continue

        ptr_size = data[pos + 14]
        flags = data[pos + 15]
        if ptr_size not in (4, 8):
            continue

        encoding = "inline" if (flags & 2) != 0 else "pointer"
        go_version: str | None = None
        module_info: dict[str, Any] = {}

        if encoding == "inline":
            curr = pos + 32
            v_len, v_n = read_uleb128(data, curr)
            curr += v_n
            if not (1 <= v_len <= 256) or curr + v_len > len(data):
                continue
            go_version = data[curr : curr + v_len].decode("utf-8", errors="replace")
            curr += v_len
            m_len, m_n = read_uleb128(data, curr)
            curr += m_n
            if curr + m_len <= len(data):
                mod_bytes = data[curr : curr + m_len]
                if mod_bytes.startswith(MODULE_START) and mod_bytes.endswith(MODULE_END):
                    inner = mod_bytes[len(MODULE_START) : -len(MODULE_END)].decode(
                        "utf-8", errors="replace"
                    )
                    module_info = parse_module_text(inner)
                elif mod_bytes:
                    module_info = parse_module_text(
                        mod_bytes.decode("utf-8", errors="replace")
                    )
            if (
                not go_version.startswith("go")
                and not module_info.get("module_path")
                and not module_info.get("build_settings")
            ):
                continue
            return {
                "header_offset": pos,
                "ptr_size": ptr_size,
                "encoding": encoding,
                "go_version": go_version,
                "module_info": module_info,
            }

        start_search = pos + 16
        end_search = min(len(data), pos + 1024)
        sample = data[start_search:end_search]
        match = re.search(rb"go1\.[0-9]+(\.[0-9]+)?", sample)
        if match:
            go_version = match.group(0).decode("ascii", errors="ignore")
        entry = {
            "header_offset": pos,
            "ptr_size": ptr_size,
            "encoding": encoding,
            "go_version": go_version,
            "module_info": module_info,
        }
        if go_version:
            return entry
        if fallback is None:
            fallback = entry

    return fallback


def _extract_pclntab_names(
    data: bytes,
    pos: int,
    funcname_offset: int,
    candidate_offsets: tuple[int, ...],
    *,
    max_block_bytes: int = 8 * 1024 * 1024,
    max_names: int = 50_000,
) -> list[str]:
    tab_start = pos + funcname_offset
    if tab_start >= len(data):
        return []
    candidates = [off for off in candidate_offsets if off > funcname_offset]
    tab_end = pos + min(candidates) if candidates else tab_start + 65536
    tab_end = min(tab_end, len(data), tab_start + max_block_bytes)

    names_block = data[tab_start:tab_end]
    out: list[str] = []
    for raw in names_block.split(b"\x00"):
        if raw and len(raw) > 1 and b"\n" not in raw:
            out.append(raw.decode("utf-8", errors="ignore"))
            if len(out) >= max_names:
                break
    return out


def parse_pclntab_functions(data: bytes) -> tuple[list[str], dict[str, Any] | None]:
    """Find and parse pclntab function names table."""
    for magic_bytes, ver_tag in PCLNTAB_MAGICS.items():
        idx = 0
        while True:
            pos = data.find(magic_bytes, idx)
            if pos == -1:
                break
            idx = pos + 1
            if pos % 4 != 0 or pos + 64 > len(data):
                continue

            _magic_val, pad, min_lc, ptr_size = struct.unpack_from("<IHBB", data, pos)
            if pad != 0 or ptr_size not in (4, 8) or min_lc not in (1, 2, 4):
                continue

            if ver_tag in ("go1.18", "go1.18-1.19", "go1.20+"):
                if pos + 8 + 8 * ptr_size > len(data):
                    continue
                fmt = "<QQQQQQQQ" if ptr_size == 8 else "<IIIIIIII"
                try:
                    (
                        nfunc,
                        nfiles,
                        _text_start,
                        funcname_offset,
                        cu_offset,
                        filetab_offset,
                        pctab_offset,
                        pcln_offset,
                    ) = struct.unpack_from(fmt, data, pos + 8)
                except Exception:
                    continue

                if nfunc == 0 or nfunc > 500000 or funcname_offset == 0:
                    continue

                raw_names = _extract_pclntab_names(
                    data,
                    pos,
                    funcname_offset,
                    (cu_offset, filetab_offset, pctab_offset, pcln_offset),
                )

                if raw_names:
                    meta = {
                        "pclntab_offset": pos,
                        "pclntab_version": ver_tag,
                        "ptr_size": ptr_size,
                        "nfunc_declared": nfunc,
                        "nfiles": nfiles,
                    }
                    return raw_names, meta

            elif ver_tag in ("go1.16", "go1.16-1.17"):
                if pos + 8 + 7 * ptr_size > len(data):
                    continue
                fmt = "<QQQQQQQ" if ptr_size == 8 else "<IIIIIII"
                try:
                    (
                        nfunc,
                        nfiles,
                        funcname_offset,
                        cu_offset,
                        filetab_offset,
                        pctab_offset,
                        pcln_offset,
                    ) = struct.unpack_from(fmt, data, pos + 8)
                except Exception:
                    continue

                if nfunc == 0 or nfunc > 500000 or funcname_offset == 0:
                    continue

                raw_names = _extract_pclntab_names(
                    data,
                    pos,
                    funcname_offset,
                    (cu_offset, filetab_offset, pctab_offset, pcln_offset),
                )

                if raw_names:
                    meta = {
                        "pclntab_offset": pos,
                        "pclntab_version": ver_tag,
                        "ptr_size": ptr_size,
                        "nfunc_declared": nfunc,
                        "nfiles": nfiles,
                    }
                    return raw_names, meta

            elif ver_tag in ("go1.2", "go1.2-1.15"):
                try:
                    nfunc = struct.unpack_from(
                        "<Q" if ptr_size == 8 else "<I", data, pos + 8
                    )[0]
                except Exception:
                    continue

                if nfunc == 0 or nfunc > 500000:
                    continue

                functab_start = pos + 8 + ptr_size
                raw_names = []
                for i in range(min(nfunc, 50_000)):
                    func_off_pos = functab_start + (2 * i + 1) * ptr_size
                    if func_off_pos + ptr_size > len(data):
                        break
                    func_off = struct.unpack_from(
                        "<Q" if ptr_size == 8 else "<I", data, func_off_pos
                    )[0]
                    func_struct_pos = pos + func_off
                    if func_struct_pos + ptr_size + 4 <= len(data):
                        name_off = struct.unpack_from(
                            "<i", data, func_struct_pos + ptr_size
                        )[0]
                        name_pos = pos + name_off
                        if 0 <= name_pos < len(data):
                            end_name = data.find(b"\x00", name_pos)
                            if end_name != -1 and 1 < (end_name - name_pos) < 1024:
                                s = data[name_pos:end_name].decode(
                                    "utf-8", errors="ignore"
                                )
                                if s and "\n" not in s:
                                    raw_names.append(s)

                if raw_names:
                    meta = {
                        "pclntab_offset": pos,
                        "pclntab_version": ver_tag,
                        "ptr_size": ptr_size,
                        "nfunc_declared": nfunc,
                        "nfiles": 0,
                    }
                    return raw_names, meta

    return [], None


def classify_functions(all_funcs: list[str]) -> tuple[list[str], list[str]]:
    """Separate custom / user application functions from Go runtime/stdlib functions."""
    user_funcs: list[str] = []
    runtime_funcs: list[str] = []
    runtime_prefixes = (
        "runtime.",
        "runtime/",
        "_.",
        "crypto/internal/",
        "crypto/fips140",
        "internal/",
        "go:",
        "sync.",
        "sync/",
        "syscall.",
        "reflect.",
        "time.",
        "os.",
        "fmt.",
        "math.",
        "math/",
        "strconv.",
        "strings.",
        "unicode.",
        "io.",
        "path.",
        "bufio.",
        "bytes.",
        "context.",
        "errors.",
        "sort.",
        "type:.eq.",
    )
    for fn in all_funcs:
        if fn.startswith(runtime_prefixes) or fn in {
            "cmpbody",
            "memeqbody",
            "countbody",
            "indexbody",
            "indexbytebody",
            "aeshashbody",
            "memclrNoHeapPointers",
            "memmove",
        }:
            runtime_funcs.append(fn)
        else:
            user_funcs.append(fn)
    return user_funcs, runtime_funcs


def inspect_go_binary(
    file_path: str,
    max_user_funcs: int | None = None,
    *,
    max_file_bytes: int = MAX_GO_BINARY_BYTES,
) -> dict[str, Any]:
    """Top-level Go binary static triage."""
    if not os.path.exists(file_path):
        return {"error": f"File not found: {file_path}", "is_go": False}
    if not os.path.isfile(file_path):
        return {"error": f"Not a regular file: {file_path}", "is_go": False}

    try:
        disk_size = os.path.getsize(file_path)
    except OSError as exc:
        return {"error": f"Cannot stat file: {exc}", "is_go": False}
    if max_file_bytes > 0 and disk_size > max_file_bytes:
        return {
            "error": (
                f"File size ({disk_size} bytes) exceeds limit ({max_file_bytes} bytes): {file_path}"
            ),
            "is_go": False,
        }

    with open(file_path, "rb") as f:
        data = f.read(max_file_bytes + 1) if max_file_bytes > 0 else f.read()
    if max_file_bytes > 0 and len(data) > max_file_bytes:
        return {
            "error": (
                f"File size exceeds limit ({max_file_bytes} bytes): {file_path}"
            ),
            "is_go": False,
        }

    file_size = len(data)
    fmt = "raw"
    arch = "unknown"
    if data.startswith(b"MZ"):
        fmt = "pe"
        if len(data) >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 6 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
                arch = _PE_MACHINE_MAP.get(machine, "unknown")
    elif data.startswith(b"\x7fELF"):
        fmt = "elf"
        if len(data) >= 20:
            ei_data = data[5]
            endian = ">" if ei_data == 2 else "<"
            e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
            arch = _ELF_MACHINE_MAP.get(e_machine, "unknown")
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        if len(data) >= 8:
            fmt = "macho"
            endian = ">" if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf") else "<"
            cputype = struct.unpack_from(f"{endian}I", data, 4)[0]
            arch = _MACHO_CPU_MAP.get(cputype, "unknown")
    elif data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") and len(data) >= 8:
        nfat_arch = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat_arch <= 32:
            fmt = "macho"
            if nfat_arch == 1 and len(data) >= 12:
                cputype = struct.unpack_from(">I", data, 8)[0]
                arch = _MACHO_CPU_MAP.get(cputype, "universal")
            else:
                arches: set[str] = set()
                ent_size = 32 if data[:4] == b"\xca\xfe\xba\xbf" else 20
                for i in range(nfat_arch):
                    ep = 8 + i * ent_size
                    if ep + 4 > len(data):
                        break
                    cputype = struct.unpack_from(">I", data, ep)[0]
                    arches.add(_MACHO_CPU_MAP.get(cputype, "unknown"))
                if len(arches) == 1:
                    arch = next(iter(arches))
                else:
                    arch = "universal"
    elif data.startswith(b"\x00asm\x01\x00\x00\x00"):
        fmt = "wasm"
        arch = "wasm32"

    build_info = parse_go_buildinfo(data)
    func_names, pcln_meta = parse_pclntab_functions(data)

    is_go = bool(build_info or pcln_meta)
    if not is_go:
        return {
            "file": os.path.basename(file_path),
            "size": file_size,
            "format": fmt,
            "architecture": arch,
            "is_go": False,
            "message": "No Go buildinfo magic or pclntab structures found.",
        }

    user_funcs, runtime_funcs = classify_functions(func_names)
    mod_info = build_info.get("module_info", {}) if build_info else {}

    return {
        "file": os.path.basename(file_path),
        "size": file_size,
        "format": fmt,
        "architecture": arch,
        "is_go": True,
        "compiler_version": build_info.get("go_version") if build_info else None,
        "encoding": build_info.get("encoding") if build_info else None,
        "module_path": mod_info.get("module_path"),
        "dependencies": mod_info.get("dependencies", []),
        "build_settings": mod_info.get("build_settings", {}),
        "pclntab": pcln_meta,
        "function_statistics": {
            "total_extracted": len(func_names),
            "user_functions_count": len(user_funcs),
            "runtime_functions_count": len(runtime_funcs),
        },
        "user_functions": user_funcs[:max_user_funcs] if max_user_funcs is not None else user_funcs,
    }
