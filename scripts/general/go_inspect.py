#!/usr/bin/env python3
"""
Go Binary Inspector (go_inspect.py)
Direct static inspection of Go binaries without decompilation.
Extracts Go version, module path, dependencies, build settings, and pclntab function symbols.
Inspired by REA (Reverse Engineer Anything).
"""

from __future__ import annotations

import argparse
import json
import os
import struct
from typing import Any, Dict, List, Optional, Tuple

BUILDINFO_MAGIC = b"\xff Go buildinf:"
PCLNTAB_MAGICS = {
    b"\xf1\xff\xff\xff": "go1.20+",
    b"\xf0\xff\xff\xff": "go1.18-1.19",
    b"\xfa\xff\xff\xff": "go1.16-1.17",
    b"\xfb\xff\xff\xff": "go1.2-1.15",
}
MODULE_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
MODULE_END = bytes.fromhex("f932433186182072008242104116d8f2")


def read_uleb128(data: bytes, offset: int) -> Tuple[int, int]:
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


def parse_module_text(text: str) -> Dict[str, Any]:
    module_path: Optional[str] = None
    main_mod: Optional[Dict[str, Any]] = None
    deps: List[Dict[str, Any]] = []
    settings: Dict[str, str] = {}
    last_mod: Optional[Dict[str, Any]] = None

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
            dep_entry = {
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


def parse_go_buildinfo(data: bytes) -> Optional[Dict[str, Any]]:
    pos = data.find(BUILDINFO_MAGIC)
    if pos == -1:
        return None

    if pos + 32 > len(data):
        return None

    ptr_size = data[pos + 14]
    flags = data[pos + 15]
    if ptr_size not in (4, 8):
        return None

    encoding = "inline" if (flags & 2) != 0 else "pointer"
    go_version = None
    module_info: Dict[str, Any] = {}

    if encoding == "inline":
        curr = pos + 32
        v_len, v_n = read_uleb128(data, curr)
        curr += v_n
        if curr + v_len <= len(data):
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
    else:
        # Legacy pointer format (Go <= 1.17)
        # In raw bytes without full section map, version string usually follows nearby
        # Try search nearby ascii strings
        start_search = pos + 16
        end_search = min(len(data), pos + 1024)
        sample = data[start_search:end_search]
        import re

        m = re.search(rb"go1\.[0-9]+(\.[0-9]+)?", sample)
        if m:
            go_version = m.group(0).decode("ascii", errors="ignore")

    return {
        "header_offset": pos,
        "ptr_size": ptr_size,
        "encoding": encoding,
        "go_version": go_version,
        "module_info": module_info,
    }


def parse_pclntab_functions(data: bytes) -> Tuple[List[str], Optional[Dict[str, Any]]]:
    """Find and parse pclntab function names table."""
    for magic_bytes, ver_tag in PCLNTAB_MAGICS.items():
        idx = 0
        while True:
            pos = data.find(magic_bytes, idx)
            if pos == -1:
                break
            idx = pos + 1
            if pos % 4 != 0:
                continue

            if pos + 64 > len(data):
                continue

            magic_val, pad, min_lc, ptr_size = struct.unpack_from("<IHBB", data, pos)
            if ptr_size not in (4, 8) or min_lc not in (1, 2, 4):
                continue

            if ver_tag in ("go1.18", "go1.18-1.19", "go1.20+"):
                fmt = "<QQQQQQQQ" if ptr_size == 8 else "<IIIIIIII"
                try:
                    (
                        nfunc,
                        nfiles,
                        text_start,
                        funcname_offset,
                        cu_offset,
                        filetab_offset,
                        pctab_offset,
                        pcln_offset,
                    ) = struct.unpack_from(fmt, data, pos + 8)
                except Exception:
                    continue

                # Sanity checks
                if nfunc == 0 or nfunc > 500000 or funcname_offset == 0:
                    continue

                # Determine funcnametab bounds
                tab_start = pos + funcname_offset
                candidates = [
                    off
                    for off in (cu_offset, filetab_offset, pctab_offset, pcln_offset)
                    if off > funcname_offset
                ]
                tab_end = pos + min(candidates) if candidates else tab_start + 65536
                if tab_start >= len(data):
                    continue
                tab_end = min(tab_end, len(data))

                names_block = data[tab_start:tab_end]
                raw_names = [
                    s.decode("utf-8", errors="ignore")
                    for s in names_block.split(b"\x00")
                    if s and len(s) > 1 and b"\n" not in s
                ]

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

                # Sanity checks
                if nfunc == 0 or nfunc > 500000 or funcname_offset == 0:
                    continue

                # Determine funcnametab bounds
                tab_start = pos + funcname_offset
                candidates = [
                    off
                    for off in (cu_offset, filetab_offset, pctab_offset, pcln_offset)
                    if off > funcname_offset
                ]
                tab_end = pos + min(candidates) if candidates else tab_start + 65536
                if tab_start >= len(data):
                    continue
                tab_end = min(tab_end, len(data))

                names_block = data[tab_start:tab_end]
                raw_names = [
                    s.decode("utf-8", errors="ignore")
                    for s in names_block.split(b"\x00")
                    if s and len(s) > 1 and b"\n" not in s
                ]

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
                for i in range(nfunc):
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


def classify_functions(all_funcs: List[str]) -> Tuple[List[str], List[str]]:
    """Separate custom / user application functions from Go runtime/stdlib functions."""
    user_funcs = []
    runtime_funcs = []
    runtime_prefixes = (
        "runtime.",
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
        if fn.startswith(runtime_prefixes) or fn in ("cmpbody", "memeqbody"):
            runtime_funcs.append(fn)
        else:
            user_funcs.append(fn)
    return user_funcs, runtime_funcs


def inspect_go_binary(file_path: str, max_user_funcs: Optional[int] = None) -> Dict[str, Any]:
    """Top-level Go binary static triage."""
    if not os.path.exists(file_path):
        return {"error": f"File not found: {file_path}", "is_go": False}

    with open(file_path, "rb") as f:
        data = f.read()

    file_size = len(data)

    # Basic container detection
    fmt = "raw"
    arch = "unknown"
    if data.startswith(b"MZ"):
        fmt = "pe"
        if b"PE\x00\x00" in data[:1024]:
            pe_off = data.find(b"PE\x00\x00")
            if pe_off + 6 <= len(data):
                machine = struct.unpack_from("<H", data, pe_off + 4)[0]
                if machine == 0x8664:
                    arch = "x64"
                elif machine == 0x14C:
                    arch = "x86"
                elif machine == 0xAA64:
                    arch = "arm64"
    elif data.startswith(b"\x7fELF"):
        fmt = "elf"
        if len(data) > 19:
            bits = data[4]
            arch = "x64" if bits == 2 else "x86"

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

    result = {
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

    return result


def main():
    parser = argparse.ArgumentParser(description="Go binary static triage")
    parser.add_argument("binary", help="Path to Go executable")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    parser.add_argument("--max-funcs", type=int, default=100, help="Max user functions to display")
    args = parser.parse_args()

    res = inspect_go_binary(args.binary, max_user_funcs=args.max_funcs)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if not res.get("is_go"):
            print(f"[!] {res.get('file')}: Not a Go binary or symbols stripped.")
            return

        print(f"[*] Target: {res.get('file')} ({res.get('format')}/{res.get('architecture')})")
        print(f"[*] Go Version: {res.get('compiler_version') or 'Unknown'}")
        if res.get("module_path"):
            print(f"[*] Module Path: {res.get('module_path')}")
        deps = res.get("dependencies", [])
        if deps:
            print(f"[*] Dependencies ({len(deps)} modules):")
            for d in deps[:10]:
                print(f"    - {d.get('path')} @ {d.get('version')}")
        settings = res.get("build_settings", {})
        if settings:
            print("[*] Key Build Settings:")
            for k in ("GOOS", "GOARCH", "CGO_ENABLED", "-compiler", "-buildmode"):
                if k in settings:
                    print(f"    {k} = {settings[k]}")
        stats = res.get("function_statistics", {})
        print(f"[*] Functions: Total {stats.get('total_extracted')}, User/App {stats.get('user_functions_count')}")
        user_fn = res.get("user_functions", [])
        if user_fn:
            print(f"[*] Sample User Functions (showing {len(user_fn)}):")
            for f in user_fn[:15]:
                print(f"    -> {f}")


if __name__ == "__main__":
    main()
