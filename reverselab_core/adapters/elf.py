"""Zero-dependency pure-Python ELF32/ELF64 static triage, checksec & GDB script engine."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from .._binary import read_cstr, shannon_entropy

_MAX_READ_BYTES = 64 * 1024 * 1024

_ELF_TYPES: dict[int, str] = {
    0: "ET_NONE",
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
    258: "LoongArch",
}

# Program header types
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552

# Program header flags
_PF_X = 0x1

# Section header types
_SHT_SYMTAB = 2
_SHT_DYNAMIC = 6
_SHT_DYNSYM = 11

# Dynamic tags
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000

_DANGEROUS_IMPORTS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execve",
        "execl",
        "execvp",
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "gets",
        "scanf",
        "memcpy",
        "mprotect",
        "dlopen",
        "dlsym",
        "ptrace",
        "prctl",
        "socket",
        "connect",
        "recv",
        "send",
    }
)


def _shannon_entropy(blob: bytes) -> float:
    return shannon_entropy(blob, decimals=3)


def _cstr(table: bytes, offset: int) -> str:
    return read_cstr(table, offset, max_len=512, require_nul=True)


def _parse_symbols(
    data: bytes,
    sym_sec: dict[str, Any],
    strtab: bytes,
    *,
    is_64: bool,
    endian: str,
    max_symbols: int = 2000,
) -> tuple[list[str], list[str]]:
    """Return (imported_undefined_symbols, defined_symbols)."""
    entsize = sym_sec["entsize"] or (24 if is_64 else 16)
    off = sym_sec["offset"]
    size = sym_sec["size"]
    if entsize < (24 if is_64 else 16) or off + size > len(data):
        return [], []
    count = min(size // entsize, max_symbols)
    imports: list[str] = []
    defined: list[str] = []
    for i in range(count):
        p = off + i * entsize
        if is_64:
            st_name, _st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                f"{endian}IBBHQQ", data, p
            )
        else:
            st_name, _st_value, _st_size, _st_info, _st_other, st_shndx = struct.unpack_from(
                f"{endian}IIIBBH", data, p
            )
        name = _cstr(strtab, st_name)
        if not name:
            continue
        if st_shndx == 0:
            imports.append(name)
        else:
            defined.append(name)
    return imports, defined


def render_gdb_breakpoint_script(triage: dict[str, Any]) -> str:
    """Render a minimal, safe GDB / pwndbg breakpoint script from ELF triage."""
    lines = [
        f"# Auto-generated GDB breakpoint script for {triage.get('name', 'target')}",
        f"# Arch: {triage.get('arch', '')} ({triage.get('bits', '')}-bit) | PIE: {triage.get('checksec', {}).get('pie')}",
        "set pagination off",
        "set disassembly-flavor intel",
    ]
    entry = triage.get("entry_point_hex")
    if triage.get("checksec", {}).get("pie"):
        lines.append("# PIE enabled: use `starti` first, then break on symbols or $base+offset")
        lines.append("starti")
    elif entry:
        lines.append(f"break *{entry}")

    priority_syms = [
        s
        for s in triage.get("dangerous_imports", [])
        if s in {"ptrace", "execve", "system", "mprotect", "dlopen", "connect", "strcmp", "memcmp"}
    ]
    if "main" in triage.get("defined_symbols", []):
        lines.append("break main")
    for sym in priority_syms[:12]:
        lines.append(f"break {sym}")
    return "\n".join(lines) + "\n"


def _vaddr_to_offset(vaddr: int, load_segments: list[tuple[int, int, int]]) -> int | None:
    for p_vaddr, p_offset, p_filesz in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _parse_dynamic_entries(
    data: bytes,
    off: int,
    size: int,
    dynstr: bytes,
    *,
    is_64: bool,
    endian: str,
    entsize: int = 0,
) -> tuple[list[str], str, str, bool, bool]:
    needed_libs: list[str] = []
    rpath = ""
    runpath = ""
    bind_now = False
    is_pie_flag = False
    min_entsize = 16 if is_64 else 8
    step = entsize or min_entsize
    if step < min_entsize or off < 0 or off >= len(data):
        return needed_libs, rpath, runpath, bind_now, is_pie_flag
    end = min(len(data), off + size)
    p = off
    entries_read = 0
    while p + step <= end and entries_read < 4096:
        entries_read += 1
        if is_64:
            d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, p)
        else:
            d_tag, d_val = struct.unpack_from(f"{endian}iI", data, p)
        p += step
        if d_tag == _DT_NULL:
            break
        if d_tag == _DT_NEEDED:
            lib = _cstr(dynstr, d_val)
            if lib:
                needed_libs.append(lib)
        elif d_tag == _DT_RPATH:
            rpath = _cstr(dynstr, d_val)
        elif d_tag == _DT_RUNPATH:
            runpath = _cstr(dynstr, d_val)
        elif d_tag == _DT_BIND_NOW:
            bind_now = True
        elif d_tag == _DT_FLAGS and (d_val & _DF_BIND_NOW):
            bind_now = True
        elif d_tag == _DT_FLAGS_1:
            if d_val & _DF_1_NOW:
                bind_now = True
            if d_val & _DF_1_PIE:
                is_pie_flag = True
    return needed_libs, rpath, runpath, bind_now, is_pie_flag


def inspect_elf(path: str | Path) -> dict[str, Any]:
    """Pure-Python static analysis and `checksec` inspection for ELF32/ELF64 binaries."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"ELF file not found: {target}")

    file_size = target.stat().st_size
    unknowns: list[dict[str, str]] = []
    sha256_hash = hashlib.sha256()
    with target.open("rb") as fh:
        data = fh.read(min(file_size, _MAX_READ_BYTES))
        sha256_hash.update(data)
        if file_size > _MAX_READ_BYTES:
            unknowns.append({"scope": "file", "detail": f"ELF exceeded {_MAX_READ_BYTES} bytes cap; read prefix only"})
            while chunk := fh.read(1024 * 1024):
                sha256_hash.update(chunk)

    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError(f"not a valid ELF binary: {target}")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ValueError(f"unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"unsupported ELF endianness: {ei_data}")

    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    if is_64:
        if len(data) < 64:
            raise ValueError("truncated ELF64 header")
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        )
    else:
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
        )

    # Program headers
    has_gnu_relro = False
    has_gnu_stack = False
    nx_enabled: bool | None = None
    interpreter = ""
    has_dynamic_phdr = False
    load_segments = 0
    load_segments_map: list[tuple[int, int, int]] = []
    pt_dynamic_range: tuple[int, int] | None = None

    for i in range(min(e_phnum, 256)):
        p = e_phoff + i * e_phentsize
        if e_phentsize < (56 if is_64 else 32) or p + e_phentsize > len(data):
            break
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
                f"{endian}IIQQQQQQ", data, p
            )
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = struct.unpack_from(
                f"{endian}IIIIIIII", data, p
            )
        if p_type == _PT_LOAD:
            load_segments += 1
            if p_filesz > 0:
                load_segments_map.append((p_vaddr, p_offset, p_filesz))
        elif p_type == _PT_DYNAMIC:
            has_dynamic_phdr = True
            if p_filesz > 0 and p_offset < len(data):
                pt_dynamic_range = (p_offset, p_filesz)
        elif p_type == _PT_GNU_RELRO:
            has_gnu_relro = True
        elif p_type == _PT_GNU_STACK:
            has_gnu_stack = True
            nx_enabled = not bool(p_flags & _PF_X)
        elif p_type == _PT_INTERP and p_offset + p_filesz <= len(data):
            interpreter = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    if not has_gnu_stack:
        nx_enabled = True  # Modern kernels default stack to NX unless PT_GNU_STACK requests PF_X

    # Section headers
    raw_sections: list[dict[str, Any]] = []
    for i in range(min(e_shnum, 512)):
        sp = e_shoff + i * e_shentsize
        if e_shentsize < (64 if is_64 else 40) or sp + e_shentsize > len(data):
            break
        if is_64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = (
                struct.unpack_from(f"{endian}IIQQQQIIQQ", data, sp)
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = (
                struct.unpack_from(f"{endian}IIIIIIIIII", data, sp)
            )
        raw_sections.append(
            {
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_sections):
        s_sec = raw_sections[e_shstrndx]
        if s_sec["offset"] + s_sec["size"] <= len(data):
            shstrtab = data[s_sec["offset"] : s_sec["offset"] + s_sec["size"]]

    sections: list[dict[str, Any]] = []
    high_entropy_sections: list[str] = []
    for s in raw_sections:
        sname = _cstr(shstrtab, s["name_off"])
        s["name"] = sname
        entropy = 0.0
        if s["size"] > 0 and s["offset"] + s["size"] <= len(data) and s["type"] != 8:  # skip SHT_NOBITS
            sample = data[s["offset"] : s["offset"] + min(s["size"], 2 * 1024 * 1024)]
            entropy = _shannon_entropy(sample)
            if (
                entropy >= 7.2
                and s["size"] >= 1024
                and not sname.startswith((".debug_", ".zdebug_"))
            ):
                high_entropy_sections.append(sname or f"sec@{hex(s['offset'])}")
        sections.append(
            {
                "name": sname,
                "addr": hex(s["addr"]),
                "offset": hex(s["offset"]),
                "size": s["size"],
                "entropy": entropy,
            }
        )

    # Dynamic entries (NEEDED, RPATH, RUNPATH, BIND_NOW, PIE)
    needed_libs: list[str] = []
    rpath = ""
    runpath = ""
    bind_now = False
    is_pie_flag = False
    found_sht_dynamic = False
    for s in raw_sections:
        if s["type"] != _SHT_DYNAMIC:
            continue
        found_sht_dynamic = True
        dynstr = b""
        if 0 <= s["link"] < len(raw_sections):
            ls = raw_sections[s["link"]]
            if ls["offset"] + ls["size"] <= len(data):
                dynstr = data[ls["offset"] : ls["offset"] + ls["size"]]
        s_needed, s_rpath, s_runpath, s_bind, s_pie = _parse_dynamic_entries(
            data,
            s["offset"],
            s["size"],
            dynstr,
            is_64=is_64,
            endian=endian,
            entsize=s["entsize"],
        )
        needed_libs.extend(s_needed)
        if s_rpath:
            rpath = s_rpath
        if s_runpath:
            runpath = s_runpath
        bind_now = bind_now or s_bind
        is_pie_flag = is_pie_flag or s_pie

    # Fallback to PT_DYNAMIC when section headers are stripped (e_shnum == 0)
    if not found_sht_dynamic and pt_dynamic_range is not None:
        dyn_off, dyn_size = pt_dynamic_range
        step = 16 if is_64 else 8
        strtab_vaddr = 0
        strtab_size = 0
        p = dyn_off
        end = min(len(data), dyn_off + dyn_size)
        entries_read = 0
        while p + step <= end and entries_read < 4096:
            entries_read += 1
            if is_64:
                d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, p)
            else:
                d_tag, d_val = struct.unpack_from(f"{endian}iI", data, p)
            p += step
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_STRTAB:
                strtab_vaddr = d_val
            elif d_tag == _DT_STRSZ:
                strtab_size = d_val
        dynstr = b""
        if strtab_vaddr:
            str_off = _vaddr_to_offset(strtab_vaddr, load_segments_map)
            if str_off is not None and str_off < len(data):
                max_slice = min(strtab_size, 4 * 1024 * 1024) if strtab_size > 0 else 65_536
                dynstr = data[str_off : min(len(data), str_off + max_slice)]
        needed_libs, rpath, runpath, bind_now, is_pie_flag = _parse_dynamic_entries(
            data,
            dyn_off,
            dyn_size,
            dynstr,
            is_64=is_64,
            endian=endian,
        )

    # Symbols (.dynsym & .symtab)
    imports: list[str] = []
    defined_symbols: list[str] = []
    has_symtab = False
    for s in raw_sections:
        if s["type"] not in (_SHT_DYNSYM, _SHT_SYMTAB):
            continue
        if s["type"] == _SHT_SYMTAB:
            has_symtab = True
        strtab = b""
        if 0 <= s["link"] < len(raw_sections):
            ls = raw_sections[s["link"]]
            if ls["offset"] + ls["size"] <= len(data):
                strtab = data[ls["offset"] : ls["offset"] + ls["size"]]
        sec_imports, sec_defined = _parse_symbols(data, s, strtab, is_64=is_64, endian=endian)
        imports.extend(sec_imports)
        defined_symbols.extend(sec_defined)

    unique_imports = sorted(set(imports))
    unique_defined = sorted(set(defined_symbols))
    all_syms = set(unique_imports) | set(unique_defined)

    # Checksec calculations
    if not has_gnu_relro:
        relro = "none"
    elif bind_now:
        relro = "full"
    else:
        relro = "partial"

    canary = any(s in all_syms for s in ("__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"))
    fortify = any(s.startswith("__") and s.endswith("_chk") and s != "__stack_chk_fail" for s in unique_imports)
    pie = (e_type == 3) and (is_pie_flag or bool(interpreter) or not has_dynamic_phdr)
    stripped = not has_symtab

    if stripped:
        unknowns.append({"scope": "symbols", "detail": "ELF has no .symtab section (stripped); static function names unavailable"})
    if high_entropy_sections:
        unknowns.append(
            {
                "scope": "packer",
                "detail": f"High-entropy sections detected ({', '.join(high_entropy_sections)}); binary may be packed or encrypted",
            }
        )

    dangerous = sorted(s for s in unique_imports if s.split("@", 1)[0] in _DANGEROUS_IMPORTS)

    result: dict[str, Any] = {
        "is_elf": True,
        "path": str(target),
        "name": target.name,
        "size": file_size,
        "sha256": sha256_hash.hexdigest(),
        "bits": 64 if is_64 else 32,
        "endian": endian_name,
        "elf_type": _ELF_TYPES.get(e_type, f"type_{e_type}"),
        "arch": _ELF_MACHINES.get(e_machine, f"machine_{e_machine}"),
        "entry_point_hex": hex(e_entry),
        "interpreter": interpreter,
        "linking": "dynamic" if has_dynamic_phdr else "static",
        "load_segments": load_segments,
        "checksec": {
            "relro": relro,
            "canary": canary,
            "nx": bool(nx_enabled),
            "pie": pie,
            "fortify": fortify,
            "rpath": rpath,
            "runpath": runpath,
            "stripped": stripped,
        },
        "needed_libs": needed_libs,
        "sections": sections,
        "high_entropy_sections": high_entropy_sections,
        "imports": unique_imports[:300],
        "imports_total": len(unique_imports),
        "dangerous_imports": dangerous,
        "defined_symbols": unique_defined[:200],
        "defined_symbols_total": len(unique_defined),
        "unknowns": unknowns,
    }
    result["gdb_script_preview"] = render_gdb_breakpoint_script(result)
    return result
