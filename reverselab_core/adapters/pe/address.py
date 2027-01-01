"""Canonical zero-dependency PE header/section parser and RVA/VA/offset resolver."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..._binary import u16_le, u32_le, u64_le


def _parse_int(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError("address must be an integer or hex string, not bool")
    if isinstance(value, int):
        return value
    text = value.strip()
    if not text:
        raise ValueError("address is required")
    return int(text, 16) if text.lower().startswith("0x") else int(text, 0)


def _read_header(path: Path) -> bytes:
    with path.open("rb") as f:
        return f.read(0x10000)


def coff_string_table_bounds(data: bytes, sym_ptr: int, num_syms: int) -> tuple[int, int]:
    """Return `(offset, size)` of the COFF string table following the symbol table, or `(0, 0)`."""
    if sym_ptr <= 0 or num_syms < 0:
        return 0, 0
    strtab_off = sym_ptr + num_syms * 18
    if strtab_off < 0 or strtab_off + 4 > len(data):
        return 0, 0
    raw_size = u32_le(data, strtab_off)
    if raw_size < 4:
        return 0, 0
    return strtab_off, min(raw_size, len(data) - strtab_off, 16 * 1024 * 1024)


def resolve_coff_section_name(raw_name: bytes, data: bytes, strtab_off: int, strtab_size: int) -> str:
    """Decode an 8-byte PE section name, resolving COFF `/N` long names via the string table."""
    sec_name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    if sec_name.startswith("/") and sec_name[1:].isdigit() and strtab_size >= 4:
        rel = int(sec_name[1:])
        abs_off = strtab_off + rel
        if 4 <= rel < strtab_size and abs_off < len(data):
            end_limit = min(strtab_off + strtab_size, len(data), abs_off + 128)
            nul = data.find(b"\x00", abs_off, end_limit)
            resolved = data[abs_off : end_limit if nul < 0 else nul].decode("utf-8", errors="replace")
            if resolved:
                return resolved
    return sec_name


def pe_info_bytes(data: bytes, *, label: str = "") -> dict[str, Any]:
    """Parse DOS/NT headers, data-directory metadata, and section table from PE bytes."""
    suffix = f": {label}" if label else ""
    if len(data) < 0x40:
        raise ValueError(f"file too small for PE header{suffix}")
    if data[:2] != b"MZ":
        raise ValueError(f"not a PE/MZ file{suffix}")

    pe_offset = u32_le(data, 0x3C)
    if pe_offset + 24 > len(data):
        raise ValueError(f"PE header is outside readable header range{suffix}")
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"invalid PE signature at 0x{pe_offset:X}{suffix}")

    file_header = pe_offset + 4
    machine = u16_le(data, file_header)
    number_of_sections = u16_le(data, file_header + 2)
    sym_ptr = u32_le(data, file_header + 8)
    num_syms = u32_le(data, file_header + 12)
    strtab_off, strtab_size = coff_string_table_bounds(data, sym_ptr, num_syms)
    size_of_optional_header = u16_le(data, pe_offset + 20)
    optional_header = pe_offset + 24
    section_table = optional_header + size_of_optional_header
    if size_of_optional_header < 64 or section_table > len(data):
        raise ValueError(f"PE optional header is truncated{suffix}")
    magic = u16_le(data, optional_header)
    if magic == 0x10B:
        bits = 32
        image_base = u32_le(data, optional_header + 28)
        number_of_directories_offset = 92
        directories_rel_offset = 96
    elif magic == 0x20B:
        bits = 64
        image_base = u64_le(data, optional_header + 24)
        number_of_directories_offset = 108
        directories_rel_offset = 112
    else:
        raise ValueError(f"unsupported PE optional header magic: 0x{magic:X}")
    size_of_headers = u32_le(data, optional_header + 60)
    directory_count = (
        u32_le(data, optional_header + number_of_directories_offset)
        if size_of_optional_header >= number_of_directories_offset + 4
        else 0
    )

    sections = []
    for index in range(number_of_sections):
        entry = section_table + index * 40
        if entry + 40 > len(data):
            raise ValueError("section table exceeds readable header range")
        name = resolve_coff_section_name(data[entry : entry + 8], data, strtab_off, strtab_size)
        virtual_size = u32_le(data, entry + 8)
        virtual_address = u32_le(data, entry + 12)
        size_of_raw_data = u32_le(data, entry + 16)
        pointer_to_raw_data = u32_le(data, entry + 20)
        characteristics = u32_le(data, entry + 36)
        sections.append(
            {
                "index": index,
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "size_of_raw_data": size_of_raw_data,
                "pointer_to_raw_data": pointer_to_raw_data,
                "characteristics": characteristics,
            }
        )

    return {
        "path": label,
        "pe_offset": pe_offset,
        "machine": machine,
        "bits": bits,
        "image_base": image_base,
        "size_of_headers": size_of_headers,
        "number_of_sections": number_of_sections,
        "size_of_optional_header": size_of_optional_header,
        "optional_header_offset": optional_header,
        "directories_rel_offset": directories_rel_offset,
        "directories_offset": optional_header + directories_rel_offset,
        "directory_count": directory_count,
        "sections": sections,
    }


def pe_info(path: Path) -> dict[str, Any]:
    """Parse DOS/NT headers and section table from the leading 64 KiB of a PE file."""
    info = pe_info_bytes(_read_header(path), label=str(path))
    info["path"] = str(path)
    return info


def _header_limit(sections: list[dict[str, Any]], size_of_headers: int, *, rva_key: str, rsize_key: str, rptr_key: str) -> int:
    first_section_rva = min(
        (int(s[rva_key]) for s in sections if int(s[rva_key]) > 0),
        default=0,
    )
    first_raw_offset = min(
        (int(s[rptr_key]) for s in sections if int(s[rsize_key]) > 0 and int(s[rptr_key]) > 0),
        default=0,
    )
    limit = size_of_headers
    if first_section_rva > 0:
        limit = min(limit, first_section_rva) if limit > 0 else first_section_rva
    if first_raw_offset > 0:
        limit = min(limit, first_raw_offset) if limit > 0 else first_raw_offset
    return limit


def rva_to_file_offset(info: dict[str, Any], rva: int) -> dict[str, Any]:
    """Map an RVA using a `pe_info()` or `inspect_pe()` dict, rejecting header gaps and virtual tails."""
    if rva < 0:
        raise ValueError("RVA must be >= 0")

    raw_sections = info["sections"]
    normalized_sections: list[dict[str, Any]] = []
    for sec in raw_sections:
        normalized_sections.append(
            {
                "name": sec["name"],
                "virtual_address": sec["virtual_address"],
                "virtual_size": sec["virtual_size"],
                "size_of_raw_data": sec["size_of_raw_data"] if "size_of_raw_data" in sec else sec["raw_size"],
                "pointer_to_raw_data": (
                    sec["pointer_to_raw_data"] if "pointer_to_raw_data" in sec else sec["raw_offset"]
                ),
            }
        )

    image_base = info["image_base"]
    if isinstance(image_base, str):
        image_base = _parse_int(image_base)

    # Header RVAs map 1:1 to file offsets only within SizeOfHeaders (bounded by
    # the first section's RVA and first non-zero raw offset so unmapped header
    # padding [SizeOfHeaders, first_section_rva) never aliases into .text bytes).
    limit = _header_limit(
        normalized_sections,
        int(info.get("size_of_headers") or 0),
        rva_key="virtual_address",
        rsize_key="size_of_raw_data",
        rptr_key="pointer_to_raw_data",
    )
    if rva < limit:
        return {
            "file_offset": rva,
            "rva": rva,
            "section": "Headers",
            "image_base": image_base,
            "max_contiguous_raw_bytes": limit - rva,
        }

    for section in normalized_sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["size_of_raw_data"])
        end = start + span
        if start <= rva < end:
            delta = rva - start
            if section["pointer_to_raw_data"] == 0 or delta >= section["size_of_raw_data"]:
                raise ValueError(
                    f"RVA 0x{rva:X} is inside virtual tail of section {section['name']} but has no raw file bytes"
                )
            return {
                "file_offset": section["pointer_to_raw_data"] + delta,
                "rva": rva,
                "section": section["name"],
                "image_base": image_base,
                "max_contiguous_raw_bytes": section["size_of_raw_data"] - delta,
            }

    raise ValueError(f"RVA is not mapped to file bytes: 0x{rva:X}")


def rva_to_offset(path: Path, rva: int) -> dict[str, Any]:
    """Resolve an RVA to a file offset for the PE at `path`."""
    return rva_to_file_offset(pe_info(path), rva)


def address_to_offset(path: Path, address: int | str, address_type: str = "auto") -> dict[str, Any]:
    """Resolve an auto/file_offset/rva/va address to a file offset for the PE at `path`."""
    parsed = _parse_int(address)
    if parsed < 0:
        raise ValueError("address must be >= 0")
    kind = address_type.lower().strip()
    info = pe_info(path)

    if kind in ("file", "file_offset", "offset", "fo"):
        return {
            "file_offset": parsed,
            "address": parsed,
            "address_type": "file_offset",
            "image_base": info["image_base"],
            "section": "",
        }
    if kind == "rva":
        mapped = rva_to_file_offset(info, parsed)
        mapped["address"] = parsed
        mapped["address_type"] = "rva"
        return mapped
    if kind == "va":
        if parsed < info["image_base"]:
            raise ValueError(f"VA 0x{parsed:X} is below image base 0x{info['image_base']:X}")
        rva = parsed - info["image_base"]
        mapped = rva_to_file_offset(info, rva)
        mapped["address"] = parsed
        mapped["address_type"] = "va"
        return mapped
    if kind != "auto":
        raise ValueError("address_type must be one of: auto, file_offset, rva, va")

    if parsed >= info["image_base"]:
        mapped = rva_to_file_offset(info, parsed - info["image_base"])
        mapped["address"] = parsed
        mapped["address_type"] = "va"
        return mapped

    try:
        mapped = rva_to_file_offset(info, parsed)
        mapped["address"] = parsed
        mapped["address_type"] = "rva"
        return mapped
    except ValueError:
        return {
            "file_offset": parsed,
            "address": parsed,
            "address_type": "file_offset",
            "image_base": info["image_base"],
            "section": "",
        }


def _rva_to_offset(
    rva: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> int | None:
    """Resolve an RVA against inspector-style section dicts; returns None if unmapped."""
    if rva < 0:
        return None
    limit = _header_limit(
        sections,
        size_of_headers,
        rva_key="virtual_address",
        rsize_key="raw_size",
        rptr_key="raw_offset",
    )
    if rva < limit:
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
    """Return section name containing `rva`, or empty string."""
    if rva <= 0:
        return ""
    for sec in sections:
        start = int(sec["virtual_address"])
        span = max(int(sec["virtual_size"]), int(sec["raw_size"]))
        if start <= rva < start + span:
            return str(sec["name"])
    return ""
