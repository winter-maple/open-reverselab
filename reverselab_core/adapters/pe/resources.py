"""Zero-dependency pure-Python PE Resource Directory (`DataDirectory[2]`) parser.

Parses:
  - 3-level `IMAGE_RESOURCE_DIRECTORY` tree with cycle/depth/entry bounds
  - `RT_VERSION` (`VS_VERSIONINFO` fixed file info + UTF-16LE `StringFileInfo`)
  - `RT_MANIFEST` (UAC `requestedExecutionLevel`, `uiAccess`, `autoElevate`, `assemblyIdentity`)
  - Embedded payload detection across `RT_RCDATA` and custom resources (entropy + magic sniff)
  - Masquerading check comparing `OriginalFilename` vs on-disk file name
"""

from __future__ import annotations

import hashlib
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..._binary import OLE2_MAGIC, PDF_MAGIC, shannon_entropy, u16_le, u32_le
from .address import _rva_to_offset

_MAX_RESOURCE_ENTRIES = 512
_MAX_ENTRIES_PER_TYPE = 48
_MAX_ROOT_TYPES = 64
_MAX_RESOURCE_DEPTH = 4
_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_VERSION_BYTES = 256 * 1024
_MAX_LEAF_HASH_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_HASH_BYTES = 32 * 1024 * 1024
_HIGH_ENTROPY_THRESHOLD = 7.0
_HIGH_ENTROPY_MIN_BYTES = 256
_PRIORITY_RESOURCE_TYPES = frozenset({"RT_VERSION", "RT_MANIFEST", "RT_RCDATA"})

_RESOURCE_TYPE_NAMES: dict[int, str] = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}

_VERSION_KEYS: tuple[str, ...] = (
    "CompanyName",
    "FileDescription",
    "FileVersion",
    "InternalName",
    "LegalCopyright",
    "OriginalFilename",
    "ProductName",
    "ProductVersion",
    "Comments",
)

_HIGH_RISK_PAYLOAD_TYPES: frozenset[str] = frozenset({"pe", "elf", "zip", "cab", "7z", "ole2", "gzip", "zlib"})


def _read_rsrc_name(data: bytes, rsrc_base: int, name_rel: int) -> str:
    off = rsrc_base + (name_rel & 0x7FFFFFFF)
    if off < rsrc_base or off + 2 > len(data):
        return ""
    char_len = min(u16_le(data, off), 128)
    raw = data[off + 2 : off + 2 + char_len * 2]
    return raw.decode("utf-16-le", errors="replace").strip("\x00")


def _sniff_resource_magic(blob: bytes) -> str:
    if len(blob) < 4:
        return ""
    if blob[:2] == b"MZ" and len(blob) >= 0x40:
        lfanew = u32_le(blob, 0x3C)
        if 0x40 <= lfanew <= len(blob) - 4 and blob[lfanew : lfanew + 4] == b"PE\x00\x00":
            return "pe"
    if blob[:4] == b"\x7fELF":
        return "elf"
    if blob[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if blob[:4] == b"MSCF":
        return "cab"
    if blob[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if blob[:8] == OLE2_MAGIC:
        return "ole2"
    if blob[:5] == PDF_MAGIC:
        return "pdf"
    if blob[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if blob[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        return "zlib"
    head_stripped = blob[:64].lstrip(b"\xef\xbb\xbf\xff\xfe\x00 \t\r\n")
    if head_stripped.startswith((b"<?xml", b"<assembly", b"<html", b"<!DOCTYPE")):
        return "xml"
    return ""


def _align4(pos: int) -> int:
    return (pos + 3) & ~3


def _parse_version_block(blob: bytes) -> dict[str, Any]:
    """Parse `VS_VERSIONINFO` (`VS_FIXEDFILEINFO` + UTF-16LE `StringFileInfo`)."""
    out: dict[str, Any] = {}
    if not blob or len(blob) < 40:
        return out
    view = blob[:_MAX_VERSION_BYTES]

    # 1. Fixed file info (signature 0xFEEF04BD)
    sig_pos = view.find(b"\xbd\x04\xef\xfe")
    if sig_pos >= 0 and sig_pos + 52 <= len(view):
        (
            _sig,
            _struc_ver,
            file_ver_ms,
            file_ver_ls,
            prod_ver_ms,
            prod_ver_ls,
        ) = struct.unpack_from("<IIIIII", view, sig_pos)
        out["file_version_fixed"] = (
            f"{(file_ver_ms >> 16) & 0xFFFF}.{file_ver_ms & 0xFFFF}."
            f"{(file_ver_ls >> 16) & 0xFFFF}.{file_ver_ls & 0xFFFF}"
        )
        out["product_version_fixed"] = (
            f"{(prod_ver_ms >> 16) & 0xFFFF}.{prod_ver_ms & 0xFFFF}."
            f"{(prod_ver_ls >> 16) & 0xFFFF}.{prod_ver_ls & 0xFFFF}"
        )

    # 2. Structured UTF-16LE StringTable / String walker
    strings: dict[str, str] = {}

    seen_structured_keys: set[str] = set()

    def _walk_node(pos: int, limit: int, depth: int) -> None:
        if depth > 6 or pos + 6 > limit:
            return
        w_len, w_val_len, w_type = struct.unpack_from("<HHH", view, pos)
        if w_len < 6:
            return
        node_end = min(limit, pos + w_len)
        key_start = pos + 6
        # UTF-16LE NUL-terminated szKey
        key_end = key_start
        while key_end + 2 <= node_end:
            if view[key_end : key_end + 2] == b"\x00\x00":
                break
            key_end += 2
        key = view[key_start:key_end].decode("utf-16-le", errors="replace").strip()
        cursor = _align4(min(node_end, key_end + 2))

        if w_type == 1 and key and key not in {"VS_VERSION_INFO", "StringFileInfo", "VarFileInfo"}:
            seen_structured_keys.add(key)

        if w_val_len > 0:
            # For String nodes (wType == 1), wValueLength is in UTF-16 code units (2 bytes each)
            val_bytes = w_val_len * 2 if w_type == 1 else w_val_len
            val_end = min(node_end, cursor + val_bytes)
            if w_type == 1 and key and key not in {"VS_VERSION_INFO", "StringFileInfo", "VarFileInfo"}:
                val = view[cursor:val_end].decode("utf-16-le", errors="replace").rstrip("\x00").strip()
                if val and (key in _VERSION_KEYS or len(strings) < 32):
                    strings.setdefault(key, val[:256])
            cursor = _align4(val_end)

        # Recurse into child blocks
        child = cursor
        steps = 0
        while child + 6 <= node_end and steps < 64:
            c_len = u16_le(view, child)
            if c_len < 6:
                break
            _walk_node(child, node_end, depth + 1)
            next_child = _align4(child + c_len)
            if next_child <= child:
                break
            child = next_child
            steps += 1

    _walk_node(0, len(view), 0)

    # 3. Fallback UTF-16LE key search only for keys NOT already seen in structured StringTable nodes
    for key in _VERSION_KEYS:
        if key in strings or key in seen_structured_keys:
            continue
        needle = key.encode("utf-16-le") + b"\x00\x00"
        idx = view.find(needle)
        if idx < 0:
            continue
        val_start = _align4(idx + len(needle))
        if val_start + 2 > len(view):
            continue
        val_end = val_start
        max_end = min(len(view), val_start + 512)
        while val_end + 2 <= max_end:
            if view[val_end : val_end + 2] == b"\x00\x00":
                break
            val_end += 2
        val = view[val_start:val_end].decode("utf-16-le", errors="replace").strip()
        if val and all(ord(ch) >= 0x20 or ch in "\t" for ch in val):
            strings[key] = val[:256]

    if strings:
        out["strings"] = strings
        for field_key in ("CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName", "ProductVersion", "LegalCopyright"):
            if field_key in strings:
                out[field_key] = strings[field_key]
    return out


def _parse_manifest_xml(blob: bytes) -> dict[str, Any]:
    """Parse `RT_MANIFEST` XML safely (without external DTD/entity expansion)."""
    if not blob:
        return {}
    raw = blob[:_MAX_MANIFEST_BYTES]
    if raw.startswith(b"\xff\xfe"):
        text = raw.decode("utf-16-le", errors="replace")
    elif raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16-be", errors="replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw[3:].decode("utf-8", errors="replace")
    else:
        text = raw.decode("utf-8", errors="replace")
    text = text.replace("\x00", "").strip()
    if "<" not in text:
        return {}

    result: dict[str, Any] = {"present": True}
    et_parsed = False

    # 1. Safe XML parse FIRST so commented-out XML cannot spoof real UAC elevation levels
    if "<!DOCTYPE" not in text.upper() and "<!ENTITY" not in text.upper():
        try:
            root = ET.fromstring(text)
            et_parsed = True
            # Only read top-level assemblyIdentity (direct child of <assembly>) to avoid dependency collisions
            for child in root:
                if child.tag.rsplit("}", 1)[-1] == "assemblyIdentity" and "assembly_name" not in result:
                    aname = (child.attrib.get("name") or "").strip()
                    aver = (child.attrib.get("version") or "").strip()
                    if aname:
                        result["assembly_name"] = aname
                    if aver:
                        result["assembly_version"] = aver
            for elem in root.iter():
                local = elem.tag.rsplit("}", 1)[-1]
                if local == "requestedExecutionLevel":
                    if "execution_level" not in result and elem.attrib.get("level"):
                        result["execution_level"] = elem.attrib["level"].strip()
                    if "ui_access" not in result and elem.attrib.get("uiAccess"):
                        result["ui_access"] = elem.attrib["uiAccess"].strip().lower() == "true"
                elif local == "autoElevate" and "auto_elevate" not in result and elem.text:
                    result["auto_elevate"] = elem.text.strip().lower() == "true"
        except ET.ParseError:
            et_parsed = False

    # 2. Fallback regex extraction only when XML failed to parse (with comments stripped first)
    if not et_parsed:
        uncommented = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
        exec_m = re.search(
            r"<(?:\w+:)?requestedExecutionLevel\b[^>]*?\blevel\s*=\s*['\"]([^'\"]+)['\"]",
            uncommented,
            re.IGNORECASE,
        )
        if exec_m:
            result["execution_level"] = exec_m.group(1).strip()
        ui_m = re.search(
            r"<(?:\w+:)?requestedExecutionLevel\b[^>]*?\buiAccess\s*=\s*['\"]([^'\"]+)['\"]",
            uncommented,
            re.IGNORECASE,
        )
        if ui_m:
            result["ui_access"] = ui_m.group(1).strip().lower() == "true"
        auto_m = re.search(
            r"<(?:\w+:)?autoElevate\s*>\s*(true|false)\s*</(?:\w+:)?autoElevate\s*>",
            uncommented,
            re.IGNORECASE,
        )
        if auto_m:
            result["auto_elevate"] = auto_m.group(1).strip().lower() == "true"

    return result


def parse_pe_resources(
    data: bytes,
    dd_rva: int,
    dd_size: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Parse PE Resource Directory (`DataDirectory[2]`) with zero external dependencies."""
    empty: dict[str, Any] = {
        "present": False,
        "entry_count": 0,
        "entries": [],
        "version_info": {},
        "manifest": {},
        "suspicious_resources": [],
        "masquerade_suspected": False,
        "masquerade_detail": "",
    }
    if dd_rva == 0 or dd_size == 0:
        return empty
    rsrc_base = _rva_to_offset(dd_rva, sections, size_of_headers)
    if rsrc_base is None or rsrc_base + 16 > len(data):
        return empty

    entries: list[dict[str, Any]] = []
    entries_per_type: dict[str, int] = {}
    visited_dirs: set[int] = set()
    version_info: dict[str, Any] = {}
    manifest: dict[str, Any] = {}
    suspicious_resources: list[dict[str, Any]] = []
    data_view = memoryview(data)
    leaf_cache: dict[tuple[int, int], tuple[float, str, str, bool]] = {}
    hash_budget = _MAX_TOTAL_HASH_BYTES

    def _walk_dir(dir_off: int, depth: int, path_parts: list[str]) -> None:
        nonlocal version_info, manifest, hash_budget
        if depth > _MAX_RESOURCE_DEPTH:
            return
        if dir_off in visited_dirs or dir_off < rsrc_base or dir_off + 16 > len(data):
            return
        visited_dirs.add(dir_off)

        num_named, num_id = struct.unpack_from("<HH", data, dir_off + 12)
        dir_limit = _MAX_ROOT_TYPES if depth == 0 else _MAX_ENTRIES_PER_TYPE
        total = min(num_named + num_id, dir_limit if depth > 0 else max(num_named + num_id, 0))
        if depth == 0:
            total = min(total, _MAX_ROOT_TYPES)
        table_start = dir_off + 16

        # At root (depth == 0), inspect RT_VERSION / RT_MANIFEST / RT_RCDATA / custom types before icons/bitmaps
        raw_children: list[tuple[int, str, int]] = []
        for idx in range(total):
            e_off = table_start + idx * 8
            if e_off + 8 > len(data):
                break
            name_or_id, offset_to_data = struct.unpack_from("<II", data, e_off)
            if name_or_id & 0x80000000:
                label = _read_rsrc_name(data, rsrc_base, name_or_id) or f"NAME_{idx}"
                is_named = True
            else:
                is_named = False
                if depth == 0:
                    label = _RESOURCE_TYPE_NAMES.get(name_or_id, f"TYPE_{name_or_id}")
                else:
                    label = str(name_or_id)
            prio = 0 if (depth == 0 and (label in _PRIORITY_RESOURCE_TYPES or is_named)) else 1
            raw_children.append((prio, label, offset_to_data))

        if depth == 0:
            raw_children.sort(key=lambda item: item[0])

        for _prio, label, offset_to_data in raw_children:
            root_type = path_parts[0] if path_parts else label
            type_cap = _MAX_RESOURCE_ENTRIES if root_type in _PRIORITY_RESOURCE_TYPES else _MAX_ENTRIES_PER_TYPE
            if len(entries) >= _MAX_RESOURCE_ENTRIES and root_type not in _PRIORITY_RESOURCE_TYPES:
                continue
            if entries_per_type.get(root_type, 0) >= type_cap:
                continue

            if offset_to_data & 0x80000000:
                sub_dir = rsrc_base + (offset_to_data & 0x7FFFFFFF)
                _walk_dir(sub_dir, depth + 1, [*path_parts, label])
            else:
                leaf_off = rsrc_base + offset_to_data
                if leaf_off < rsrc_base or leaf_off + 16 > len(data):
                    continue
                data_rva, data_size, code_page, _reserved = struct.unpack_from("<IIII", data, leaf_off)
                file_off = _rva_to_offset(data_rva, sections, size_of_headers)
                actual_len = 0
                if file_off is not None and 0 <= file_off < len(data) and data_size > 0:
                    actual_len = min(len(data) - file_off, data_size)

                r_type = path_parts[0] if path_parts else label
                r_name = path_parts[1] if len(path_parts) > 1 else (label if len(path_parts) == 1 else "")
                r_lang = label if len(path_parts) >= 2 else ""

                ent = 0.0
                magic = ""
                sha = ""
                sha_truncated = False
                if file_off is not None and actual_len > 0:
                    cache_key = (file_off, actual_len)
                    cached = leaf_cache.get(cache_key)
                    if cached is not None:
                        ent, magic, sha, sha_truncated = cached
                    else:
                        head_bytes = bytes(data_view[file_off : file_off + min(actual_len, 64)])
                        magic = _sniff_resource_magic(head_bytes)
                        ent_len = min(actual_len, 1024 * 1024)
                        ent = shannon_entropy(bytes(data_view[file_off : file_off + ent_len]), decimals=4)
                        hash_take = min(actual_len, _MAX_LEAF_HASH_BYTES, max(0, hash_budget))
                        if hash_take > 0:
                            sha = hashlib.sha256(data_view[file_off : file_off + hash_take]).hexdigest()
                            hash_budget -= hash_take
                            sha_truncated = hash_take < actual_len
                        else:
                            sha = ""
                            sha_truncated = True
                        leaf_cache[cache_key] = (ent, magic, sha, sha_truncated)

                is_high_ent = ent >= _HIGH_ENTROPY_THRESHOLD and actual_len >= _HIGH_ENTROPY_MIN_BYTES

                item: dict[str, Any] = {
                    "type": r_type,
                    "name": r_name,
                    "lang": r_lang,
                    "rva": data_rva,
                    "rva_hex": f"0x{data_rva:x}",
                    "offset": file_off if file_off is not None else -1,
                    "offset_hex": f"0x{file_off:x}" if file_off is not None else "",
                    "size": data_size,
                    "code_page": code_page,
                    "entropy": ent,
                    "is_high_entropy": is_high_ent,
                    "embedded_magic": magic,
                    "sha256": sha,
                }
                if sha_truncated:
                    item["sha256_truncated"] = True
                if len(entries) < _MAX_RESOURCE_ENTRIES:
                    entries.append(item)
                entries_per_type[root_type] = entries_per_type.get(root_type, 0) + 1

                if file_off is not None and actual_len > 0:
                    if r_type == "RT_VERSION" and not version_info:
                        version_info = _parse_version_block(
                            bytes(data_view[file_off : file_off + min(actual_len, _MAX_VERSION_BYTES)])
                        )
                    elif r_type == "RT_MANIFEST" and not manifest:
                        manifest = _parse_manifest_xml(
                            bytes(data_view[file_off : file_off + min(actual_len, _MAX_MANIFEST_BYTES)])
                        )

                if r_type not in {"RT_VERSION", "RT_MANIFEST", "RT_ICON", "RT_GROUP_ICON", "RT_BITMAP"} and (
                    magic in _HIGH_RISK_PAYLOAD_TYPES or is_high_ent
                ):
                    reasons: list[str] = []
                    if magic in _HIGH_RISK_PAYLOAD_TYPES:
                        reasons.append(f"embedded_{magic}")
                    if is_high_ent:
                        reasons.append(f"high_entropy({ent})")
                    suspicious_resources.append(
                        {
                            "type": r_type,
                            "name": r_name,
                            "offset_hex": item["offset_hex"],
                            "size": data_size,
                            "entropy": ent,
                            "embedded_magic": magic,
                            "reasons": reasons,
                        }
                    )

    _walk_dir(rsrc_base, 0, [])

    masquerade_suspected = False
    masquerade_detail = ""
    orig_fname = str(version_info.get("OriginalFilename") or "").strip()
    if orig_fname and sample_name.strip():
        orig_clean = Path(orig_fname.replace("\\", "/")).name.lower()
        disk_clean = Path(sample_name.replace("\\", "/")).name.lower()
        if orig_clean and disk_clean and orig_clean != disk_clean:
            masquerade_suspected = True
            masquerade_detail = f"OriginalFilename {orig_fname!r} differs from on-disk name {sample_name!r}"

    return {
        "present": bool(entries),
        "entry_count": len(entries),
        "entries": entries,
        "version_info": version_info,
        "manifest": manifest,
        "suspicious_resources": suspicious_resources,
        "masquerade_suspected": masquerade_suspected,
        "masquerade_detail": masquerade_detail,
    }
