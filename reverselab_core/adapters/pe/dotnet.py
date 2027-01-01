"""Zero-dependency ECMA-335 (.NET CLR) metadata table & #US user-string parser.

Parses the BSJB metadata root stream headers, `#~`/`#-` compressed metadata tables
(`Module`, `TypeRef`, `TypeDef`, `MethodDef`, `ModuleRef`, `ImplMap` P/Invoke,
`Assembly`, `AssemblyRef`, `ManifestResource`), `#Strings` UTF-8 heap, and `#US`
UTF-16LE user-string heap strictly statically with bounded row/byte caps.
"""

from __future__ import annotations

import struct
from typing import Any

from ..._binary import u16_le, u32_le

_MAX_STREAMS = 32
_MAX_STREAM_BYTES = 32 * 1024 * 1024
_MAX_TYPEDEFS = 300
_MAX_TYPEREFS = 200
_MAX_METHODDEFS = 300
_MAX_PINVOKES = 200
_MAX_ASSEMBLY_REFS = 100
_MAX_RESOURCES = 100
_MAX_US_SCAN = 4096
_MAX_US_INVALID_STEPS = 256
_MAX_US_RETURN = 150
_WANTED_METADATA_STREAMS = frozenset({"#Strings", "#US", "#~", "#-"})

# ECMA-335 II.24.2.6 coded index definitions: (tag_bits, tuple_of_table_ids)
_CODED_INDEX_SPECS: dict[str, tuple[int, tuple[int | None, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (
        5,
        (
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
            0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ),
    ),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (None, None, 0x06, 0x0A, None)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "TypeOrMethodDef": (1, (0x02, 0x06)),
}

_TABLE_NAMES: dict[int, str] = {
    0x00: "Module",
    0x01: "TypeRef",
    0x02: "TypeDef",
    0x04: "Field",
    0x06: "MethodDef",
    0x08: "Param",
    0x09: "InterfaceImpl",
    0x0A: "MemberRef",
    0x0C: "CustomAttribute",
    0x1A: "ModuleRef",
    0x1C: "ImplMap",
    0x20: "Assembly",
    0x23: "AssemblyRef",
    0x28: "ManifestResource",
}

_OBFUSCATOR_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("ConfuserEx", ("ConfusedByAttribute", "ConfuserEx", "Confuser.Core")),
    ("Costura.Fody", ("costura.", "Costura.AssemblyLoader")),
    ("SmartAssembly", ("SmartAssembly.Attributes", "PoweredByAttribute")),
    (".NET Reactor", ("NecroBit", "Eziriz", "NetReactor")),
    ("Dotfuscator", ("DotfuscatorAttribute",)),
    ("Obfuscar", ("Obfuscar",)),
    ("Babel Obfuscator", ("BabelAttribute", "BabelObfuscator")),
    ("Crypto Obfuscator", ("CryptoObfuscator",)),
)

_HIGH_SIGNAL_US_TOKENS: tuple[str, ...] = (
    "http://",
    "https://",
    "ftp://",
    "wss://",
    "hklm\\",
    "hkcu\\",
    "hkey_",
    "software\\microsoft\\windows\\currentversion\\run",
    "powershell",
    "cmd.exe",
    "amsi",
    "virtualalloc",
    "select ",
    "bearer ",
    "password",
    "secret",
    "token",
    "license",
    "aes",
    "rsa",
    "hmac",
)


def parse_bsjb_stream_headers(data: bytes, meta_off: int, ver_len: int) -> list[dict[str, Any]]:
    """Parse BSJB metadata stream directory entries `(name, offset, size)` relative to `meta_off`."""
    entries: list[dict[str, Any]] = []
    pos = meta_off + 16 + ver_len
    if pos + 4 > len(data):
        return entries
    num_streams = min(u16_le(data, pos + 2), _MAX_STREAMS)
    pos += 4
    for _ in range(num_streams):
        if pos + 8 > len(data):
            break
        s_off = u32_le(data, pos)
        s_size = u32_le(data, pos + 4)
        pos += 8
        name_end = data.find(b"\x00", pos, min(len(data), pos + 64))
        if name_end < 0:
            break
        sname = data[pos:name_end].decode("ascii", errors="replace")
        aligned = (name_end - pos + 1 + 3) & ~3
        pos += aligned
        if sname:
            abs_off = meta_off + s_off
            bounded_end = min(len(data), abs_off + s_size) if abs_off < len(data) else abs_off
            entries.append(
                {
                    "name": sname,
                    "offset": s_off,
                    "size": s_size,
                    "file_offset": abs_off,
                    "actual_size": max(0, bounded_end - abs_off),
                }
            )
    return entries


def _read_heap_string(heap: bytes | memoryview, index: int) -> str:
    if index <= 0 or index >= len(heap):
        return ""
    limit = min(len(heap), index + 512)
    chunk = bytes(heap[index:limit])
    end = chunk.find(b"\x00")
    raw = chunk if end < 0 else chunk[:end]
    return raw.decode("utf-8", errors="replace")


def _read_compressed_uint(blob: bytes | memoryview, pos: int) -> tuple[int, int] | None:
    if pos >= len(blob):
        return None
    b0 = blob[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80:
        if pos + 2 > len(blob):
            return None
        return ((b0 & 0x3F) << 8) | blob[pos + 1], pos + 2
    if (b0 & 0xE0) == 0xC0:
        if pos + 4 > len(blob):
            return None
        val = ((b0 & 0x1F) << 24) | (blob[pos + 1] << 16) | (blob[pos + 2] << 8) | blob[pos + 3]
        return val, pos + 4
    return None


def _parse_user_strings_heap(us_heap: bytes | memoryview) -> list[str]:
    """Decode printable UTF-16LE literals from the ECMA-335 `#US` heap."""
    if len(us_heap) <= 1:
        return []
    pos = 1  # Byte 0 is the empty sentinel string
    high_signal: list[str] = []
    regular: list[str] = []
    seen: set[str] = set()
    scanned = 0
    invalid_steps = 0

    while pos < len(us_heap) and scanned < _MAX_US_SCAN:
        scanned += 1
        decoded_len = _read_compressed_uint(us_heap, pos)
        if decoded_len is None:
            invalid_steps += 1
            if invalid_steps >= _MAX_US_INVALID_STEPS:
                break
            pos += 1
            continue
        byte_len, data_start = decoded_len
        if byte_len == 0:
            pos = data_start
            continue
        data_end = data_start + byte_len
        if data_end > len(us_heap):
            invalid_steps += 1
            if invalid_steps >= _MAX_US_INVALID_STEPS:
                break
            pos += 1
            continue
        pos = data_end
        if byte_len < 2:
            continue
        # Standard ECMA-335 #US entries have odd byte_len (UTF-16LE + 1-byte special-char flag 0x00/0x01).
        if byte_len % 2 == 1:
            payload_len = byte_len - 1
        else:
            last_byte = us_heap[data_end - 1]
            payload_len = (
                (byte_len - 2)
                if (last_byte in (0x00, 0x01) and byte_len >= 4 and us_heap[data_end - 2] == 0x00)
                else byte_len
            )
        if payload_len <= 0:
            continue
        raw_utf16 = bytes(us_heap[data_start : data_start + min(payload_len, 512)])
        try:
            text = raw_utf16.decode("utf-16-le", errors="replace").replace("\x00", "").strip()
        except UnicodeDecodeError:
            continue
        if len(text) < 2 or text in seen:
            continue
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
        if printable / len(text) < 0.75:
            continue
        seen.add(text)
        low = text.lower()
        if any(tok in low for tok in _HIGH_SIGNAL_US_TOKENS):
            high_signal.append(text[:256])
        elif len(regular) < _MAX_US_RETURN:
            regular.append(text[:256])

    combined = high_signal[:_MAX_US_RETURN]
    if len(combined) < _MAX_US_RETURN:
        combined.extend(regular[: _MAX_US_RETURN - len(combined)])
    return combined


def _read_idx(blob: bytes | memoryview, pos: int, width: int) -> tuple[int, int]:
    if width == 4:
        return int(struct.unpack_from("<I", blob, pos)[0]), pos + 4
    return int(struct.unpack_from("<H", blob, pos)[0]), pos + 2


def _table_row_size(
    tid: int,
    *,
    str_w: int,
    guid_w: int,
    blob_w: int,
    tbl_w: dict[int, int],
    coded_w: dict[str, int],
    row_counts: dict[int, int] | None = None,
) -> int | None:
    rc = row_counts or {}
    t = lambda idx: tbl_w.get(idx, 2)  # noqa: E731
    ptr_or = lambda ptr_tid, target_tid: t(ptr_tid) if rc.get(ptr_tid, 0) > 0 else t(target_tid)  # noqa: E731
    c = lambda name: coded_w[name]  # noqa: E731

    sizes: dict[int, int] = {
        0x00: 2 + str_w + guid_w * 3,                                  # Module
        0x01: c("ResolutionScope") + str_w * 2,                        # TypeRef
        0x02: 4 + str_w * 2 + c("TypeDefOrRef") + ptr_or(0x03, 0x04) + ptr_or(0x05, 0x06),   # TypeDef
        0x03: t(0x04),                                                 # FieldPtr
        0x04: 2 + str_w + blob_w,                                      # Field
        0x05: t(0x06),                                                 # MethodPtr
        0x06: 4 + 2 + 2 + str_w + blob_w + ptr_or(0x07, 0x08),         # MethodDef
        0x07: t(0x08),                                                 # ParamPtr
        0x08: 2 + 2 + str_w,                                           # Param
        0x09: t(0x02) + c("TypeDefOrRef"),                             # InterfaceImpl
        0x0A: c("MemberRefParent") + str_w + blob_w,                   # MemberRef
        0x0B: 2 + c("HasConstant") + blob_w,                           # Constant
        0x0C: c("HasCustomAttribute") + c("CustomAttributeType") + blob_w,  # CustomAttribute
        0x0D: c("HasFieldMarshal") + blob_w,                           # FieldMarshal
        0x0E: 2 + c("HasDeclSecurity") + blob_w,                       # DeclSecurity
        0x0F: 2 + 4 + t(0x02),                                         # ClassLayout
        0x10: 4 + t(0x04),                                             # FieldLayout
        0x11: blob_w,                                                  # StandAloneSig
        0x12: t(0x02) + ptr_or(0x13, 0x14),                            # EventMap
        0x13: t(0x14),                                                 # EventPtr
        0x14: 2 + str_w + c("TypeDefOrRef"),                           # Event
        0x15: t(0x02) + ptr_or(0x16, 0x17),                            # PropertyMap
        0x16: t(0x17),                                                 # PropertyPtr
        0x17: 2 + str_w + blob_w,                                      # Property
        0x18: 2 + t(0x06) + c("HasSemantics"),                         # MethodSemantics
        0x19: t(0x02) + c("MethodDefOrRef") * 2,                       # MethodImpl
        0x1A: str_w,                                                   # ModuleRef
        0x1B: blob_w,                                                  # TypeSpec
        0x1C: 2 + c("MemberForwarded") + str_w + t(0x1A),              # ImplMap
        0x1D: 4 + t(0x04),                                             # FieldRVA
        0x1E: 8,                                                       # ENCLog
        0x1F: 4,                                                       # ENCMap
        0x20: 4 + 8 + 4 + blob_w + str_w * 2,                          # Assembly
        0x21: 4,                                                       # AssemblyProcessor
        0x22: 12,                                                      # AssemblyOS
        0x23: 8 + 4 + blob_w + str_w * 2 + blob_w,                     # AssemblyRef
        0x24: 4 + t(0x23),                                             # AssemblyRefProcessor
        0x25: 12 + t(0x23),                                            # AssemblyRefOS
        0x26: 4 + str_w + blob_w,                                      # File
        0x27: 4 + 4 + str_w * 2 + c("Implementation"),                 # ExportedType
        0x28: 4 + 4 + str_w + c("Implementation"),                     # ManifestResource
        0x29: t(0x02) * 2,                                             # NestedClass
        0x2A: 2 + 2 + c("TypeOrMethodDef") + str_w,                    # GenericParam
        0x2B: c("MethodDefOrRef") + blob_w,                            # MethodSpec
        0x2C: t(0x2A) + c("TypeDefOrRef"),                             # GenericParamConstraint
    }
    return sizes.get(tid)


def _format_fullname(ns: str, name: str) -> str:
    return f"{ns}.{name}" if ns else name


def _classify_typedef(flags: int, base_name: str) -> str:
    if flags & 0x00000020:  # tdInterface
        return "interface"
    if base_name == "System.Enum":
        return "enum"
    if base_name == "System.ValueType":
        return "struct"
    if base_name in {"System.MulticastDelegate", "System.Delegate"}:
        return "delegate"
    return "class"


def parse_ecma335_metadata(data: bytes, meta_off: int, ver_len: int) -> dict[str, Any]:
    """Parse ECMA-335 `#~`/`#-` tables, `#Strings`, and `#US` from a BSJB metadata root."""
    stream_headers = parse_bsjb_stream_headers(data, meta_off, ver_len)
    data_view = memoryview(data)
    stream_map: dict[str, memoryview] = {}
    for sh in stream_headers:
        sname = str(sh["name"])
        if sname not in _WANTED_METADATA_STREAMS or sname in stream_map:
            continue
        off = int(sh["file_offset"])
        sz = min(int(sh["actual_size"]), _MAX_STREAM_BYTES)
        if sz > 0 and off < len(data):
            stream_map[sname] = data_view[off : min(len(data), off + sz)]

    strings_heap: bytes | memoryview = stream_map.get("#Strings", b"")
    us_heap: bytes | memoryview = stream_map.get("#US", b"")
    tables_blob: bytes | memoryview = stream_map.get("#~") or stream_map.get("#-") or b""
    tables_stream_name = "#~" if "#~" in stream_map else ("#-" if "#-" in stream_map else "")

    user_strings = _parse_user_strings_heap(us_heap)

    empty: dict[str, Any] = {
        "has_tables": False,
        "tables_stream": tables_stream_name,
        "table_counts": {},
        "module_name": "",
        "assembly": {},
        "assembly_refs": [],
        "type_count": 0,
        "type_defs": [],
        "type_refs": [],
        "method_count": 0,
        "method_defs": [],
        "pinvoke_imports": [],
        "manifest_resources": [],
        "user_strings": user_strings,
        "user_string_count": len(user_strings),
        "obfuscators": [],
    }

    if len(tables_blob) < 24:
        return empty

    heap_sizes = tables_blob[6]
    valid_mask = int(struct.unpack_from("<Q", tables_blob, 8)[0])
    str_w = 4 if (heap_sizes & 0x01) else 2
    guid_w = 4 if (heap_sizes & 0x02) else 2
    blob_w = 4 if (heap_sizes & 0x04) else 2

    cursor = 24
    present_tables: list[int] = []
    row_counts: dict[int, int] = {}
    for tid in range(64):
        if (valid_mask >> tid) & 1:
            if cursor + 4 > len(tables_blob):
                return empty
            cnt = int(struct.unpack_from("<I", tables_blob, cursor)[0])
            cursor += 4
            # ECMA-335 RID is 24 bits (max 0x00FFFFFF); reject impossible huge row counts
            if cnt > 0x00FFFFFF or (cnt > 65536 and cnt > len(tables_blob) // 2):
                return empty
            present_tables.append(tid)
            row_counts[tid] = cnt

    if heap_sizes & 0x40:
        if cursor + 4 > len(tables_blob):
            return empty
        cursor += 4  # Optional extra data u32 in uncompressed #- streams

    if not present_tables:
        return empty

    tbl_w: dict[int, int] = {tid: (4 if row_counts.get(tid, 0) >= 65536 else 2) for tid in range(64)}
    coded_w: dict[str, int] = {}
    for cname, (tag_bits, targets) in _CODED_INDEX_SPECS.items():
        threshold = 1 << (16 - tag_bits)
        wide = any(row_counts.get(t, 0) >= threshold for t in targets if t is not None)
        coded_w[cname] = 4 if wide else 2

    # Compute exact byte spans for each present table
    table_spans: dict[int, tuple[int, int, int]] = {}  # tid -> (offset, row_size, count)
    for tid in present_tables:
        rsize = _table_row_size(
            tid,
            str_w=str_w,
            guid_w=guid_w,
            blob_w=blob_w,
            tbl_w=tbl_w,
            coded_w=coded_w,
            row_counts=row_counts,
        )
        if rsize is None:
            break  # Unknown higher table ID; keep all earlier standard tables intact
        cnt = row_counts[tid]
        total_bytes = rsize * cnt
        if cursor + total_bytes > len(tables_blob):
            # Allow bounded partial read only if current table overflows due to truncation
            max_fit = max(0, (len(tables_blob) - cursor) // max(1, rsize))
            table_spans[tid] = (cursor, rsize, max_fit)
            break
        table_spans[tid] = (cursor, rsize, cnt)
        cursor += total_bytes

    table_counts_named: dict[str, int] = {
        _TABLE_NAMES.get(tid, f"0x{tid:02x}"): row_counts[tid]
        for tid in present_tables
        if row_counts[tid] > 0
    }

    res_w = coded_w["ResolutionScope"]

    def _get_typeref_name(row_idx: int) -> str:
        span = table_spans.get(0x01)
        if span is None or row_idx < 1 or row_idx > span[2]:
            return ""
        off, rs, _ = span
        p = off + (row_idx - 1) * rs + res_w
        tname_idx, p = _read_idx(tables_blob, p, str_w)
        tns_idx, _ = _read_idx(tables_blob, p, str_w)
        return _format_fullname(
            _read_heap_string(strings_heap, tns_idx),
            _read_heap_string(strings_heap, tname_idx),
        )

    def _get_typedef_name(row_idx: int) -> str:
        span = table_spans.get(0x02)
        if span is None or row_idx < 1 or row_idx > span[2]:
            return ""
        off, rs, _ = span
        p = off + (row_idx - 1) * rs + 4
        tname_idx, p = _read_idx(tables_blob, p, str_w)
        tns_idx, _ = _read_idx(tables_blob, p, str_w)
        return _format_fullname(
            _read_heap_string(strings_heap, tns_idx),
            _read_heap_string(strings_heap, tname_idx),
        )

    def _get_field_name(row_idx: int) -> str:
        span = table_spans.get(0x04)
        if span is None or row_idx < 1 or row_idx > span[2]:
            return ""
        off, rs, _ = span
        fname_idx, _ = _read_idx(tables_blob, off + (row_idx - 1) * rs + 2, str_w)
        return _read_heap_string(strings_heap, fname_idx)

    def _get_method_name(row_idx: int) -> str:
        span = table_spans.get(0x06)
        if span is None or row_idx < 1 or row_idx > span[2]:
            return ""
        off, rs, _ = span
        mname_idx, _ = _read_idx(tables_blob, off + (row_idx - 1) * rs + 8, str_w)
        return _read_heap_string(strings_heap, mname_idx)

    def _get_modref_name(row_idx: int) -> str:
        span = table_spans.get(0x1A)
        if span is None or row_idx < 1 or row_idx > span[2]:
            return ""
        off, rs, _ = span
        mname_idx, _ = _read_idx(tables_blob, off + (row_idx - 1) * rs, str_w)
        return _read_heap_string(strings_heap, mname_idx)

    # 1. Module (0x00)
    module_name = ""
    if 0x00 in table_spans:
        off, _rs, cnt = table_spans[0x00]
        if cnt >= 1:
            name_idx, _ = _read_idx(tables_blob, off + 2, str_w)
            module_name = _read_heap_string(strings_heap, name_idx)

    # 2. TypeRef (0x01)
    type_refs: list[str] = []
    seen_type_refs: set[str] = set()
    if 0x01 in table_spans:
        _off, _rs, cnt = table_spans[0x01]
        for row_idx in range(1, min(cnt, 4096) + 1):
            full = _get_typeref_name(row_idx)
            if full and full not in seen_type_refs:
                seen_type_refs.add(full)
                type_refs.append(full)
                if len(type_refs) >= _MAX_TYPEREFS:
                    break

    # 3. TypeDef (0x02) — resolves arbitrary TypeDef/TypeRef row indices in O(1)
    type_defs: list[dict[str, Any]] = []
    first_typedef_is_module = False
    if 0x02 in table_spans:
        off, rs, cnt = table_spans[0x02]
        ext_w = coded_w["TypeDefOrRef"]
        for row_idx in range(1, min(cnt, 4096) + 1):
            p = off + (row_idx - 1) * rs
            flags = int(struct.unpack_from("<I", tables_blob, p)[0])
            p += 4
            tname_idx, p = _read_idx(tables_blob, p, str_w)
            tns_idx, p = _read_idx(tables_blob, p, str_w)
            extends_coded, _ = _read_idx(tables_blob, p, ext_w)
            tname = _read_heap_string(strings_heap, tname_idx)
            tns = _read_heap_string(strings_heap, tns_idx)
            if row_idx == 1 and tname == "<Module>":
                first_typedef_is_module = True
                continue
            if not tname:
                continue
            base_name = ""
            if extends_coded:
                tag = extends_coded & 0x03
                ref_row = extends_coded >> 2
                if tag == 0:
                    base_name = _get_typedef_name(ref_row)
                elif tag == 1:
                    base_name = _get_typeref_name(ref_row)
            kind = _classify_typedef(flags, base_name)
            type_defs.append(
                {
                    "name": tname,
                    "namespace": tns,
                    "full_name": _format_fullname(tns, tname),
                    "kind": kind,
                    "base_type": base_name,
                    "flags": f"0x{flags:08x}",
                }
            )
            if len(type_defs) >= _MAX_TYPEDEFS:
                break

    # 4. MethodDef (0x06)
    method_defs: list[dict[str, Any]] = []
    if 0x06 in table_spans:
        off, rs, cnt = table_spans[0x06]
        for row_idx in range(1, min(cnt, _MAX_METHODDEFS * 2) + 1):
            p = off + (row_idx - 1) * rs
            rva = int(struct.unpack_from("<I", tables_blob, p)[0])
            _impl_flags, mflags = struct.unpack_from("<HH", tables_blob, p + 4)
            mname_idx, _ = _read_idx(tables_blob, p + 8, str_w)
            mname = _read_heap_string(strings_heap, mname_idx)
            if mname:
                method_defs.append(
                    {
                        "name": mname,
                        "rva": f"0x{rva:x}",
                        "is_pinvoke": bool(mflags & 0x2000),
                        "is_static": bool(mflags & 0x0010),
                    }
                )
                if len(method_defs) >= _MAX_METHODDEFS:
                    break

    # 5. ImplMap (0x1C) -> P/Invoke native DLL imports (O(1) lookup across full tables)
    pinvoke_imports: list[dict[str, str]] = []
    if 0x1C in table_spans:
        off, rs, cnt = table_spans[0x1C]
        mf_w = coded_w["MemberForwarded"]
        mr_w = tbl_w[0x1A]
        for row_idx in range(1, min(cnt, _MAX_PINVOKES) + 1):
            p = off + (row_idx - 1) * rs
            map_flags = int(struct.unpack_from("<H", tables_blob, p)[0])
            p += 2
            mf_coded, p = _read_idx(tables_blob, p, mf_w)
            imp_name_idx, p = _read_idx(tables_blob, p, str_w)
            scope_row, _ = _read_idx(tables_blob, p, mr_w)

            imp_name = _read_heap_string(strings_heap, imp_name_idx)
            dll_name = _get_modref_name(scope_row)
            managed_method = ""
            mf_row = mf_coded >> 1
            if (mf_coded & 1) == 1:
                managed_method = _get_method_name(mf_row)
            elif mf_row > 0:
                managed_method = _get_field_name(mf_row)
            if imp_name or dll_name:
                pinvoke_imports.append(
                    {
                        "dll": dll_name,
                        "import_name": imp_name or managed_method,
                        "managed_method": managed_method,
                        "mapping_flags": f"0x{map_flags:04x}",
                    }
                )

    # 6. Assembly (0x20)
    assembly: dict[str, Any] = {}
    if 0x20 in table_spans:
        off, _rs, cnt = table_spans[0x20]
        if cnt >= 1:
            hash_alg, maj, min_v, build, rev, aflags = struct.unpack_from("<IHHHHI", tables_blob, off)
            p = off + 16 + blob_w
            aname_idx, p = _read_idx(tables_blob, p, str_w)
            culture_idx, _ = _read_idx(tables_blob, p, str_w)
            assembly = {
                "name": _read_heap_string(strings_heap, aname_idx),
                "version": f"{maj}.{min_v}.{build}.{rev}",
                "culture": _read_heap_string(strings_heap, culture_idx),
                "hash_alg_id": f"0x{hash_alg:08x}",
                "flags": f"0x{aflags:08x}",
            }

    # 7. AssemblyRef (0x23)
    assembly_refs: list[dict[str, str]] = []
    if 0x23 in table_spans:
        off, rs, cnt = table_spans[0x23]
        for row_idx in range(1, min(cnt, _MAX_ASSEMBLY_REFS) + 1):
            p = off + (row_idx - 1) * rs
            maj, min_v, build, rev, _aflags = struct.unpack_from("<HHHHI", tables_blob, p)
            p += 12 + blob_w
            aname_idx, _ = _read_idx(tables_blob, p, str_w)
            aname = _read_heap_string(strings_heap, aname_idx)
            if aname:
                assembly_refs.append({"name": aname, "version": f"{maj}.{min_v}.{build}.{rev}"})

    # 8. ManifestResource (0x28)
    manifest_resources: list[str] = []
    if 0x28 in table_spans:
        off, rs, cnt = table_spans[0x28]
        for row_idx in range(1, min(cnt, _MAX_RESOURCES) + 1):
            p = off + (row_idx - 1) * rs + 8
            rname_idx, _ = _read_idx(tables_blob, p, str_w)
            rname = _read_heap_string(strings_heap, rname_idx)
            if rname:
                manifest_resources.append(rname)

    # 9. Obfuscator / packer marker detection
    marker_corpus = "\n".join(
        [
            module_name,
            str(assembly.get("name") or ""),
            *(td["full_name"] for td in type_defs),
            *type_refs,
            *manifest_resources,
            *user_strings[:40],
        ]
    ).lower()
    obfuscators: list[str] = []
    for obf_name, needles in _OBFUSCATOR_MARKERS:
        if any(needle.lower() in marker_corpus for needle in needles):
            obfuscators.append(obf_name)

    non_ascii_types = sum(
        1 for td in type_defs if any(ord(ch) > 126 or ord(ch) < 32 for ch in str(td["name"]))
    )
    if non_ascii_types >= 3:
        obfuscators.append("SymbolRenameObfuscation (non-ASCII/control type names)")

    return {
        "has_tables": True,
        "tables_stream": tables_stream_name,
        "table_counts": table_counts_named,
        "module_name": module_name,
        "assembly": assembly,
        "assembly_refs": assembly_refs,
        "type_count": max(0, row_counts.get(0x02, 0) - (1 if first_typedef_is_module else 0)),
        "type_defs": type_defs,
        "type_refs": type_refs,
        "method_count": row_counts.get(0x06, 0),
        "method_defs": method_defs,
        "pinvoke_imports": pinvoke_imports,
        "manifest_resources": manifest_resources,
        "user_strings": user_strings,
        "user_string_count": len(user_strings),
        "obfuscators": obfuscators,
    }
