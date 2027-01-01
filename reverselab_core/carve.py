"""Zero-dependency universal payload carver for memory dumps, buffers, PE resources & overlays.

Supports non-executing static extraction of:
  - Raw binaries: PE32/PE32+, ELF32/ELF64, Android DEX, Mach-O32/64, ZIP/JAR/APK
  - Compressed embedded payloads: zlib (`78 01/5e/9c/da`) and gzip (`1f 8b 08`) streams
    containing valid PE/ELF/DEX/Mach-O/ZIP payloads (with strict anti-zip-bomb caps)
  - Single-byte XOR-obfuscated PE, ELF, and DEX payloads via fast C-level magic
    correlation (`PE\\x00\\x00^k` + `MZ^k` + `e_lfanew` validation -> near-zero false positives)
  - Optional Copy-on-Write export to an output directory + automatic built-in adapter inspection
"""

from __future__ import annotations

import hashlib
import heapq
import io
import os
import re
import struct
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import Any

from ._binary import shannon_entropy, u16_le, u32_le

_MAX_SOURCE_BYTES = 128 * 1024 * 1024
_MAX_ZLIB_DECOMPRESSED = 16 * 1024 * 1024
_MAX_TOTAL_ZLIB_DECOMPRESSED = 64 * 1024 * 1024
_MAX_ZLIB_PER_HEADER = 256
_MAX_XOR_SCAN_BYTES = 16 * 1024 * 1024
_MAX_RAW_MAGIC_PROBES = 50_000
_MAX_ZIP_EOCD_PROBES = 16
_MAX_CARVED_DEFAULT = 25
_VALID_PE_MACHINES = frozenset({0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64})
_VALID_MACHO_CPUTYPES = frozenset({7, 0x01000007, 12, 0x0100000C, 18, 0x01000012})
_ZLIB_HEADERS: tuple[bytes, ...] = (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e")
_GZIP_HEADER: bytes = b"\x1f\x8b\x08"
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")

_XOR_TABLES: dict[int, bytes] = {}


def _xor_bytes(blob: bytes, key: int) -> bytes:
    table = _XOR_TABLES.get(key)
    if table is None:
        table = bytes(i ^ key for i in range(256))
        _XOR_TABLES[key] = table
    return blob.translate(table)


def _safe_stem(name: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("_", name.strip()).strip("._-")
    return cleaned[:64] or "payload"


def _atomic_write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return path


def pe_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    """Validate and measure a PE32/PE32+ image starting at `data[offset:]`."""
    if offset + 0x40 > len(data) or data[offset : offset + 2] != b"MZ":
        return None
    try:
        e_lfanew = u32_le(data, offset + 0x3C)
        if e_lfanew < 0x40 or e_lfanew > 0x4000:
            return None
        nt = offset + e_lfanew
        if nt + 24 > len(data) or data[nt : nt + 4] != b"PE\x00\x00":
            return None
        machine, section_count, _ts, _ptrsym, _numsym, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, nt + 4
        )
        if machine not in _VALID_PE_MACHINES:
            return None
        optional_offset = nt + 24
        section_table = optional_offset + opt_size
        if opt_size < 64 or section_table > len(data):
            return None
        magic = u16_le(data, optional_offset)
        if magic not in (0x10B, 0x20B):
            return None
        size_of_image = u32_le(data, optional_offset + 56)
        size_of_headers = u32_le(data, optional_offset + 60)
        max_raw_end = size_of_headers
        sections: list[dict[str, Any]] = []
        for index in range(min(section_count, 96)):
            base = section_table + index * 40
            if base + 40 > len(data):
                break
            raw_name = data[base : base + 8].split(b"\x00", 1)[0]
            sec_name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
            if raw_ptr and raw_size:
                max_raw_end = max(max_raw_end, raw_ptr + raw_size)
            sections.append(
                {
                    "name": sec_name,
                    "virtual_size": virtual_size,
                    "virtual_address": virtual_address,
                    "raw_size": raw_size,
                    "raw_ptr": raw_ptr,
                }
            )
        expected_size = max(max_raw_end, size_of_headers, 0x200)
        available_size = len(data) - offset
        # Include Authenticode Security Directory (DataDirectory[4], raw file offset) if present
        dd_rel = 112 if magic == 0x20B else 96
        num_dd_rel = 108 if magic == 0x20B else 92
        if num_dd_rel + 4 <= opt_size and dd_rel + 5 * 8 <= opt_size:
            num_dd = min(u32_le(data, optional_offset + num_dd_rel), 16)
            if num_dd > 4:
                sec_off, sec_size = struct.unpack_from("<II", data, optional_offset + dd_rel + 4 * 8)
                if sec_off >= max_raw_end and sec_size > 0 and sec_off + sec_size <= available_size:
                    expected_size = max(expected_size, sec_off + sec_size)
        candidate_size = min(available_size, expected_size)
        return candidate_size, {
            "type": "pe",
            "machine": f"0x{machine:04x}",
            "characteristics": f"0x{characteristics:04x}",
            "is_dll": bool(characteristics & 0x2000),
            "bits": 64 if magic == 0x20B else 32,
            "section_count": section_count,
            "size_of_image": size_of_image,
            "size_of_headers": size_of_headers,
            "expected_file_size": expected_size,
            "available_size": available_size,
            "truncated": available_size < expected_size,
            "e_lfanew": e_lfanew,
            "sections": sections[:16],
        }
    except (struct.error, IndexError, ValueError):
        return None


def dex_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    """Validate and measure an Android DEX image starting at `data[offset:]`."""
    if offset + 0x70 > len(data) or data[offset : offset + 4] != b"dex\n" or data[offset + 7] != 0:
        return None
    version = data[offset + 4 : offset + 7].decode("ascii", errors="replace")
    if len(version) != 3 or not version.isdigit():
        return None
    try:
        file_size = u32_le(data, offset + 0x20)
        header_size = u32_le(data, offset + 0x24)
        if header_size not in (0x70, 0x78) or file_size < header_size or file_size > len(data) - offset:
            return None
        return file_size, {"type": "dex", "version": version, "file_size": file_size, "header_size": header_size}
    except (struct.error, IndexError, ValueError):
        return None


def elf_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    """Validate and measure an ELF32/ELF64 image starting at `data[offset:]`."""
    if offset + 52 > len(data) or data[offset : offset + 4] != b"\x7fELF":
        return None
    ei_class = data[offset + 4]
    ei_data = data[offset + 5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    hdr_size = 64 if is_64 else 52
    if offset + hdr_size > len(data):
        return None
    try:
        if is_64:
            (
                e_type,
                _e_machine,
                _e_ver,
                _e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, offset + 16)
            min_ph, min_sh = 56, 64
        else:
            (
                e_type,
                _e_machine,
                _e_ver,
                _e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, offset + 16)
            min_ph, min_sh = 32, 40
        if e_type not in (1, 2, 3, 4):
            return None
        if e_phnum > 0 and e_phentsize < min_ph:
            return None
        if e_shnum > 0 and e_shentsize < min_sh:
            return None
        available_size = len(data) - offset
        if e_phnum > 0 and e_phoff >= available_size and (e_shnum == 0 or e_shoff >= available_size):
            return None
        if e_shnum > 0 and e_shoff >= available_size and e_phnum == 0:
            return None
        expected_size = hdr_size
        ph_count = min(e_phnum, 128)
        if ph_count > 0:
            ph_table_end = e_phoff + e_phnum * e_phentsize
            if ph_table_end <= available_size:
                expected_size = max(expected_size, ph_table_end)
            for i in range(ph_count):
                p = offset + e_phoff + i * e_phentsize
                if p + e_phentsize > len(data):
                    break
                if is_64:
                    _pt, _pf, p_off, _va, _pa, p_filesz = struct.unpack_from(f"{endian}IIQQQQ", data, p)
                else:
                    _pt, p_off, _va, _pa, p_filesz = struct.unpack_from(f"{endian}IIIII", data, p)
                if p_filesz > 0:
                    expected_size = max(expected_size, p_off + p_filesz)
        sh_count = min(e_shnum, 2048)
        if sh_count > 0:
            sh_table_end = e_shoff + e_shnum * e_shentsize
            if sh_table_end <= available_size:
                expected_size = max(expected_size, sh_table_end)
            for i in range(sh_count):
                sp = offset + e_shoff + i * e_shentsize
                if sp + e_shentsize > len(data):
                    break
                if is_64:
                    _sn, sh_type, _sf, _sa, sh_off, sh_size = struct.unpack_from(f"{endian}IIQQQQ", data, sp)
                else:
                    _sn, sh_type, _sf, _sa, sh_off, sh_size = struct.unpack_from(f"{endian}IIIIII", data, sp)
                if sh_type != 8 and sh_size > 0:  # skip SHT_NOBITS
                    expected_size = max(expected_size, sh_off + sh_size)
        if expected_size < 52:
            return None
        return min(available_size, expected_size), {
            "type": "elf",
            "bits": 64 if is_64 else 32,
            "endian": "little" if ei_data == 1 else "big",
            "e_type": e_type,
            "expected_file_size": expected_size,
            "available_size": available_size,
            "truncated": available_size < expected_size,
        }
    except (struct.error, IndexError, ValueError):
        return None


def macho_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    """Validate and measure a single-arch Mach-O32/64 binary starting at `data[offset:]`."""
    if offset + 32 > len(data):
        return None
    magic = data[offset : offset + 4]
    if magic == b"\xcf\xfa\xed\xfe":
        is_64, endian = True, "<"
    elif magic == b"\xfe\xed\xfa\xcf":
        is_64, endian = True, ">"
    elif magic == b"\xce\xfa\xed\xfe":
        is_64, endian = False, "<"
    elif magic == b"\xfe\xed\xfa\xce":
        is_64, endian = False, ">"
    else:
        return None
    try:
        hdr_size = 32 if is_64 else 28
        cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags = struct.unpack_from(
            f"{endian}IIIIII", data, offset + 4
        )
        if cputype not in _VALID_MACHO_CPUTYPES or filetype not in range(1, 12):
            return None
        if ncmds == 0 or ncmds > 256 or sizeofcmds > 1024 * 1024:
            return None
        expected_size = hdr_size + sizeofcmds
        pos = offset + hdr_size
        cmd_end = min(len(data), offset + hdr_size + sizeofcmds)
        for _ in range(ncmds):
            if pos + 8 > cmd_end:
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
            if cmdsize < 8 or pos + cmdsize > cmd_end:
                break
            if cmd == 0x19 and cmdsize >= 56:  # LC_SEGMENT_64
                fileoff, filesize = struct.unpack_from(f"{endian}QQ", data, pos + 40)
                if filesize > 0:
                    expected_size = max(expected_size, fileoff + filesize)
            elif cmd == 0x01 and cmdsize >= 40:  # LC_SEGMENT
                fileoff, filesize = struct.unpack_from(f"{endian}II", data, pos + 32)
                if filesize > 0:
                    expected_size = max(expected_size, fileoff + filesize)
            pos += cmdsize
        available_size = len(data) - offset
        return min(available_size, expected_size), {
            "type": "macho",
            "bits": 64 if is_64 else 32,
            "endian": "little" if endian == "<" else "big",
            "cputype": f"0x{cputype:x}",
            "filetype": filetype,
            "ncmds": ncmds,
            "expected_file_size": expected_size,
            "available_size": available_size,
            "truncated": available_size < expected_size,
        }
    except (struct.error, IndexError, ValueError):
        return None


def zip_candidate_size(data: bytes, offset: int) -> tuple[int, dict[str, Any]] | None:
    """Validate and measure an embedded ZIP/ZIP64/JAR/APK container starting at `data[offset:]`."""
    if offset + 30 > len(data) or data[offset : offset + 4] != b"PK\x03\x04":
        return None
    # Locate matching EOCD (PK\x05\x06) within 64 MiB window with cheap CD magic pre-validation
    search_limit = min(len(data), offset + 64 * 1024 * 1024)
    pos = offset + 30
    probes = 0
    while pos < search_limit and probes < _MAX_ZIP_EOCD_PROBES:
        eocd = data.find(b"PK\x05\x06", pos, search_limit)
        if eocd < 0 or eocd + 22 > len(data):
            return None
        comment_len = u16_le(data, eocd + 20)
        end_pos = eocd + 22 + comment_len
        if end_pos > len(data):
            pos = eocd + 4
            continue
        cd_size, cd_off = struct.unpack_from("<II", data, eocd + 12)
        cd_valid = False
        if cd_off + cd_size == (eocd - offset):
            cd_abs = offset + cd_off
            cd_valid = cd_size == 0 or (cd_abs + 4 <= eocd and data[cd_abs : cd_abs + 4] == b"PK\x01\x02")
        elif eocd - offset >= 20 and data[eocd - 20 : eocd - 16] == b"PK\x06\x07":
            # ZIP64 End of Central Directory Locator (20 bytes immediately preceding EOCD)
            eocd64_rel = int(struct.unpack_from("<Q", data, eocd - 12)[0])
            eocd64_abs = offset + eocd64_rel
            if eocd64_abs + 56 <= eocd - 20 and data[eocd64_abs : eocd64_abs + 4] == b"PK\x06\x06":
                cd64_size, cd64_off = struct.unpack_from("<QQ", data, eocd64_abs + 40)
                if cd64_off + cd64_size == eocd64_rel:
                    cd_abs = offset + cd64_off
                    cd_valid = cd64_size == 0 or (
                        cd_abs + 4 <= eocd64_abs and data[cd_abs : cd_abs + 4] == b"PK\x01\x02"
                    )
        if cd_valid:
            probes += 1
            blob = data[offset:end_pos]
            try:
                with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                    names = zf.namelist()
            except (zipfile.BadZipFile, OSError, ValueError):
                pos = eocd + 4
                continue
            return len(blob), {
                "type": "zip",
                "member_count": len(names),
                "sample_members": names[:10],
                "truncated": False,
            }
        pos = eocd + 4
    return None


def _match_known_payload_at_zero(blob: bytes) -> tuple[str, int, dict[str, Any]] | None:
    """Identify a valid binary payload starting at offset 0 of `blob`."""
    for kind, fn in (
        ("pe", pe_candidate_size),
        ("elf", elf_candidate_size),
        ("dex", dex_candidate_size),
        ("macho", macho_candidate_size),
        ("zip", zip_candidate_size),
    ):
        parsed = fn(blob, 0)
        if parsed is not None:
            size, meta = parsed
            return kind, size, meta
    return None


def _suffix_for_candidate(kind: str, meta: dict[str, Any]) -> str:
    if kind == "pe":
        return ".dll" if meta.get("is_dll") else ".exe"
    if kind == "dex":
        return ".dex"
    if kind == "elf":
        return ".elf"
    if kind == "macho":
        return ".macho"
    if kind == "zip":
        return ".zip"
    return ".bin"


def _scan_raw_candidates(
    data: bytes,
    *,
    kinds: frozenset[str],
    skip_offset_zero: bool,
    min_size: int = 0,
    max_hits: int = _MAX_CARVED_DEFAULT * 2,
) -> list[tuple[int, str, int, dict[str, Any]]]:
    """Lazily scan raw binary headers without materializing unbounded offsets or payload slices."""
    if max_hits <= 0:
        return []
    magic_specs: list[tuple[bytes, str]] = []
    if "pe" in kinds:
        magic_specs.append((b"MZ", "pe"))
    if "dex" in kinds:
        magic_specs.append((b"dex\n", "dex"))
    if "elf" in kinds:
        magic_specs.append((b"\x7fELF", "elf"))
    if "macho" in kinds:
        for mm in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
            magic_specs.append((mm, "macho"))
    if "zip" in kinds:
        magic_specs.append((b"PK\x03\x04", "zip"))

    parsers = {
        "pe": pe_candidate_size,
        "dex": dex_candidate_size,
        "elf": elf_candidate_size,
        "macho": macho_candidate_size,
        "zip": zip_candidate_size,
    }

    start_pos = 1 if skip_offset_zero else 0
    heap: list[tuple[int, int, str, bytes]] = []
    for spec_idx, (magic, kind) in enumerate(magic_specs):
        idx = data.find(magic, start_pos)
        if idx >= 0:
            heapq.heappush(heap, (idx, spec_idx, kind, magic))

    results: list[tuple[int, str, int, dict[str, Any]]] = []
    zip_end_watermark = -1
    probes = 0
    while heap and len(results) < max_hits and probes < _MAX_RAW_MAGIC_PROBES:
        off, spec_idx, kind, magic = heapq.heappop(heap)
        probes += 1
        next_start = off + 1
        if kind == "zip" and off < zip_end_watermark:
            next_start = zip_end_watermark
        else:
            parsed = parsers[kind](data, off)
            if parsed is not None:
                size, meta = parsed
                if size >= min_size:
                    results.append((off, kind, size, meta))
                    if kind == "zip":
                        zip_end_watermark = max(zip_end_watermark, off + size)
                        next_start = off + size
        nxt = data.find(magic, next_start)
        if nxt >= 0:
            heapq.heappush(heap, (nxt, spec_idx, kind, magic))
    return results


_KNOWN_HEAD_MAGICS: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"dex\n",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"PK\x03\x04",
)


def _scan_compressed_candidates(
    data: bytes,
    *,
    kinds: frozenset[str],
    min_size: int,
    max_hits: int,
    skip_offset_zero: bool = False,
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    offsets: list[tuple[int, str, int]] = []
    start_floor = 1 if skip_offset_zero else 0
    for hdr in _ZLIB_HEADERS:
        start = start_floor
        found_for_hdr = 0
        while found_for_hdr < _MAX_ZLIB_PER_HEADER:
            idx = data.find(hdr, start)
            if idx < 0:
                break
            offsets.append((idx, "zlib", 15))
            found_for_hdr += 1
            start = idx + 1
    start = start_floor
    found_gz = 0
    while found_gz < _MAX_ZLIB_PER_HEADER:
        idx = data.find(_GZIP_HEADER, start)
        if idx < 0:
            break
        offsets.append((idx, "gzip", 16 + 15))
        found_gz += 1
        start = idx + 1
    offsets.sort()

    view = memoryview(data)
    total_decompressed = 0
    for off, enc, wbits in offsets:
        if len(hits) >= max_hits or total_decompressed >= _MAX_TOTAL_ZLIB_DECOMPRESSED:
            break
        slice_len = min(len(data) - off, 4 * 1024 * 1024)
        chunk_view = view[off : off + slice_len]
        try:
            # Cheap 4 KiB probe first to reject random streams & zero-bombs before full expansion
            probe_dec = zlib.decompressobj(wbits)
            head_out = probe_dec.decompress(chunk_view, 4096)
            if len(head_out) < 4 or not any(head_out.startswith(m) for m in _KNOWN_HEAD_MAGICS):
                continue
            remaining_budget = min(_MAX_ZLIB_DECOMPRESSED, _MAX_TOTAL_ZLIB_DECOMPRESSED - total_decompressed)
            if remaining_budget < min_size:
                break
            if probe_dec.eof:
                raw_out = head_out
                decomp = probe_dec
            else:
                decomp = zlib.decompressobj(wbits)
                raw_out = decomp.decompress(chunk_view, remaining_budget)
            total_decompressed += len(raw_out)
            if len(raw_out) < min_size:
                continue
        except zlib.error:
            continue
        matched = _match_known_payload_at_zero(raw_out)
        if matched is None:
            continue
        kind, payload_size, meta = matched
        if kind not in kinds or payload_size < min_size:
            continue
        if not decomp.eof:
            meta = dict(meta)
            meta["truncated"] = True
        compressed_consumed = max(0, slice_len - len(decomp.unused_data) - len(decomp.unconsumed_tail))
        hits.append(
            {
                "offset": off,
                "kind": kind,
                "encoding": enc,
                "xor_key": "",
                "compressed_size": compressed_consumed,
                "size": payload_size,
                "meta": meta,
                "blob": raw_out[:payload_size],
            }
        )
    return hits


def _scan_single_byte_xor_candidates(
    data: bytes,
    *,
    kinds: frozenset[str],
    min_size: int,
    max_hits: int,
    skip_offset_zero: bool = False,
) -> list[dict[str, Any]]:
    """Fast C-level single-byte XOR recovery for PE, ELF, and DEX payloads."""
    scan_limit = min(len(data), _MAX_XOR_SCAN_BYTES)
    scan_view = data if scan_limit == len(data) else data[:scan_limit]
    hits: list[dict[str, Any]] = []
    seen_keys_offsets: set[tuple[int, int, str]] = set()
    min_offset = 1 if skip_offset_zero else 0

    want_pe = "pe" in kinds
    want_elf = "elf" in kinds
    want_dex = "dex" in kinds

    for key in range(1, 256):
        if len(hits) >= max_hits:
            break

        # 1. XOR-encoded PE: search for "PE\x00\x00" ^ key, then verify "MZ" ^ key + e_lfanew
        if want_pe:
            pe_sig = bytes([0x50 ^ key, 0x45 ^ key, key, key])
            mz_sig = bytes([0x4D ^ key, 0x5A ^ key])
            start = 0
            while len(hits) < max_hits:
                pe_pos = scan_view.find(pe_sig, start)
                if pe_pos < 0:
                    break
                start = pe_pos + 1
                win_start = max(min_offset, pe_pos - 0x4000)
                win_end = pe_pos - 0x40 + 2
                if win_end <= win_start:
                    continue
                mz_search = win_start
                while True:
                    mz_pos = scan_view.find(mz_sig, mz_search, win_end)
                    if mz_pos < 0:
                        break
                    mz_search = mz_pos + 1
                    expected_lfanew = pe_pos - mz_pos
                    lfanew_dec = _xor_bytes(data[mz_pos + 0x3C : mz_pos + 0x40], key)
                    if len(lfanew_dec) == 4 and u32_le(lfanew_dec, 0) == expected_lfanew:
                        # Decode bounded header window (covering e_lfanew + optional/section headers)
                        hdr_len = min(len(data) - mz_pos, max(0x4000, expected_lfanew + 0x2000))
                        hdr_window = _xor_bytes(data[mz_pos : mz_pos + hdr_len], key)
                        probe = pe_candidate_size(hdr_window, 0)
                        if probe is None:
                            continue
                        _p_sz, p_meta = probe
                        full_need = min(len(data) - mz_pos, int(p_meta["expected_file_size"]), _MAX_SOURCE_BYTES)
                        if full_need < min_size:
                            continue
                        decoded = _xor_bytes(data[mz_pos : mz_pos + full_need], key)
                        verified = pe_candidate_size(decoded, 0)
                        if verified is None:
                            continue
                        v_size, v_meta = verified
                        if v_size < min_size or (mz_pos, key, "pe") in seen_keys_offsets:
                            continue
                        seen_keys_offsets.add((mz_pos, key, "pe"))
                        hits.append(
                            {
                                "offset": mz_pos,
                                "kind": "pe",
                                "encoding": "xor_single_byte",
                                "xor_key": f"0x{key:02x}",
                                "size": v_size,
                                "meta": v_meta,
                                "blob": decoded[:v_size],
                            }
                        )
                        break

        # 2. XOR-encoded ELF: search for "\x7fELF" ^ key
        if want_elf and len(hits) < max_hits:
            elf_sig = bytes([0x7F ^ key, 0x45 ^ key, 0x4C ^ key, 0x46 ^ key])
            start = min_offset
            while len(hits) < max_hits:
                pos = scan_view.find(elf_sig, start)
                if pos < 0:
                    break
                start = pos + 1
                if pos + 64 > len(data):
                    continue
                hdr_dec = _xor_bytes(data[pos : min(len(data), pos + 0x2000)], key)
                probe = elf_candidate_size(hdr_dec, 0)
                if probe is None:
                    # Handle ELFs whose section table sits past 0x2000 (e_phnum == 0)
                    is_64 = hdr_dec[4] == 2
                    endian = "<" if hdr_dec[5] == 1 else ">"
                    if hdr_dec[4] in (1, 2) and hdr_dec[5] in (1, 2):
                        e_shoff = int(struct.unpack_from(f"{endian}{'Q' if is_64 else 'I'}", hdr_dec, 40 if is_64 else 32)[0])
                        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", hdr_dec, 58 if is_64 else 46)
                        sh_end = e_shoff + e_shnum * e_shentsize
                        if e_shnum > 0 and e_shentsize >= (64 if is_64 else 40) and sh_end <= min(len(data) - pos, 16 * 1024 * 1024):
                            full_dec = _xor_bytes(data[pos : pos + sh_end], key)
                            probe = elf_candidate_size(full_dec, 0)
                if probe is None:
                    continue
                _e_sz, e_meta = probe
                full_need = min(len(data) - pos, int(e_meta["expected_file_size"]))
                if full_need < min_size:
                    continue
                decoded = _xor_bytes(data[pos : pos + full_need], key)
                verified = elf_candidate_size(decoded, 0)
                if verified is None:
                    continue
                v_size, v_meta = verified
                if v_size < min_size or (pos, key, "elf") in seen_keys_offsets:
                    continue
                seen_keys_offsets.add((pos, key, "elf"))
                hits.append(
                    {
                        "offset": pos,
                        "kind": "elf",
                        "encoding": "xor_single_byte",
                        "xor_key": f"0x{key:02x}",
                        "size": v_size,
                        "meta": v_meta,
                        "blob": decoded[:v_size],
                    }
                )

        # 3. XOR-encoded DEX: search for "dex\n0" ^ key
        if want_dex and len(hits) < max_hits:
            dex_sig = bytes([b ^ key for b in b"dex\n0"])
            start = min_offset
            while len(hits) < max_hits:
                pos = scan_view.find(dex_sig, start)
                if pos < 0:
                    break
                start = pos + 1
                if pos + 0x70 > len(data):
                    continue
                hdr_dec = _xor_bytes(data[pos : pos + 0x70], key)
                if hdr_dec[7] != 0 or not hdr_dec[4:7].isdigit():
                    continue
                fsize = u32_le(hdr_dec, 0x20)
                hsize = u32_le(hdr_dec, 0x24)
                if hsize not in (0x70, 0x78) or fsize < max(hsize, min_size) or pos + fsize > len(data):
                    continue
                decoded = _xor_bytes(data[pos : pos + fsize], key)
                verified = dex_candidate_size(decoded, 0)
                if verified is None or (pos, key, "dex") in seen_keys_offsets:
                    continue
                v_size, v_meta = verified
                seen_keys_offsets.add((pos, key, "dex"))
                hits.append(
                    {
                        "offset": pos,
                        "kind": "dex",
                        "encoding": "xor_single_byte",
                        "xor_key": f"0x{key:02x}",
                        "size": v_size,
                        "meta": v_meta,
                        "blob": decoded[:v_size],
                    }
                )

    hits.sort(key=lambda item: (item["offset"], item["kind"], item["xor_key"]))
    return hits


def _inspect_carved_bytes(kind: str, blob: bytes, name: str) -> dict[str, Any]:
    """Run matching zero-dep built-in adapter over carved bytes without touching disk."""
    if kind == "pe":
        from .adapters.pe import inspect_pe_bytes

        res = inspect_pe_bytes(blob, name=name)
        return {
            "adapter": "pe",
            "arch": res.get("arch", ""),
            "bits": res.get("bits", 0),
            "is_dll": res.get("is_dll", False),
            "is_managed": res.get("is_managed", False),
            "imphash": res.get("imphash", ""),
            "import_count": res.get("import_count", 0),
            "delay_import_count": res.get("delay_import_count", 0),
            "suspicious_imports": res.get("suspicious_imports", {}),
            "packed_indicators": res.get("packed_indicators", []),
        }
    if kind == "dex":
        from .adapters.apk import inspect_dex_bytes

        res = inspect_dex_bytes(blob, name=name)
        return {
            "adapter": "apk_dex",
            "version": res.get("version", ""),
            "class_count": res.get("class_count", 0),
            "method_count": res.get("method_count", 0),
            "string_count": res.get("string_count", 0),
        }
    if kind == "elf":
        import tempfile

        from .adapters.elf import inspect_elf

        with tempfile.TemporaryDirectory(prefix="rlab-carve-elf-") as td:
            tmp_elf = Path(td) / (name or "carved.elf")
            tmp_elf.write_bytes(blob)
            res = inspect_elf(tmp_elf)
        return {
            "adapter": "elf",
            "arch": res.get("arch", ""),
            "bits": res.get("bits", 0),
            "checksec": res.get("checksec", {}),
            "dangerous_imports": res.get("dangerous_imports", []),
        }
    if kind == "macho":
        import tempfile

        from .adapters.macho import inspect_macho

        with tempfile.TemporaryDirectory(prefix="rlab-carve-macho-") as td:
            tmp_m = Path(td) / (name or "carved.macho")
            tmp_m.write_bytes(blob)
            res = inspect_macho(tmp_m)
        prim = res.get("primary") or {}
        return {
            "adapter": "macho",
            "format": res.get("format", ""),
            "archs": res.get("archs", []),
            "hardening": prim.get("hardening", {}),
        }
    return {}


def carve_payloads_bytes(
    data: bytes,
    *,
    source_name: str = "buffer.bin",
    kinds: tuple[str, ...] | list[str] | None = None,
    decode_xor: bool = False,
    decompress_zlib: bool = False,
    skip_offset_zero: bool = False,
    max_candidates: int = _MAX_CARVED_DEFAULT,
    min_size: int = 256,
    output_dir: str | Path | None = None,
    auto_inspect: bool = False,
    return_blobs: bool = False,
) -> dict[str, Any]:
    """Carve raw, zlib/gzip-compressed, and single-byte XOR payloads from binary bytes."""
    allowed_kinds = (
        frozenset(k.strip().lower() for k in kinds if k.strip())
        if kinds
        else frozenset({"pe", "elf", "dex", "macho", "zip"})
    )
    source_sha256 = hashlib.sha256(data).hexdigest()
    max_cap = max(0, int(max_candidates))
    min_sz = max(0, int(min_size))
    out_path = Path(output_dir).expanduser().resolve() if output_dir else None
    stem = _safe_stem(Path(source_name).stem or source_name)

    raw_items: list[dict[str, Any]] = []
    for off, kind, size, meta in _scan_raw_candidates(
        data,
        kinds=allowed_kinds,
        skip_offset_zero=skip_offset_zero,
        min_size=min_sz,
        max_hits=max_cap * 2,
    ):
        raw_items.append(
            {
                "offset": off,
                "kind": kind,
                "encoding": "raw",
                "xor_key": "",
                "size": size,
                "meta": meta,
                "blob": None,
            }
        )

    if decompress_zlib:
        raw_items.extend(
            _scan_compressed_candidates(
                data,
                kinds=allowed_kinds,
                min_size=min_sz,
                max_hits=max_cap * 2,
                skip_offset_zero=skip_offset_zero,
            )
        )

    if decode_xor:
        raw_items.extend(
            _scan_single_byte_xor_candidates(
                data,
                kinds=allowed_kinds,
                min_size=min_sz,
                max_hits=max_cap * 2,
                skip_offset_zero=skip_offset_zero,
            )
        )

    raw_items.sort(key=lambda item: (item["offset"], 0 if item["encoding"] == "raw" else 1, item["kind"]))

    candidates: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str, str, str]] = set()
    by_kind: dict[str, int] = {}
    by_encoding: dict[str, int] = {}

    for item in raw_items:
        if len(candidates) >= max_cap:
            break
        dedup_key = (item["offset"], item["kind"], item["encoding"], item["xor_key"])
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        blob: bytes = (
            item["blob"]
            if item["blob"] is not None
            else data[item["offset"] : item["offset"] + item["size"]]
        )
        kind = item["kind"]
        enc = item["encoding"]
        xor_key = item["xor_key"]
        meta = item["meta"]
        sha = hashlib.sha256(blob).hexdigest()
        suffix = _suffix_for_candidate(kind, meta)
        enc_tag = f"-xor{xor_key[2:]}" if xor_key else (f"-{enc}" if enc != "raw" else "")
        fname = f"{stem}-{kind}-off{item['offset']:x}{enc_tag}-{sha[:8]}{suffix}"

        written_path = ""
        if out_path is not None:
            dest = _atomic_write_bytes(out_path / fname, blob)
            written_path = str(dest)

        entry: dict[str, Any] = {
            "kind": kind,
            "encoding": enc,
            "xor_key": xor_key,
            "offset": item["offset"],
            "offset_hex": f"0x{item['offset']:x}",
            "size": len(blob),
            "sha256": sha,
            "entropy": shannon_entropy(blob[: 1024 * 1024], decimals=4),
            "suggested_name": fname,
            "carved_path": written_path,
            "metadata": meta,
        }
        if "compressed_size" in item:
            entry["compressed_size"] = item["compressed_size"]
        if auto_inspect and not bool(meta.get("truncated")):
            try:
                entry["inspection"] = _inspect_carved_bytes(kind, blob, fname)
            except Exception as exc:
                entry["inspection_error"] = str(exc)
        if return_blobs:
            entry["_blob"] = blob

        candidates.append(entry)
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_encoding[enc] = by_encoding.get(enc, 0) + 1

    ev_seed = f"carve|{source_sha256}|{len(candidates)}|{decode_xor}|{decompress_zlib}"
    evidence_id = f"ev_carve_{hashlib.sha256(ev_seed.encode('utf-8')).hexdigest()[:16]}"

    return {
        "evidence_id": evidence_id,
        "source_name": source_name,
        "source_size": len(data),
        "source_sha256": source_sha256,
        "options": {
            "kinds": sorted(allowed_kinds),
            "decode_xor": bool(decode_xor),
            "decompress_zlib": bool(decompress_zlib),
            "skip_offset_zero": bool(skip_offset_zero),
            "min_size": min_sz,
            "max_candidates": max_cap,
        },
        "candidate_count": len(candidates),
        "by_kind": by_kind,
        "by_encoding": by_encoding,
        "candidates": candidates,
    }


def carve_payloads_file(
    path: str | Path,
    *,
    kinds: tuple[str, ...] | list[str] | None = None,
    decode_xor: bool = False,
    decompress_zlib: bool = False,
    skip_offset_zero: bool = False,
    max_candidates: int = _MAX_CARVED_DEFAULT,
    min_size: int = 256,
    output_dir: str | Path | None = None,
    auto_inspect: bool = False,
    return_blobs: bool = False,
) -> dict[str, Any]:
    """Read a binary/dump file and carve embedded raw/compressed/XOR payloads without modifying the source."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"carve source file does not exist: {target}")
    size = target.stat().st_size
    if size > _MAX_SOURCE_BYTES:
        raise ValueError(f"carve source exceeds {_MAX_SOURCE_BYTES} byte limit: {target}")
    data = target.read_bytes()
    result = carve_payloads_bytes(
        data,
        source_name=target.name,
        kinds=kinds,
        decode_xor=decode_xor,
        decompress_zlib=decompress_zlib,
        skip_offset_zero=skip_offset_zero,
        max_candidates=max_candidates,
        min_size=min_size,
        output_dir=output_dir,
        auto_inspect=auto_inspect,
        return_blobs=return_blobs,
    )
    result["source_path"] = str(target)
    return result
