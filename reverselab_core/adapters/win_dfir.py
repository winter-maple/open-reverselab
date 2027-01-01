"""Zero-dependency Windows DFIR binary forensic artifact analyzer.

Pure-Python static parser for three foundational Windows incident-response artifacts:
  1. **Windows Registry Hive (`regf`)** (`NTUSER.DAT`, `SOFTWARE`, `SYSTEM`, `SAM`, `USRCLASS.DAT`):
     - Base block metadata (sequence numbers, dirty flag, last-written timestamp, hive name)
     - Bounded `hbin` cell tree traversal (`nk`, `vk`, `lf`, `lh`, `li`, `ri`, `db`) with cycle protection
     - Persistence hunting (`Run`/`RunOnce`, `Services`, `IFEO`, `Winlogon`, `AppInit_DLLs`, `AutoRun`, `InprocServer32`)
     - Execution evidence: ROT13-decoded `UserAssist` (with run count & timestamp), `BAM`/`DAM`, `TypedPaths`/`RunMRU`
  2. **Windows Event Log (`ElfFile\\x00` `.evtx`)**:
     - Header, 64 KiB `ElfChnk\\x00` chunks, `0x00002A2A` EventRecord headers & FILETIME timestamps
     - Pure-Python BinXML parser supporting both chunk-local `TemplateInstance` + `SubstitutionArray`
       and direct inline BinXML element trees
     - High-signal EventID correlation (7045/4697 service install, 4104/4103 PowerShell script blocks,
       4688/Sysmon 1 process creation, 1102/104 log clearing, 4698 scheduled task, 4720 account creation,
       4625 failed logon, Sysmon 3/7/8/10/11/13/22)
  3. **Windows Prefetch (`.pf` — raw `SCCA` v17/23/26/30/31 & Win10/11 compressed `MAM\\x04`)**:
     - Pure-Python `[MS-XCA]` LZ77 + Huffman (`XPRESS_HUFF`) decompressor (16 MiB bounded output)
     - Executable name, prefetch hash, run count, up to 8 FILETIME last-run timestamps, and
       referenced file/DLL paths with suspicious-directory & LOLBin flagging
"""

from __future__ import annotations

import codecs
import re
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .._binary import (
    EVTX_MAGIC,
    PREFETCH_MAM_MAGIC,
    PREFETCH_SCCA_MAGIC,
    REGF_MAGIC,
    redact_url_and_token_secrets,
    sha256_bytes,
    u16_le,
    u32_le,
    u64_le,
)

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_PREFETCH_DECOMPRESSED = 16 * 1024 * 1024
_MAX_PREFETCH_FN_BYTES = 2 * 1024 * 1024
_MAX_PREFETCH_FN_ENTRIES = 4_000
_MAX_REG_KEYS = 8_000
_MAX_REG_VALUES = 16_000
_MAX_REG_DEPTH = 48
_MAX_REG_CELL_BYTES = 65_536
_MAX_EVTX_CHUNKS = 256
_MAX_EVTX_RECORDS = 4_000
_MAX_BINXML_TOKENS = 4_096
_MAX_BINXML_DEPTH = 8
_MAX_BINXML_NESTED = 16

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

_REG_VALUE_TYPES: dict[int, str] = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST",
    11: "REG_QWORD",
}

_PERSISTENCE_PATH_TOKENS: tuple[str, ...] = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\currentversion\\runservices",
    "\\currentversion\\policies\\explorer\\run",
    "\\currentversion\\winlogon",
    "\\image file execution options\\",
    "\\windows\\appinit_dlls",
    "\\currentversion\\windows",
    "\\command processor",
    "\\active setup\\installed components\\",
    "\\inprocserver32",
    "\\appcertdlls",
    "\\control\\lsa",
    "\\services\\",
)

_LOLBINS: tuple[str, ...] = (
    "powershell",
    "pwsh",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "wscript",
    "cscript",
    "bitsadmin",
    "msiexec",
    "wmic",
    "schtasks",
    "msbuild",
    "installutil",
    "regasm",
    "regsvcs",
    "forfiles",
    "cmstp",
    "odbcconf",
    "curl.exe",
    "vssadmin",
    "wevtutil",
    "bcdedit",
    "net.exe",
    "nltest",
    "sc.exe",
)

_SUSPICIOUS_DIR_TOKENS: tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\perflogs\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
)

_HIGH_SIGNAL_EVENT_IDS: dict[int, tuple[str, str]] = {
    1: ("Sysmon ProcessCreate", "medium"),
    3: ("Sysmon NetworkConnect", "medium"),
    7: ("Sysmon ImageLoaded", "low"),
    8: ("Sysmon CreateRemoteThread", "high"),
    10: ("Sysmon ProcessAccess", "medium"),
    11: ("Sysmon FileCreate", "low"),
    13: ("Sysmon RegistryValueSet", "medium"),
    22: ("Sysmon DNSQuery", "low"),
    104: ("System Event Log Cleared", "high"),
    1102: ("Security Audit Log Cleared", "high"),
    4103: ("PowerShell Module Logging", "medium"),
    4104: ("PowerShell Script Block", "high"),
    4624: ("Account Logon Success", "info"),
    4625: ("Account Logon Failure", "medium"),
    4688: ("Process Creation", "medium"),
    4697: ("Security Service Installed", "high"),
    4698: ("Scheduled Task Created", "high"),
    4720: ("User Account Created", "high"),
    7045: ("New Windows Service Installed", "high"),
}

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,240}")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_CTRL_CLEAN_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]+")


def _filetime_to_iso(ft: int) -> str:
    """Convert 64-bit Windows FILETIME (100ns ticks since 1601-01-01) to ISO-8601 UTC."""
    if ft <= 0 or ft > 2_650_000_000_000_000_000:
        return ""
    try:
        dt = _FILETIME_EPOCH + timedelta(microseconds=ft // 10)
        if dt.year < 1970 or dt.year > 2100:
            return ""
        return dt.isoformat()
    except (OverflowError, ValueError):
        return ""


def _clean_str(text: str, *, max_len: int = 320) -> str:
    head = text[: max_len * 4]
    cleaned = _CTRL_CLEAN_RE.sub("", head)
    cleaned = redact_url_and_token_secrets(cleaned)
    return cleaned.strip()[:max_len]


def _collect_iocs(text: str, urls: list[str], ips: list[str], lolbins: list[str]) -> None:
    if len(urls) < 60:
        for m in _URL_RE.finditer(text):
            cu = _clean_str(m.group(0), max_len=240)
            if cu and cu not in urls:
                urls.append(cu)
                if len(urls) >= 60:
                    break
    if len(ips) < 40:
        for m in _IPV4_RE.finditer(text):
            ip = m.group(0)
            if ip not in ips:
                ips.append(ip)
                if len(ips) >= 40:
                    break
    low = text.lower()
    for lb in _LOLBINS:
        if lb in low and lb not in lolbins:
            lolbins.append(lb)


def _has_suspicious_path(text: str) -> bool:
    low = text.replace("/", "\\").lower()
    return any(tok in low for tok in _SUSPICIOUS_DIR_TOKENS)


# ---------------------------------------------------------------------------
# 1. Pure-Python [MS-XCA] LZ77 + Huffman Decompressor (Windows 10/11 Prefetch)
# ---------------------------------------------------------------------------


def decompress_xpress_huff(compressed: bytes, uncompressed_size: int) -> bytes:
    """Decompress an `[MS-XCA]` XPRESS Huffman stream into `uncompressed_size` bytes."""
    if uncompressed_size < 0 or uncompressed_size > _MAX_PREFETCH_DECOMPRESSED:
        raise ValueError(f"XPRESS Huffman uncompressed size out of bounds: {uncompressed_size}")
    if uncompressed_size == 0:
        return b""

    out = bytearray()
    pos = 0
    src_len = len(compressed)
    max_chunks = (uncompressed_size // 65536) + 2
    chunks_done = 0

    def _read_word() -> tuple[int, int]:
        nonlocal pos
        rem = src_len - pos
        if rem >= 2:
            w = u16_le(compressed, pos)
            pos += 2
            return w, 16
        if rem == 1:
            w = compressed[pos]
            pos += 1
            return w, 8
        return 0, 0

    while len(out) < uncompressed_size:
        chunks_done += 1
        if chunks_done > max_chunks:
            raise ValueError("XPRESS Huffman exceeded maximum chunk count")
        if pos + 256 > src_len:
            raise ValueError("truncated XPRESS Huffman 256-byte code-length table")

        # Parse 512 4-bit symbol lengths
        lengths = [0] * 512
        for i in range(256):
            b = compressed[pos + i]
            lengths[2 * i] = b & 0x0F
            lengths[2 * i + 1] = (b >> 4) & 0x0F
        pos += 256

        # Build 15-bit canonical Huffman lookup table (32,768 entries: (symbol, bit_len))
        by_len: list[list[int]] = [[] for _ in range(16)]
        for sym, ln in enumerate(lengths):
            if 1 <= ln <= 15:
                by_len[ln].append(sym)

        lut_sym = [-1] * 32768
        lut_len = [0] * 32768
        code = 0
        for ln in range(1, 16):
            code <<= 1
            fill_span = 1 << (15 - ln)
            for sym in by_len[ln]:
                base_idx = code << (15 - ln)
                if base_idx + fill_span > 32768:
                    raise ValueError("invalid over-subscribed XPRESS Huffman table")
                lut_sym[base_idx : base_idx + fill_span] = [sym] * fill_span
                lut_len[base_idx : base_idx + fill_span] = [ln] * fill_span
                code += 1

        # Exact MS-XCA 32-bit MSB-first bit buffer fed by 16-bit LE words
        w0, b0 = _read_word()
        if b0 == 0:
            raise ValueError("truncated XPRESS Huffman bitstream")
        w1, b1 = _read_word()
        bit_buf = ((w0 << 16) | w1) & 0xFFFFFFFF
        avail = 32  # Equivalent to MS-XCA Bits = 16 (refill when avail < 16)
        real_bits = b0 + b1

        def _consume(n_bits: int) -> None:
            nonlocal bit_buf, avail, real_bits
            if n_bits > real_bits:
                raise ValueError("truncated XPRESS Huffman bitstream")
            real_bits -= n_bits
            bit_buf = (bit_buf << n_bits) & 0xFFFFFFFF
            avail -= n_bits
            if avail < 16:
                w, rb = _read_word()
                bit_buf |= (w << (16 - avail)) & 0xFFFFFFFF
                avail += 16
                real_bits += rb

        chunk_start_out = len(out)
        chunk_limit = min(uncompressed_size, chunk_start_out + 65536)
        while len(out) < chunk_limit:
            idx15 = (bit_buf >> 17) & 0x7FFF
            sym = lut_sym[idx15]
            slen = lut_len[idx15]
            if sym < 0 or slen <= 0:
                raise ValueError("invalid Huffman code in XPRESS Huffman bitstream")
            _consume(slen)

            if sym < 256:
                out.append(sym)
                continue

            # MS-XCA §2.2.4: sym == 256 is valid mid-chunk as match(offset=1, len=3);
            # it acts as EOF only once chunk_limit/uncompressed_size has been reached.
            match_code = sym - 256
            match_len = match_code & 0x0F
            offset_bits = (match_code >> 4) & 0x0F

            if match_len == 15:
                if pos >= src_len:
                    raise ValueError("truncated XPRESS Huffman extended length byte")
                ext = compressed[pos]
                pos += 1
                if ext == 255:
                    if pos + 2 > src_len:
                        raise ValueError("truncated XPRESS Huffman 16-bit extended length")
                    ext16 = u16_le(compressed, pos)
                    pos += 2
                    if ext16 == 0:
                        if pos + 4 > src_len:
                            raise ValueError("truncated XPRESS Huffman 32-bit extended length")
                        ext32 = u32_le(compressed, pos)
                        pos += 4
                        match_len = ext32
                    else:
                        match_len = ext16
                else:
                    match_len = ext + 15
            match_len += 3

            if offset_bits > 0:
                extra = (bit_buf >> (32 - offset_bits)) & ((1 << offset_bits) - 1)
                _consume(offset_bits)
                match_offset = (1 << offset_bits) + extra
            else:
                match_offset = 1

            if match_offset <= 0 or match_offset > len(out):
                raise ValueError(f"XPRESS Huffman match offset {match_offset} exceeds output size {len(out)}")
            if len(out) + match_len > uncompressed_size:
                match_len = uncompressed_size - len(out)

            if match_offset == 1:
                out.extend(bytes([out[-1]]) * match_len)
            elif match_offset >= match_len:
                src_idx = len(out) - match_offset
                out.extend(out[src_idx : src_idx + match_len])
            else:
                src_idx = len(out) - match_offset
                remaining = match_len
                while remaining > 0:
                    copy_len = min(remaining, len(out) - src_idx)
                    out.extend(out[src_idx : src_idx + copy_len])
                    remaining -= copy_len

        if len(out) <= chunk_start_out:
            raise ValueError("XPRESS Huffman chunk produced no output")

    return bytes(out)


# ---------------------------------------------------------------------------
# 2. Windows Prefetch (.pf) Parser
# ---------------------------------------------------------------------------


def _parse_prefetch(data: bytes, *, name: str, original_sha256: str, original_size: int) -> dict[str, Any]:
    compressed = False
    decompressed_size = len(data)
    payload = data
    unknowns: list[dict[str, str]] = []

    if data[:4] == PREFETCH_MAM_MAGIC or (len(data) >= 12 and data[:3] == b"MAM" and data[3] in (0x04, 0x84)):
        compressed = True
        has_checksum = bool(data[3] & 0x80)
        uncomp_size = u32_le(data, 4)
        stream_off = 12 if has_checksum else 8
        if uncomp_size < 84 or uncomp_size > _MAX_PREFETCH_DECOMPRESSED:
            raise ValueError(f"invalid MAM prefetch uncompressed size: {uncomp_size}")
        payload = decompress_xpress_huff(data[stream_off:], uncomp_size)
        decompressed_size = len(payload)

    if len(payload) < 84 or payload[4:8] != PREFETCH_SCCA_MAGIC:
        raise ValueError("invalid Windows Prefetch SCCA header")

    version = u32_le(payload, 0)
    header_file_size = u32_le(payload, 12)
    exe_raw = payload[16:76]
    exe_name = _clean_str(exe_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0], max_len=120)
    pf_hash = f"0x{u32_le(payload, 76):08X}"

    metrics_off = u32_le(payload, 0x54) if len(payload) >= 0x58 else 0
    fn_off = u32_le(payload, 0x64) if len(payload) >= 0x68 else 0
    fn_size = u32_le(payload, 0x68) if len(payload) >= 0x6C else 0
    vol_count = u32_le(payload, 0x70) if len(payload) >= 0x74 else 0

    last_run_times: list[str] = []
    run_count = 0
    if version == 17 and len(payload) >= 0x94:
        ts = _filetime_to_iso(u64_le(payload, 0x78))
        if ts:
            last_run_times.append(ts)
        run_count = u32_le(payload, 0x90)
    elif version == 23 and len(payload) >= 0x9C:
        ts = _filetime_to_iso(u64_le(payload, 0x80))
        if ts:
            last_run_times.append(ts)
        run_count = u32_le(payload, 0x98)
    elif version == 26 and len(payload) >= 0xD4:
        for i in range(8):
            ts = _filetime_to_iso(u64_le(payload, 0x80 + i * 8))
            if ts:
                last_run_times.append(ts)
        run_count = u32_le(payload, 0xD0)
    elif version in (30, 31) and len(payload) >= 0xD0:
        for i in range(8):
            ts = _filetime_to_iso(u64_le(payload, 0x80 + i * 8))
            if ts:
                last_run_times.append(ts)
        # Win10 1903+ / Win11 v30/v31 shifted run_count to 0xC8 (metrics_off == 0x128); earlier v30 uses 0xD0
        if metrics_off == 0x128 or len(payload) < 0xD4:
            run_count = u32_le(payload, 0xC8)
        else:
            cand_d0 = u32_le(payload, 0xD0)
            cand_c8 = u32_le(payload, 0xC8)
            run_count = cand_d0 if 0 < cand_d0 < 1_000_000 else cand_c8
    else:
        unknowns.append(
            {"scope": "prefetch_version", "detail": f"Unrecognized Prefetch format version {version}; timestamps may be incomplete."}
        )

    referenced_files: list[str] = []
    suspicious_paths: list[str] = []
    urls: list[str] = []
    ips: list[str] = []
    lolbins: list[str] = []
    _collect_iocs(exe_name, urls, ips, lolbins)

    if fn_off > 0 and fn_size > 0 and fn_off + fn_size <= len(payload):
        capped_fn_size = min(fn_size, _MAX_PREFETCH_FN_BYTES)
        if fn_size > _MAX_PREFETCH_FN_BYTES:
            unknowns.append(
                {
                    "scope": "prefetch_filenames_truncated",
                    "detail": f"Prefetch filename section ({fn_size} bytes) exceeded {_MAX_PREFETCH_FN_BYTES}-byte scan cap.",
                }
            )
        raw_fn = payload[fn_off : fn_off + capped_fn_size]
        text = raw_fn.decode("utf-16-le", errors="replace")
        entries_seen = 0
        for entry in text.split("\x00"):
            entries_seen += 1
            if entries_seen > _MAX_PREFETCH_FN_ENTRIES:
                unknowns.append(
                    {
                        "scope": "prefetch_filenames_truncated",
                        "detail": f"Prefetch filename section exceeded {_MAX_PREFETCH_FN_ENTRIES}-entry scan cap.",
                    }
                )
                break
            clean = _clean_str(entry, max_len=260)
            if not clean:
                continue
            if len(referenced_files) < 200:
                referenced_files.append(clean)
            if _has_suspicious_path(clean) and clean not in suspicious_paths and len(suspicious_paths) < 60:
                suspicious_paths.append(clean)
            _collect_iocs(clean, urls, ips, lolbins)

    risk_level = "high" if (suspicious_paths and lolbins) or len(suspicious_paths) >= 2 else (
        "medium" if (suspicious_paths or lolbins) else "low"
    )

    return {
        "is_windows_dfir": True,
        "artifact_type": "prefetch",
        "format": "prefetch",
        "name": name,
        "size": original_size,
        "sha256": original_sha256,
        "risk_level": risk_level,
        "prefetch": {
            "version": version,
            "compressed_mam": compressed,
            "decompressed_size": decompressed_size,
            "header_file_size": header_file_size,
            "executable_name": exe_name,
            "prefetch_hash": pf_hash,
            "run_count": run_count,
            "volume_count": vol_count,
            "last_run_times": last_run_times,
            "referenced_file_count": len(referenced_files),
            "referenced_files": referenced_files,
            "suspicious_paths": suspicious_paths,
        },
        "registry": None,
        "evtx": None,
        "persistence_entries": [],
        "execution_artifacts": [
            {
                "source": "prefetch",
                "executable": exe_name,
                "run_count": run_count,
                "last_run": last_run_times[0] if last_run_times else "",
                "prefetch_hash": pf_hash,
                "suspicious_paths": suspicious_paths[:10],
            }
        ],
        "suspicious_events": [],
        "urls": urls,
        "ips": ips,
        "lolbins": lolbins,
        "registry_paths": [],
        "unknowns": unknowns,
    }


# ---------------------------------------------------------------------------
# 3. Windows Registry Hive (`regf`) Parser
# ---------------------------------------------------------------------------


def _read_hive_cell(
    data: bytes,
    rel_off: int,
    *,
    data_end: int | None = None,
    max_bytes: int = _MAX_REG_CELL_BYTES,
    require_allocated: bool = True,
) -> tuple[bytes, bool] | None:
    """Return `(payload_bytes, is_allocated)` for a cell at `0x1000 + rel_off`."""
    if rel_off == 0xFFFFFFFF or rel_off < 0:
        return None
    limit = len(data) if data_end is None else min(len(data), data_end)
    file_off = 0x1000 + rel_off
    if file_off + 4 > limit:
        return None
    raw_size = struct.unpack_from("<i", data, file_off)[0]
    if raw_size == 0:
        return None
    allocated = raw_size < 0
    if require_allocated and not allocated:
        return None
    cell_size = abs(raw_size)
    if cell_size < 4 or file_off + cell_size > limit:
        return None
    payload_len = min(cell_size - 4, max_bytes)
    return data[file_off + 4 : file_off + 4 + payload_len], allocated


def _decode_vk_data(
    data: bytes,
    vk_payload: bytes,
    *,
    minor_ver: int = 5,
    data_end: int | None = None,
) -> tuple[int, str, bytes]:
    """Decode a `vk` value's type, display string, and raw bytes."""
    if len(vk_payload) < 20:
        return 0, "", b""
    data_size_raw = u32_le(vk_payload, 4)
    data_offset = u32_le(vk_payload, 8)
    data_type = u32_le(vk_payload, 12)
    is_inline = bool(data_size_raw & 0x80000000)
    actual_size = data_size_raw & 0x7FFFFFFF

    if actual_size == 0:
        raw = b""
    elif is_inline:
        raw = vk_payload[8 : 8 + min(actual_size, 4)]
    else:
        cell = _read_hive_cell(data, data_offset, data_end=data_end, max_bytes=_MAX_REG_CELL_BYTES)
        if cell is None:
            raw = b""
        else:
            cell_bytes, _alloc = cell
            if minor_ver >= 4 and actual_size > 16344 and len(cell_bytes) >= 8 and cell_bytes[:2] == b"db":
                seg_count = u16_le(cell_bytes, 2)
                seg_list_off = u32_le(cell_bytes, 4)
                seg_list_cell = _read_hive_cell(data, seg_list_off, data_end=data_end, max_bytes=4096)
                chunks = bytearray()
                if seg_list_cell is not None:
                    sl_bytes, _ = seg_list_cell
                    for idx in range(min(seg_count, 32)):
                        if idx * 4 + 4 > len(sl_bytes):
                            break
                        c_off = u32_le(sl_bytes, idx * 4)
                        c_cell = _read_hive_cell(data, c_off, data_end=data_end, max_bytes=16344)
                        if c_cell is not None:
                            chunks.extend(c_cell[0][:16344])
                        if len(chunks) >= _MAX_REG_CELL_BYTES:
                            break
                raw = bytes(chunks[: min(actual_size, _MAX_REG_CELL_BYTES)])
            else:
                raw = cell_bytes[: min(actual_size, len(cell_bytes))]

    if data_type in (1, 2, 6):  # REG_SZ / REG_EXPAND_SZ / REG_LINK
        decoded = raw[:2048].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        return data_type, _clean_str(decoded), raw
    if data_type == 7:  # REG_MULTI_SZ
        parts: list[str] = []
        for p in raw[:4096].decode("utf-16-le", errors="replace").split("\x00"):
            if not p:
                break
            parts.append(p)
        return data_type, _clean_str(" | ".join(parts)), raw
    if data_type == 4 and len(raw) >= 4:  # REG_DWORD
        val = u32_le(raw, 0)
        return data_type, f"{val} (0x{val:x})", raw
    if data_type == 5 and len(raw) >= 4:  # REG_DWORD_BIG_ENDIAN
        val = struct.unpack_from(">I", raw, 0)[0]
        return data_type, f"{val} (0x{val:x})", raw
    if data_type == 11 and len(raw) >= 8:  # REG_QWORD
        val = u64_le(raw, 0)
        return data_type, f"{val} (0x{val:x})", raw
    return data_type, raw[:64].hex(), raw


def _collect_subkey_offsets(
    data: bytes,
    list_off: int,
    *,
    data_end: int | None = None,
    depth: int = 0,
    visited_lists: set[int] | None = None,
    budget: list[int] | None = None,
) -> list[int]:
    if visited_lists is None:
        visited_lists = set()
    if budget is None:
        budget = [512]
    if depth > 2 or budget[0] <= 0 or list_off in visited_lists:
        return []
    visited_lists.add(list_off)
    budget[0] -= 1
    cell = _read_hive_cell(data, list_off, data_end=data_end, max_bytes=32768)
    if cell is None:
        return []
    payload, _alloc = cell
    if len(payload) < 4:
        return []
    sig = payload[:2]
    count = u16_le(payload, 2)
    out: list[int] = []
    if sig in (b"lf", b"lh"):
        for i in range(min(count, 4096)):
            ep = 4 + i * 8
            if ep + 4 > len(payload):
                break
            out.append(u32_le(payload, ep))
    elif sig == b"li":
        for i in range(min(count, 4096)):
            ep = 4 + i * 4
            if ep + 4 > len(payload):
                break
            out.append(u32_le(payload, ep))
    elif sig == b"ri":
        for i in range(min(count, 256)):
            if budget[0] <= 0 or len(out) >= 4096:
                break
            ep = 4 + i * 4
            if ep + 4 > len(payload):
                break
            sub_list_off = u32_le(payload, ep)
            out.extend(
                _collect_subkey_offsets(
                    data,
                    sub_list_off,
                    data_end=data_end,
                    depth=depth + 1,
                    visited_lists=visited_lists,
                    budget=budget,
                )
            )
            if len(out) >= 4096:
                out = out[:4096]
                break
    return out


def _is_persistence_key(path: str, value_name: str) -> bool:
    low_path = path.lower()
    low_val = value_name.lower()
    if "\\services\\" in low_path and low_val in ("imagepath", "servicedll"):
        return True
    if "\\image file execution options\\" in low_path and low_val in ("debugger", "monitorprocess", "globalflag"):
        return True
    if "\\currentversion\\winlogon" in low_path and low_val in ("userinit", "shell", "notify", "taskman"):
        return True
    if "\\command processor" in low_path and low_val == "autorun":
        return True
    if "\\currentversion\\windows" in low_path and low_val in ("appinit_dlls", "loadappinit_dlls"):
        return True
    return any(
        tok in low_path
        for tok in (
            "\\currentversion\\run",
            "\\currentversion\\runonce",
            "\\currentversion\\runservices",
            "\\policies\\explorer\\run",
            "\\active setup\\installed components\\",
            "\\inprocserver32",
            "\\appcertdlls",
            "\\control\\lsa",
        )
    )


def _parse_registry_hive(data: bytes, *, name: str, original_sha256: str) -> dict[str, Any]:
    if len(data) < 0x1020 or data[:4] != REGF_MAGIC:
        raise ValueError("invalid Windows Registry hive (regf) header")

    seq1 = u32_le(data, 4)
    seq2 = u32_le(data, 8)
    last_written = _filetime_to_iso(u64_le(data, 12))
    major_ver = u32_le(data, 20)
    minor_ver = u32_le(data, 24)
    root_cell_off = u32_le(data, 36)
    bins_size = u32_le(data, 40)
    data_end = min(len(data), 0x1000 + bins_size) if bins_size >= 0x1000 else len(data)
    hive_name = _clean_str(data[48:112].decode("utf-16-le", errors="replace").split("\x00", 1)[0], max_len=120)

    unknowns: list[dict[str, str]] = []
    if seq1 != seq2:
        unknowns.append(
            {
                "scope": "regf_dirty",
                "detail": f"Registry hive sequence mismatch (seq1={seq1}, seq2={seq2}); hive is dirty — replay .LOG1/.LOG2 transaction logs if available.",
            }
        )

    visited_offsets: set[int] = set()
    key_count = 0
    value_count = 0
    truncated = False
    persistence_entries: list[dict[str, Any]] = []
    execution_artifacts: list[dict[str, Any]] = []
    sample_keys: list[str] = []
    registry_paths: list[str] = []
    urls: list[str] = []
    ips: list[str] = []
    lolbins: list[str] = []

    stack: list[tuple[int, str, int]] = [(root_cell_off, "", 0)]
    while stack:
        nk_off, parent_path, depth = stack.pop()
        if nk_off in visited_offsets or depth > _MAX_REG_DEPTH:
            continue
        if key_count >= _MAX_REG_KEYS:
            truncated = True
            break
        visited_offsets.add(nk_off)

        cell = _read_hive_cell(data, nk_off, data_end=data_end, max_bytes=4096)
        if cell is None:
            continue
        payload, _alloc = cell
        if len(payload) < 0x4C or payload[:2] != b"nk":
            continue

        nk_flags = u16_le(payload, 2)
        nk_ts = _filetime_to_iso(u64_le(payload, 4))
        subkey_cnt = u32_le(payload, 0x14)
        subkey_list_off = u32_le(payload, 0x1C)
        val_cnt = u32_le(payload, 0x24)
        val_list_off = u32_le(payload, 0x28)
        name_len = u16_le(payload, 0x48)
        if 0x4C + name_len > len(payload):
            continue
        raw_kname = payload[0x4C : 0x4C + name_len]
        key_name = raw_kname.decode("latin-1", errors="replace") if (nk_flags & 0x20) else raw_kname.decode(
            "utf-16-le", errors="replace"
        )
        key_name = _clean_str(key_name, max_len=160)
        full_path = f"{parent_path}\\{key_name}" if parent_path else key_name
        key_count += 1
        if len(sample_keys) < 100:
            sample_keys.append(full_path)

        low_full = full_path.lower()
        is_userassist = "\\userassist\\" in low_full and low_full.endswith("\\count")
        is_bam_dam = ("\\bam\\state\\usersettings\\" in low_full or "\\dam\\state\\usersettings\\" in low_full)
        is_mru = low_full.endswith(("\\typedpaths", "\\runmru"))

        if val_cnt > 0 and val_list_off != 0xFFFFFFFF:
            vlist_cell = _read_hive_cell(data, val_list_off, data_end=data_end, max_bytes=4096)
            if vlist_cell is not None:
                vlist_bytes, _ = vlist_cell
                for vi in range(min(val_cnt, 512)):
                    if value_count >= _MAX_REG_VALUES:
                        truncated = True
                        break
                    if vi * 4 + 4 > len(vlist_bytes):
                        break
                    vk_off = u32_le(vlist_bytes, vi * 4)
                    vk_cell = _read_hive_cell(data, vk_off, data_end=data_end, max_bytes=4096)
                    if vk_cell is None:
                        continue
                    vk_bytes, _ = vk_cell
                    if len(vk_bytes) < 20 or vk_bytes[:2] != b"vk":
                        continue
                    vname_len = u16_le(vk_bytes, 2)
                    vflags = u16_le(vk_bytes, 16)
                    if 20 + vname_len > len(vk_bytes):
                        continue
                    raw_vname = vk_bytes[20 : 20 + vname_len]
                    if vname_len == 0:
                        vname = "(Default)"
                    elif vflags & 0x01:
                        vname = _clean_str(raw_vname.decode("latin-1", errors="replace"), max_len=160)
                    else:
                        vname = _clean_str(raw_vname.decode("utf-16-le", errors="replace"), max_len=160)

                    dtype, val_str, val_raw = _decode_vk_data(
                        data, vk_bytes, minor_ver=minor_ver, data_end=data_end
                    )
                    value_count += 1
                    _collect_iocs(val_str, urls, ips, lolbins)

                    if _is_persistence_key(full_path, vname) and len(persistence_entries) < 120:
                        persistence_entries.append(
                            {
                                "key_path": full_path,
                                "value_name": vname,
                                "value_type": _REG_VALUE_TYPES.get(dtype, f"0x{dtype:x}"),
                                "value_data": val_str,
                                "last_written": nk_ts,
                                "suspicious_path": _has_suspicious_path(val_str),
                            }
                        )
                        if full_path not in registry_paths and len(registry_paths) < 80:
                            registry_paths.append(full_path)

                    if is_userassist and vname != "(Default)" and len(execution_artifacts) < 100:
                        decoded_ua = codecs.decode(vname, "rot_13")
                        run_cnt = u32_le(val_raw, 4) if len(val_raw) >= 8 else 0
                        last_exec = _filetime_to_iso(u64_le(val_raw, 60)) if len(val_raw) >= 68 else ""
                        _collect_iocs(decoded_ua, urls, ips, lolbins)
                        execution_artifacts.append(
                            {
                                "source": "userassist",
                                "key_path": full_path,
                                "encoded_name": vname,
                                "decoded_target": _clean_str(decoded_ua, max_len=240),
                                "run_count": run_cnt,
                                "last_run": last_exec,
                            }
                        )
                    elif is_bam_dam and dtype == 3 and len(val_raw) >= 8 and len(execution_artifacts) < 100:
                        last_exec = _filetime_to_iso(u64_le(val_raw, 0))
                        _collect_iocs(vname, urls, ips, lolbins)
                        execution_artifacts.append(
                            {
                                "source": "bam_dam",
                                "key_path": full_path,
                                "decoded_target": vname,
                                "last_run": last_exec,
                            }
                        )
                    elif is_mru and vname.lower() != "mrulist" and val_str and len(execution_artifacts) < 100:
                        execution_artifacts.append(
                            {
                                "source": "mru",
                                "key_path": full_path,
                                "value_name": vname,
                                "decoded_target": val_str,
                                "last_run": nk_ts,
                            }
                        )

        if subkey_cnt > 0 and subkey_list_off != 0xFFFFFFFF:
            sub_offsets = _collect_subkey_offsets(data, subkey_list_off, data_end=data_end)
            for s_off in reversed(sub_offsets):
                if s_off in visited_offsets:
                    continue
                if len(stack) >= _MAX_REG_KEYS * 2:
                    truncated = True
                    break
                stack.append((s_off, full_path, depth + 1))

    if truncated:
        unknowns.append(
            {
                "scope": "regf_truncation",
                "detail": f"Registry traversal reached safety cap ({_MAX_REG_KEYS} keys / {_MAX_REG_VALUES} values).",
            }
        )

    risk_level = (
        "high"
        if any(e.get("suspicious_path") for e in persistence_entries) or (persistence_entries and (lolbins or urls))
        else ("medium" if (persistence_entries or execution_artifacts) else "low")
    )

    return {
        "is_windows_dfir": True,
        "artifact_type": "registry_hive",
        "format": "regf",
        "name": name,
        "size": len(data),
        "sha256": original_sha256,
        "risk_level": risk_level,
        "registry": {
            "hive_name": hive_name,
            "version": f"{major_ver}.{minor_ver}",
            "sequence1": seq1,
            "sequence2": seq2,
            "dirty_hive": seq1 != seq2,
            "last_written": last_written,
            "hive_bins_size": bins_size,
            "keys_parsed": key_count,
            "values_parsed": value_count,
            "sample_keys": sample_keys,
        },
        "prefetch": None,
        "evtx": None,
        "persistence_entries": persistence_entries,
        "execution_artifacts": execution_artifacts,
        "suspicious_events": [],
        "urls": urls,
        "ips": ips,
        "lolbins": lolbins,
        "registry_paths": registry_paths,
        "unknowns": unknowns,
    }


# ---------------------------------------------------------------------------
# 4. Windows Event Log (`.evtx` / BinXML) Parser
# ---------------------------------------------------------------------------


def _decode_sid(raw: bytes) -> str:
    if len(raw) < 8:
        return ""
    rev = raw[0]
    sub_count = raw[1]
    auth = int.from_bytes(raw[2:8], "big")
    subs: list[str] = []
    for i in range(sub_count):
        off = 8 + i * 4
        if off + 4 > len(raw):
            break
        subs.append(str(u32_le(raw, off)))
    return f"S-{rev}-{auth}" + (("-" + "-".join(subs)) if subs else "")


def _decode_binxml_value(val_type: int, raw: bytes) -> str:
    is_array = bool(val_type & 0x80)
    base_type = val_type & 0x7F
    if is_array:
        if base_type == 0x01:  # Array of UTF-16LE NUL-terminated strings
            parts = [
                _clean_str(p, max_len=160)
                for p in raw[:4096].decode("utf-16-le", errors="replace").split("\x00")
                if p
            ]
            return _clean_str(", ".join(parts[:16]))
        if base_type == 0x02:  # Array of ANSI NUL-terminated strings
            parts = [
                _clean_str(p, max_len=160)
                for p in raw[:2048].decode("latin-1", errors="replace").split("\x00")
                if p
            ]
            return _clean_str(", ".join(parts[:16]))
        elem_sizes = {
            0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4,
            0x09: 8, 0x0A: 8, 0x0D: 4, 0x0F: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8,
        }
        esize = elem_sizes.get(base_type)
        if esize and len(raw) >= esize:
            vals = [
                _decode_binxml_value(base_type, raw[i : i + esize])
                for i in range(0, min(len(raw), esize * 16), esize)
                if i + esize <= len(raw)
            ]
            return _clean_str(", ".join(v for v in vals if v))
        return raw[:48].hex()

    if base_type == 0x01:  # StringType (UTF-16LE)
        return _clean_str(raw[:4096].decode("utf-16-le", errors="replace").split("\x00", 1)[0])
    if base_type == 0x02:  # AnsiStringType
        return _clean_str(raw[:2048].decode("latin-1", errors="replace").split("\x00", 1)[0])
    if base_type == 0x03 and len(raw) >= 1:
        return str(struct.unpack_from("<b", raw, 0)[0])
    if base_type == 0x04 and len(raw) >= 1:
        return str(raw[0])
    if base_type == 0x05 and len(raw) >= 2:
        return str(struct.unpack_from("<h", raw, 0)[0])
    if base_type == 0x06 and len(raw) >= 2:
        return str(u16_le(raw, 0))
    if base_type == 0x07 and len(raw) >= 4:
        return str(struct.unpack_from("<i", raw, 0)[0])
    if base_type == 0x08 and len(raw) >= 4:
        return str(u32_le(raw, 0))
    if base_type == 0x09 and len(raw) >= 8:
        return str(struct.unpack_from("<q", raw, 0)[0])
    if base_type == 0x0A and len(raw) >= 8:
        return str(u64_le(raw, 0))
    if base_type == 0x0D and len(raw) >= 4:
        return "true" if u32_le(raw, 0) != 0 else "false"
    if base_type == 0x0F and len(raw) >= 16:
        p1, p2, p3 = struct.unpack_from("<IHH", raw, 0)
        return f"{{{p1:08x}-{p2:04x}-{p3:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}}}"
    if base_type == 0x10:  # SizeT
        if len(raw) >= 8:
            return f"0x{u64_le(raw, 0):x}"
        if len(raw) >= 4:
            return f"0x{u32_le(raw, 0):x}"
        return ""
    if base_type == 0x11 and len(raw) >= 8:
        return _filetime_to_iso(u64_le(raw, 0))
    if base_type == 0x12 and len(raw) >= 16:  # SYSTEMTIME
        yr, mo, _dow, dy, hr, mn, sc, ms = struct.unpack_from("<8H", raw, 0)
        if 1970 <= yr <= 2100 and 1 <= mo <= 12 and 1 <= dy <= 31 and hr <= 23 and mn <= 59 and sc <= 59:
            return f"{yr:04d}-{mo:02d}-{dy:02d}T{hr:02d}:{mn:02d}:{sc:02d}.{ms:03d}Z"
        return ""
    if base_type == 0x13:
        return _decode_sid(raw)
    if base_type == 0x14 and len(raw) >= 4:  # HexInt32Type (MS-EVEN6 §2.2.1.12)
        return f"0x{u32_le(raw, 0):x}"
    if base_type == 0x15 and len(raw) >= 8:  # HexInt64Type (MS-EVEN6 §2.2.1.12)
        return f"0x{u64_le(raw, 0):x}"
    if base_type == 0x0E:  # BinHex
        return raw[:48].hex()
    return ""


def _read_binxml_name(chunk: bytes, name_off: int) -> tuple[str, int]:
    """Read a BinXMLName at `chunk[name_off]`; returns `(name, next_offset_after_inline_name)`."""
    if name_off + 8 > len(chunk):
        return "", name_off
    char_cnt = u16_le(chunk, name_off + 6)
    end_off = name_off + 8 + char_cnt * 2
    if end_off > len(chunk):
        return "", name_off
    raw_name = chunk[name_off + 8 : min(end_off, name_off + 8 + 512)]
    text = _clean_str(raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0], max_len=120)
    # Followed by a NUL UTF-16LE terminator (2 bytes)
    next_off = end_off + 2 if end_off + 2 <= len(chunk) else end_off
    return text, next_off


def _parse_binxml_nodes(
    chunk: bytes,
    start: int,
    end: int,
    *,
    subs: list[tuple[int, int, int]] | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
    active_templates: frozenset[int] = frozenset(),
    nested_budget: list[int] | None = None,
) -> tuple[dict[str, Any], int]:
    """Parse a BinXML stream segment into structured Event fields (`event_id`, `provider`, `channel`, `computer`, `data`)."""
    fields: dict[str, Any] = {
        "event_id": None,
        "provider": "",
        "channel": "",
        "computer": "",
        "event_data": {},
        "values": [],
    }
    if budget is None:
        budget = [_MAX_BINXML_TOKENS]
    if nested_budget is None:
        nested_budget = [_MAX_BINXML_NESTED]
    if depth > _MAX_BINXML_DEPTH or start >= end or budget[0] <= 0:
        return fields, start

    pos = start
    elem_stack: list[tuple[str, str]] = []  # (tag_name, data_name_attr)

    def _record_value(val: str) -> None:
        if not val:
            return
        if len(fields["values"]) < 64:
            fields["values"].append(val)
        if not elem_stack:
            return
        cur_tag, cur_data_name = elem_stack[-1]
        low_tag = cur_tag.lower()
        if low_tag == "eventid" and fields["event_id"] is None:
            try:
                fields["event_id"] = int(val)
            except ValueError:
                pass
        elif low_tag == "channel" and not fields["channel"]:
            fields["channel"] = val
        elif low_tag == "computer" and not fields["computer"]:
            fields["computer"] = val
        elif low_tag == "data":
            key = cur_data_name or f"Data_{len(fields['event_data'])}"
            if len(fields["event_data"]) < 48:
                fields["event_data"][key] = val
        elif cur_tag and low_tag not in ("event", "system", "eventdata", "userdata", "renderinginfo", "timecreated"):
            if len(fields["event_data"]) < 48 and cur_tag not in fields["event_data"]:
                fields["event_data"][cur_tag] = val

    def _merge_child(child: dict[str, Any]) -> None:
        if fields["event_id"] is None and child["event_id"] is not None:
            fields["event_id"] = child["event_id"]
        if not fields["provider"] and child["provider"]:
            fields["provider"] = child["provider"]
        if not fields["channel"] and child["channel"]:
            fields["channel"] = child["channel"]
        if not fields["computer"] and child["computer"]:
            fields["computer"] = child["computer"]
        for k, v in child["event_data"].items():
            if len(fields["event_data"]) < 48 and k not in fields["event_data"]:
                fields["event_data"][k] = v
        for v in child["values"]:
            if len(fields["values"]) < 64:
                fields["values"].append(v)

    while pos < end and budget[0] > 0:
        tok = chunk[pos]
        pos += 1
        budget[0] -= 1

        if tok == 0x00:  # EOF
            break
        if tok == 0x0F:  # FragmentHeader (major, minor, flags)
            pos += 3
            continue
        if tok in (0x01, 0x41):  # OpenStartElementToken
            has_attrs = tok == 0x41
            if pos + 10 > end:
                break
            # dependency_id (2), data_size (4), name_offset (4)
            name_off = u32_le(chunk, pos + 6)
            pos += 10
            tag_name, after_name = _read_binxml_name(chunk, name_off)
            if name_off == pos:
                pos = after_name

            data_name_attr = ""
            if has_attrs:
                if pos + 4 > end:
                    break
                attr_list_size = u32_le(chunk, pos)
                pos += 4
                attr_end = min(end, pos + attr_list_size)
                while pos < attr_end and budget[0] > 0:
                    atok = chunk[pos]
                    pos += 1
                    budget[0] -= 1
                    if atok not in (0x06, 0x46):
                        break
                    if pos + 4 > attr_end:
                        break
                    aname_off = u32_le(chunk, pos)
                    pos += 4
                    aname, after_aname = _read_binxml_name(chunk, aname_off)
                    if aname_off == pos:
                        pos = after_aname
                    # Read one or more chained attribute value tokens (bit 0x40 indicates continuation)
                    aval_parts: list[str] = []
                    while pos < attr_end and budget[0] > 0:
                        vtok = chunk[pos]
                        pos += 1
                        budget[0] -= 1
                        more = bool(vtok & 0x40)
                        base_vtok = vtok & 0x3F
                        if base_vtok == 0x05 and pos + 3 <= attr_end:
                            _vtype = chunk[pos]
                            vlen = u16_le(chunk, pos + 1)
                            pos += 3
                            if pos + vlen * 2 <= attr_end:
                                seg = _clean_str(
                                    chunk[pos : pos + vlen * 2].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
                                )
                                if seg:
                                    aval_parts.append(seg)
                                pos += vlen * 2
                            else:
                                pos = attr_end
                                break
                        elif base_vtok == 0x07 and pos + 2 <= attr_end:  # CDATASection
                            clen = u16_le(chunk, pos)
                            pos += 2
                            if pos + clen * 2 <= attr_end:
                                seg = _clean_str(
                                    chunk[pos : pos + clen * 2].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
                                )
                                if seg:
                                    aval_parts.append(seg)
                                pos += clen * 2
                            else:
                                pos = attr_end
                                break
                        elif base_vtok == 0x08 and pos + 2 <= attr_end:  # CharRef
                            cp = u16_le(chunk, pos)
                            pos += 2
                            if 0x20 <= cp <= 0xD7FF or 0xE000 <= cp <= 0xFFFF:
                                aval_parts.append(chr(cp))
                        elif base_vtok == 0x09 and pos + 4 <= attr_end:  # EntityRef
                            ename_off = u32_le(chunk, pos)
                            pos += 4
                            ename, after_ename = _read_binxml_name(chunk, ename_off)
                            if ename_off == pos:
                                pos = after_ename
                            if ename:
                                aval_parts.append(f"&{ename};")
                        elif vtok in (0x0D, 0x0E) and pos + 3 <= attr_end:
                            sub_id = u16_le(chunk, pos)
                            sub_type = chunk[pos + 2]
                            pos += 3
                            if subs is not None and 0 <= sub_id < len(subs):
                                st, s_start, s_end = subs[sub_id]
                                if vtok == 0x0E and st == 0x00:
                                    pass  # OptionalSubstitution with NullType -> empty
                                else:
                                    eff = st if st != 0 else sub_type
                                    seg = _decode_binxml_value(eff, chunk[s_start:s_end])
                                    if seg:
                                        aval_parts.append(seg)
                        else:
                            break
                        if not more:
                            break
                    aval = _clean_str("".join(aval_parts))
                    if tag_name.lower() == "provider" and aname.lower() == "name" and aval:
                        fields["provider"] = aval
                    elif tag_name.lower() == "data" and aname.lower() == "name" and aval:
                        data_name_attr = aval
                    if not (atok & 0x40):
                        break
                pos = attr_end

            elem_stack.append((tag_name, data_name_attr))
            continue

        if tok == 0x02:  # CloseStartElementToken
            continue
        if tok in (0x03, 0x04):  # CloseEmptyElementToken / EndElementToken
            if elem_stack:
                elem_stack.pop()
            continue
        if tok in (0x05, 0x45):  # ValueTextToken
            if pos + 3 > end:
                break
            _vtype = chunk[pos]
            vlen = u16_le(chunk, pos + 1)
            pos += 3
            if pos + vlen * 2 > end:
                break
            val = _clean_str(chunk[pos : pos + vlen * 2].decode("utf-16-le", errors="replace").split("\x00", 1)[0])
            pos += vlen * 2
            _record_value(val)
            continue
        if tok in (0x07, 0x47):  # CDATASectionToken
            if pos + 2 > end:
                break
            clen = u16_le(chunk, pos)
            pos += 2
            if pos + clen * 2 > end:
                break
            val = _clean_str(chunk[pos : pos + clen * 2].decode("utf-16-le", errors="replace").split("\x00", 1)[0])
            pos += clen * 2
            _record_value(val)
            continue
        if tok in (0x08, 0x48):  # CharRefToken
            if pos + 2 > end:
                break
            cp = u16_le(chunk, pos)
            pos += 2
            if 0x20 <= cp <= 0xD7FF or 0xE000 <= cp <= 0xFFFF:
                _record_value(chr(cp))
            continue
        if tok in (0x09, 0x49):  # EntityRefToken
            if pos + 4 > end:
                break
            ename_off = u32_le(chunk, pos)
            pos += 4
            ename, after_ename = _read_binxml_name(chunk, ename_off)
            if ename_off == pos:
                pos = after_ename
            if ename:
                _record_value(f"&{ename};")
            continue
        if tok in (0x0D, 0x0E):  # NormalSubstitution / OptionalSubstitution
            if pos + 3 > end:
                break
            sub_id = u16_le(chunk, pos)
            sub_type = chunk[pos + 2]
            pos += 3
            if subs is not None and 0 <= sub_id < len(subs):
                st, s_start, s_end = subs[sub_id]
                if tok == 0x0E and st == 0x00:
                    continue  # OptionalSubstitution with NullType -> omitted
                eff_type = st if st != 0 else sub_type
                if eff_type == 0x21 and s_end > s_start:
                    if nested_budget[0] > 0:
                        nested_budget[0] -= 1
                        nested, _ = _parse_binxml_nodes(
                            chunk,
                            s_start,
                            s_end,
                            subs=None,
                            depth=depth + 1,
                            budget=budget,
                            active_templates=active_templates,
                            nested_budget=nested_budget,
                        )
                        _merge_child(nested)
                else:
                    _record_value(_decode_binxml_value(eff_type, chunk[s_start:s_end]))
            continue
        if tok == 0x0C:  # TemplateInstanceToken
            if pos + 9 > end:
                break
            # unknown1 (1), template_id (4), template_def_off (4)
            tmpl_def_off = u32_le(chunk, pos + 5)
            pos += 9
            if tmpl_def_off in active_templates:
                break
            if tmpl_def_off == pos:
                # Inline TemplateDefinition: next_off(4), guid(16), data_size(4), then BinXML template body
                if pos + 24 > end:
                    break
                tmpl_body_size = u32_le(chunk, pos + 20)
                tmpl_body_start = pos + 24
                tmpl_body_end = min(end, tmpl_body_start + tmpl_body_size)
                pos = tmpl_body_end
            else:
                if tmpl_def_off + 24 > len(chunk):
                    break
                tmpl_body_size = u32_le(chunk, tmpl_def_off + 20)
                tmpl_body_start = tmpl_def_off + 24
                tmpl_body_end = min(len(chunk), tmpl_body_start + tmpl_body_size)

            # Parse SubstitutionArray immediately following TemplateInstance
            if pos + 4 > end:
                break
            num_subs = u32_le(chunk, pos)
            pos += 4
            if num_subs > 256 or pos + num_subs * 4 > end:
                break
            descriptors: list[tuple[int, int]] = []
            for _ in range(num_subs):
                s_size = u16_le(chunk, pos)
                s_type = chunk[pos + 2]
                pos += 4
                descriptors.append((s_size, s_type))
            sub_values: list[tuple[int, int, int]] = []
            for s_size, s_type in descriptors:
                if pos + s_size > end:
                    break
                sub_values.append((s_type, pos, pos + s_size))
                pos += s_size

            child, _ = _parse_binxml_nodes(
                chunk,
                tmpl_body_start,
                tmpl_body_end,
                subs=sub_values,
                depth=depth + 1,
                budget=budget,
                active_templates=active_templates | {tmpl_def_off},
                nested_budget=nested_budget,
            )
            _merge_child(child)
            continue

        # Unknown/unsupported token: bail out cleanly to avoid desync
        break

    return fields, pos


def _parse_evtx(data: bytes, *, name: str, original_sha256: str) -> dict[str, Any]:
    if len(data) < 0x1000 or data[:8] != EVTX_MAGIC:
        raise ValueError("invalid Windows Event Log (ElfFile) header")

    minor_ver = u16_le(data, 36)
    major_ver = u16_le(data, 38)
    header_block_size = u16_le(data, 40) or 4096
    declared_chunks = u16_le(data, 42)
    flags = u32_le(data, 120) if len(data) >= 124 else 0

    chunk_start = max(4096, header_block_size)
    max_chunks = min(_MAX_EVTX_CHUNKS, max(declared_chunks, (len(data) - chunk_start) // 65536 + 1))

    total_records = 0
    chunks_parsed = 0
    event_id_counts: dict[str, int] = {}
    channels: set[str] = set()
    providers: set[str] = set()
    computers: set[str] = set()
    suspicious_events: list[dict[str, Any]] = []
    urls: list[str] = []
    ips: list[str] = []
    lolbins: list[str] = []
    unknowns: list[dict[str, str]] = []

    if flags & 0x1:
        unknowns.append({"scope": "evtx_dirty", "detail": "EVTX file header dirty flag is set; trailing chunk may be unflushed."})

    for ci in range(max_chunks):
        c_off = chunk_start + ci * 65536
        if c_off + 512 > len(data):
            break
        chunk = data[c_off : min(len(data), c_off + 65536)]
        if chunk[:8] != b"ElfChnk\x00":
            continue
        chunks_parsed += 1
        free_off = u32_le(chunk, 48)
        if free_off == 512:
            continue
        limit = min(len(chunk), free_off if 512 < free_off <= 65536 else len(chunk))

        r_off = 512
        while r_off + 28 <= limit and total_records < _MAX_EVTX_RECORDS:
            if chunk[r_off : r_off + 4] != b"\x2a\x2a\x00\x00":
                break
            rec_size = u32_le(chunk, r_off + 4)
            if rec_size < 28 or r_off + rec_size > limit:
                break
            rec_id = u64_le(chunk, r_off + 8)
            rec_ts = _filetime_to_iso(u64_le(chunk, r_off + 16))
            binxml_start = r_off + 24
            binxml_end = r_off + rec_size - 4  # trailing copy of rec_size

            parsed, _ = _parse_binxml_nodes(chunk, binxml_start, binxml_end)
            total_records += 1

            ev_id = parsed["event_id"]
            if ev_id is not None:
                ekey = str(ev_id)
                event_id_counts[ekey] = event_id_counts.get(ekey, 0) + 1
            if parsed["channel"]:
                channels.add(parsed["channel"])
            if parsed["provider"]:
                providers.add(parsed["provider"])
            if parsed["computer"]:
                computers.add(parsed["computer"])

            flat_text = " ".join(
                [parsed["provider"], parsed["channel"], *(str(v) for v in parsed["event_data"].values()), *parsed["values"]]
            )
            _collect_iocs(flat_text, urls, ips, lolbins)

            sig_info = _HIGH_SIGNAL_EVENT_IDS.get(ev_id) if isinstance(ev_id, int) else None
            has_ioc_in_rec = bool(_URL_RE.search(flat_text) or any(lb in flat_text.lower() for lb in _LOLBINS))
            if (sig_info is not None and sig_info[1] in ("high", "medium")) or has_ioc_in_rec:
                if len(suspicious_events) < 120:
                    suspicious_events.append(
                        {
                            "record_id": rec_id,
                            "timestamp": rec_ts,
                            "event_id": ev_id,
                            "category": sig_info[0] if sig_info else "IOC/LOLBin Event",
                            "severity": sig_info[1] if sig_info else "medium",
                            "provider": parsed["provider"],
                            "channel": parsed["channel"],
                            "computer": parsed["computer"],
                            "event_data": parsed["event_data"],
                        }
                    )

            r_off += rec_size

    if total_records >= _MAX_EVTX_RECORDS:
        unknowns.append(
            {"scope": "evtx_truncation", "detail": f"EVTX parsing reached safety cap ({_MAX_EVTX_RECORDS} records)."}
        )

    high_sev = any(ev.get("severity") == "high" for ev in suspicious_events)
    risk_level = "high" if high_sev else ("medium" if (suspicious_events or lolbins or urls) else "low")

    return {
        "is_windows_dfir": True,
        "artifact_type": "evtx",
        "format": "evtx",
        "name": name,
        "size": len(data),
        "sha256": original_sha256,
        "risk_level": risk_level,
        "evtx": {
            "version": f"{major_ver}.{minor_ver}",
            "chunks_parsed": chunks_parsed,
            "total_records": total_records,
            "dirty": bool(flags & 0x1),
            "full": bool(flags & 0x2),
            "channels": sorted(channels)[:20],
            "providers": sorted(providers)[:40],
            "computers": sorted(computers)[:20],
            "event_id_counts": event_id_counts,
        },
        "registry": None,
        "prefetch": None,
        "persistence_entries": [],
        "execution_artifacts": [],
        "suspicious_events": suspicious_events,
        "urls": urls,
        "ips": ips,
        "lolbins": lolbins,
        "registry_paths": [],
        "unknowns": unknowns,
    }


# ---------------------------------------------------------------------------
# Public Entrypoints
# ---------------------------------------------------------------------------


def inspect_windows_dfir_bytes(data: bytes, *, name: str = "<memory>") -> dict[str, Any]:
    """Inspect Windows Registry Hive (`regf`), Event Log (`.evtx`), or Prefetch (`.pf`) bytes."""
    if len(data) < 12:
        raise ValueError(f"input too small ({len(data)} bytes) for Windows DFIR artifact")
    digest = sha256_bytes(data)

    if len(data) >= 8 and data[:8] == EVTX_MAGIC:
        return _parse_evtx(data, name=name, original_sha256=digest)
    if len(data) >= 32 and data[:4] == REGF_MAGIC:
        return _parse_registry_hive(data, name=name, original_sha256=digest)
    if data[:4] == PREFETCH_MAM_MAGIC or (data[:3] == b"MAM" and data[3] in (0x04, 0x84)):
        return _parse_prefetch(data, name=name, original_sha256=digest, original_size=len(data))
    if len(data) >= 84 and data[4:8] == PREFETCH_SCCA_MAGIC:
        return _parse_prefetch(data, name=name, original_sha256=digest, original_size=len(data))

    raise ValueError(f"not a recognized Windows DFIR binary artifact (regf / evtx / prefetch): {name}")


def inspect_windows_dfir(path: str | Path) -> dict[str, Any]:
    """Statically inspect a Windows Registry hive, `.evtx` Event Log, or `.pf` Prefetch file."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Windows DFIR artifact not found: {target}")
    size = target.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte static inspection cap: {size}")
    raw = target.read_bytes()
    result = inspect_windows_dfir_bytes(raw, name=target.name)
    result["path"] = str(target)
    return result


__all__ = [
    "EVTX_MAGIC",
    "PREFETCH_MAM_MAGIC",
    "PREFETCH_SCCA_MAGIC",
    "REGF_MAGIC",
    "decompress_xpress_huff",
    "inspect_windows_dfir",
    "inspect_windows_dfir_bytes",
]
