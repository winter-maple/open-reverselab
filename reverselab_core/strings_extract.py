"""Zero-dependency obfuscated string, stack-string, and embedded C2 config extractor (FLOSS-lite).

Recovers strings hidden from plain `strings` utilities using pure Python stdlib:
  - Static ASCII & UTF-16LE strings (signal-ranked)
  - x86 / x64 stack-constructed strings (`mov [rbp/rsp+disp], imm8/16/32`, `movabs + mov`, `push imm32`)
  - Single-byte XOR (`0x01..0xFF`), single-byte ADD (`1..255`), and bitwise ROL (`1..7`) crib-guided + UTF-16LE key recovery
  - Repeating multi-byte (rolling) XOR (`2..16` byte keys) via C-speed differential invariant crib search
  - Inline Base64 and Hex decoded strings
  - Embedded JSON / key=value C2 config parsing and IOC extraction (`reverselab-ioc-v1` compatible)

All scanners are strictly bounded in time and memory (no backtracking regexes, no unbounded copies).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from .ioc import (
    IOC_EXPORT_SCHEMA,
    _finalize_ioc_payload,
    _scan_text_sources,
)


def _infer_artifact_format_from_bytes(raw: bytes, filename: str = "") -> str:
    head = raw[:8]
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}:
        return "macho"
    if head.startswith(b"MDMP"):
        return "minidump"
    if head.startswith(b"\x00asm"):
        return "wasm"
    if head.startswith(b"dex\n"):
        return "dex"
    if head.startswith(b"PK\x03\x04"):
        ext = Path(filename).suffix.lower() if filename else ""
        if ext in {".apk", ".xapk"}:
            return "apk"
        if ext in {".jar", ".war", ".ear"}:
            return "java_jar"
        return "zip"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2"
    if filename and Path(filename).suffix.lower() in {".sc", ".shellcode"}:
        return "shellcode_raw"
    return "unknown"

_MAX_SCAN_BYTES = 16 * 1024 * 1024  # 16 MiB bounded scan window
_MAX_ROLLING_XOR_BYTES = 4 * 1024 * 1024  # 4 MiB bounded window for multi-byte rolling XOR
_MAX_STACK_SCAN_BYTES = 4 * 1024 * 1024  # 4 MiB bounded window for x86/x64 stack-string decoding
_MAX_EXPAND_BYTES = 2048
_MAX_CONFIGS = 32
_MAX_STATIC_COLLECT = 2000

_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09}
_MULTILINE_PRINTABLE_BYTES = _PRINTABLE_BYTES | {0x0A, 0x0D}

_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,4096}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,1024}(?![0-9A-Fa-f])")
_URL_CRED_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)([^/\s@]{1,128})@")
_AUTH_HDR_RE = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s\"';,]{6,256})")
_KV_CONFIG_RE = re.compile(
    r"(?:^|[;\r\n|&])[ \t]*([a-zA-Z][a-zA-Z0-9_.-]{1,24})[ \t]*=[ \t]*([^\r\n;|&]{2,256})"
)
_SENSITIVE_CONFIG_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "private_key",
        "client_secret",
        "bearer",
        "cookie",
        "session_token",
    }
)
_DOTTED_QUAD_ONLY_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_VERSION_CONTEXT_MARKERS: tuple[bytes, ...] = (
    b"FileVersion",
    b"ProductVersion",
    b"AssemblyVersion",
    b"StringFileInfo",
    "FileVersion".encode("utf-16le"),
    "ProductVersion".encode("utf-16le"),
    "AssemblyVersion".encode("utf-16le"),
    "StringFileInfo".encode("utf-16le"),
)

_HIGH_SIGNAL_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("url", ("http://", "https://", "wss://", "ws://", "ftp://")),
    ("registry", ("hkey_", "software\\", "currentversion\\", "\\run", "services\\")),
    ("filepath", ("c:\\", "\\appdata\\", "\\programdata\\", "\\windows\\", "\\temp\\", "/tmp/", "/etc/")),  # noqa: S108
    ("lolbin", ("powershell", "cmd.exe", "mshta", "rundll32", "regsvr32", "certutil", "wscript", "cscript", "schtasks")),
    (
        "winapi",
        (
            "virtualalloc",
            "virtualprotect",
            "createremotethread",
            "writeprocessmemory",
            "getprocaddress",
            "loadlibrary",
            "ntallocatevirtualmemory",
            "internetopen",
            "winhttpopen",
            "urldownloadtofile",
        ),
    ),
    ("mutex", ("global\\", "local\\", "mutex")),
    ("c2_config", ("user-agent", "authorization", "beacon", "c2_", "\"host\"", "\"url\"", "\"c2\"", "sleep", "implant")),
    ("crypto", ("begin public key", "begin rsa", "aes", "chacha20", "hmac", "sha256", "rc4")),
    ("flag", ("flag{", "ctf{")),
)

_CONFIG_KEY_HINTS = frozenset(
    {
        "c2",
        "c2_url",
        "c2_host",
        "url",
        "urls",
        "host",
        "hosts",
        "server",
        "servers",
        "domain",
        "domains",
        "endpoint",
        "endpoints",
        "port",
        "mutex",
        "sleep",
        "jitter",
        "interval",
        "beacon",
        "campaign",
        "user_agent",
        "user-agent",
        "ua",
        "uri",
        "path",
        "key",
        "rc4_key",
        "xor_key",
        "implant",
        "group",
        "tag",
    }
)

# Crib set for single-byte XOR / ADD / ROL decoding (both ASCII and UTF-16LE variants searched).
_SINGLE_BYTE_CRIBS: tuple[bytes, ...] = (
    b"https://",
    b"http://",
    b"wss://",
    b"HKEY_",
    b"SOFTWARE\\",
    b"Software\\",
    b"CurrentVersion",
    b"powershell",
    b"PowerShell",
    b"cmd.exe",
    b"VirtualAlloc",
    b"CreateRemoteThread",
    b"WriteProcessMemory",
    b"GetProcAddress",
    b"LoadLibrary",
    b"kernel32.dll",
    b"KERNEL32.DLL",
    b"ntdll.dll",
    b"wininet.dll",
    b"winhttp.dll",
    b"ws2_32.dll",
    b"Mozilla/5.0",
    b"User-Agent:",
    b"Authorization:",
    b"ProgramData",
    b"AppData",
    b"Global\\",
    b"Local\\",
    b"flag{",
    b'{"c2',
    b'{"url"',
    b'{"host"',
    b"BEGIN PUBLIC KEY",
)

# Longer cribs (len >= 7) used for C-speed differential rolling-key XOR detection (periods 2..16).
_ROLLING_XOR_CRIBS: tuple[bytes, ...] = (
    b"https://",
    b"http://",
    b"SOFTWARE\\Microsoft",
    b"CurrentVersion\\Run",
    b"Mozilla/5.0",
    b"powershell.exe",
    b"VirtualAlloc",
    b"CreateRemoteThread",
    b"WriteProcessMemory",
    b"GetProcAddress",
    b"Authorization:",
    b"User-Agent:",
    b'{"c2_url":',
    b'{"c2":',
    b'{"host":',
    b'{"url":',
    b"Global\\",
    b"BEGIN PUBLIC KEY",
)

# Precomputed translation tables (computed once on import, ~64 KiB total).
_XOR_TABLES: tuple[bytes, ...] = tuple(
    bytes(b ^ k for b in range(256)) for k in range(256)
)
_SUB_TABLES: tuple[bytes, ...] = tuple(
    bytes((b - k) & 0xFF for b in range(256)) for k in range(256)
)
_ROR_TABLES: tuple[bytes, ...] = tuple(
    bytes(((b >> s) | ((b << (8 - s)) & 0xFF)) & 0xFF for b in range(256))
    for s in range(8)
)
_ROL_TABLES: tuple[bytes, ...] = tuple(
    bytes((((b << s) & 0xFF) | (b >> (8 - s))) & 0xFF for b in range(256))
    for s in range(8)
)
_UTF16_SINGLE_BYTE_CRIBS: tuple[bytes, ...] = tuple(
    crib.decode("ascii").encode("utf-16le") for crib in _SINGLE_BYTE_CRIBS
)
_DIFF_XOR_CRIBS: tuple[tuple[bool, bytes, bytes], ...] = tuple(
    (is_wide, crib, bytes(crib[j] ^ crib[j + 1] for j in range(len(crib) - 1)))
    for is_wide, crib_list in ((False, _SINGLE_BYTE_CRIBS), (True, _UTF16_SINGLE_BYTE_CRIBS))
    for crib in crib_list
    if len(crib) >= 4
)
_DIFF_ADD_CRIBS: tuple[tuple[bool, bytes, bytes], ...] = tuple(
    (is_wide, crib, bytes((crib[j + 1] - crib[j]) & 0xFF for j in range(len(crib) - 1)))
    for is_wide, crib_list in ((False, _SINGLE_BYTE_CRIBS), (True, _UTF16_SINGLE_BYTE_CRIBS))
    for crib in crib_list
    if len(crib) >= 4
)
_SWAR_MASK_CACHE: dict[int, tuple[int, int]] = {}


def _swar_byte_masks(length: int) -> tuple[int, int]:
    """Return cached `(0x7F * length, 0x80 * length)` big-int masks for SWAR modular byte subtraction."""
    cached = _SWAR_MASK_CACHE.get(length)
    if cached is not None:
        return cached
    lo7 = int.from_bytes(b"\x7f" * length, "big")
    msb = int.from_bytes(b"\x80" * length, "big")
    if len(_SWAR_MASK_CACHE) < 8:
        _SWAR_MASK_CACHE[length] = (lo7, msb)
    return lo7, msb


def _diff_single_byte_scan(
    data: bytes,
    *,
    method: str,
    min_length: int,
    max_results: int,
) -> list[dict[str, Any]]:
    """Shift-invariant differential crib search across all 255 single-byte XOR or ADD keys in one pass."""
    if len(data) < 5:
        return []
    is_xor = method == "xor"
    cribs = _DIFF_XOR_CRIBS if is_xor else _DIFF_ADD_CRIBS
    decode_tables = _XOR_TABLES if is_xor else _SUB_TABLES

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    chunk_size = 512 * 1024
    overlap = 64

    for chunk_off in range(0, len(data), chunk_size - overlap):
        chunk = data[chunk_off : chunk_off + chunk_size]
        clen = len(chunk)
        if clen < 5:
            break
        n = clen - 1
        a = int.from_bytes(chunk[:-1], "big")
        b = int.from_bytes(chunk[1:], "big")
        if is_xor:
            diff_bytes = (a ^ b).to_bytes(n, "big")
        else:
            mask_lo7, mask_msb = _swar_byte_masks(n)
            s = ((b & mask_lo7) | mask_msb) - (a & mask_lo7)
            diff_bytes = (s ^ ((b ^ a ^ mask_msb) & mask_msb)).to_bytes(n, "big")

        for is_wide, crib, cdiff in cribs:
            search_start = 0
            hits = 0
            while hits < 16 and len(results) < max_results:
                rel_pos = diff_bytes.find(cdiff, search_start)
                if rel_pos < 0:
                    break
                search_start = rel_pos + 1
                key = (chunk[rel_pos] ^ crib[0]) if is_xor else ((chunk[rel_pos] - crib[0]) & 0xFF)
                if key == 0:
                    continue
                hits += 1
                abs_pos = chunk_off + rel_pos
                dec_tbl = decode_tables[key]
                if is_wide:
                    str_off, text = _expand_utf16le_around(data, abs_pos, len(crib), dec_tbl)
                else:
                    str_off, text = _expand_ascii_around(data, abs_pos, len(crib), dec_tbl)
                if not _is_plausible_text(text, max(min_length, 6)):
                    continue
                redacted = _redact_sensitive_text(text)
                dedup_key = (redacted, str_off)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                score, tags = _score_string(redacted)
                results.append(
                    {
                        "value": redacted,
                        "method": method,
                        "encoding": "utf-16le" if is_wide else "ascii",
                        "key": f"0x{key:02x}",
                        "offset": str_off,
                        "offset_hex": hex(str_off),
                        "score": score + 4,
                        "tags": tags,
                    }
                )
            if len(results) >= max_results:
                return results
    return results


def _strip_surrogates(text: str) -> str:
    return "".join(ch for ch in text if not (0xD800 <= ord(ch) <= 0xDFFF))


def _redact_sensitive_text(text: str) -> str:
    cleaned = _strip_surrogates(text)
    cleaned = _URL_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _AUTH_HDR_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


def _score_string(value: str) -> tuple[int, list[str]]:
    lower = value.lower()
    score = 0
    tags: list[str] = []
    for tag, markers in _HIGH_SIGNAL_MARKERS:
        if any(m in lower for m in markers):
            tags.append(tag)
            score += 4 if tag in {"url", "registry", "c2_config", "winapi", "lolbin", "flag"} else 3
    if len(value) >= 12:
        score += 1
    if "/" in value or "\\" in value or "." in value:
        score += 1
    # Penalize repetitive noise like "AAAAAAAA" or "00000000"
    if len(set(value)) <= 2:
        score = max(0, score - 5)
    return score, tags


def _is_plausible_text(text: str, min_length: int) -> bool:
    if len(text) < min_length:
        return False
    printable = sum(1 for ch in text if 0x20 <= ord(ch) <= 0x7E or ch in "\t\r\n")
    if printable / len(text) < 0.92:
        return False
    alnum = sum(1 for ch in text if ch.isalnum())
    if alnum < max(2, min_length // 2):
        return False
    if len(set(text.strip())) <= 2 and len(text.strip()) >= 6:
        return False
    return True


def _is_version_resource_context(data: bytes, offset: int, value: str) -> bool:
    """Return True when a standalone dotted quad sits right after a PE RT_VERSION label."""
    if not _DOTTED_QUAD_ONLY_RE.fullmatch(value.strip()):
        return False
    ctx = data[max(0, offset - 64) : offset]
    return any(marker in ctx for marker in _VERSION_CONTEXT_MARKERS)


def _extract_static_ascii(data: bytes, min_length: int, limit: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    n = len(data)
    i = 0
    while i < n and len(out) < limit:
        b = data[i]
        if b in _PRINTABLE_BYTES:
            start = i
            i += 1
            while i < n and data[i] in _PRINTABLE_BYTES and (i - start) < 1024:
                i += 1
            length = i - start
            if length >= min_length:
                val = data[start:i].decode("ascii", errors="ignore").strip()
                if len(val) >= min_length and _is_plausible_text(val, min_length):
                    score, tags = _score_string(val)
                    item: dict[str, Any] = {
                        "value": _redact_sensitive_text(val),
                        "method": "static_ascii",
                        "encoding": "ascii",
                        "offset": start,
                        "offset_hex": hex(start),
                        "score": score,
                        "tags": tags,
                    }
                    if _is_version_resource_context(data, start, val):
                        item["is_version_string"] = True
                    out.append(item)
        else:
            i += 1
    return out


def _extract_static_utf16le(data: bytes, min_length: int, limit: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    n = len(data)
    i = 0
    while i + 1 < n and len(out) < limit:
        if data[i] in _PRINTABLE_BYTES and data[i + 1] == 0:
            start = i
            chars: list[int] = []
            while i + 1 < n and data[i] in _PRINTABLE_BYTES and data[i + 1] == 0 and len(chars) < 512:
                chars.append(data[i])
                i += 2
            if len(chars) >= min_length:
                val = bytes(chars).decode("ascii", errors="ignore").strip()
                if len(val) >= min_length and _is_plausible_text(val, min_length):
                    score, tags = _score_string(val)
                    item: dict[str, Any] = {
                        "value": _redact_sensitive_text(val),
                        "method": "static_utf16le",
                        "encoding": "utf-16le",
                        "offset": start,
                        "offset_hex": hex(start),
                        "score": score,
                        "tags": tags,
                    }
                    if _is_version_resource_context(data, start, val):
                        item["is_version_string"] = True
                    out.append(item)
        else:
            i += 1
    return out


def _decode_stack_slot_runs(
    slots: dict[int, int],
    *,
    start_offset: int,
    arch_hint: str,
    min_length: int,
    inst_count: int,
) -> list[dict[str, Any]]:
    """Reassemble contiguous stack-offset -> byte writes into ASCII / UTF-16LE strings."""
    if not slots or inst_count < 2:
        return []
    offsets = sorted(slots)
    runs: list[tuple[int, bytes]] = []
    run_start = offsets[0]
    buf = bytearray([slots[run_start]])
    prev = run_start
    for off in offsets[1:]:
        if off == prev + 1:
            buf.append(slots[off])
        else:
            runs.append((run_start, bytes(buf)))
            run_start = off
            buf = bytearray([slots[off]])
        prev = off
    runs.append((run_start, bytes(buf)))

    found: list[dict[str, Any]] = []
    for stack_disp, raw in runs:
        # 1) Try UTF-16LE first when odd bytes are predominantly 0x00
        if len(raw) >= min_length * 2:
            even_printable = sum(1 for k in range(0, len(raw) - 1, 2) if raw[k] in _PRINTABLE_BYTES and raw[k + 1] == 0)
            if even_printable >= min_length and even_printable * 2 >= len(raw) - 2:
                # Truncate at UTF-16LE NUL terminator
                wchars: list[int] = []
                for k in range(0, len(raw) - 1, 2):
                    if raw[k] == 0 and raw[k + 1] == 0:
                        break
                    if raw[k] in _PRINTABLE_BYTES and raw[k + 1] == 0:
                        wchars.append(raw[k])
                    else:
                        break
                val = bytes(wchars).decode("ascii", errors="ignore").strip()
                if len(val) >= min_length and _is_plausible_text(val, min_length):
                    score, tags = _score_string(val)
                    found.append(
                        {
                            "value": _redact_sensitive_text(val),
                            "method": "stack",
                            "encoding": "utf-16le",
                            "offset": start_offset,
                            "offset_hex": hex(start_offset),
                            "stack_disp": stack_disp,
                            "arch": arch_hint,
                            "instruction_count": inst_count,
                            "score": score + 3,
                            "tags": tags,
                        }
                    )
                    continue

        # 2) ASCII string (truncate at trailing NULs)
        nul = raw.find(b"\x00")
        trimmed = raw[:nul] if nul >= 0 else raw
        if len(trimmed) < min_length:
            continue
        if all(b in _MULTILINE_PRINTABLE_BYTES for b in trimmed):
            val = trimmed.decode("ascii", errors="ignore").strip()
            if len(val) >= min_length and _is_plausible_text(val, min_length):
                score, tags = _score_string(val)
                # Require higher confidence for very short 4-5 char runs unless high-signal
                if len(val) >= max(min_length, 6) or score >= 3 or inst_count >= 4:
                    found.append(
                        {
                            "value": _redact_sensitive_text(val),
                            "method": "stack",
                            "encoding": "ascii",
                            "offset": start_offset,
                            "offset_hex": hex(start_offset),
                            "stack_disp": stack_disp,
                            "arch": arch_hint,
                            "instruction_count": inst_count,
                            "score": score + 3,
                            "tags": tags,
                        }
                    )
    return found


def _extract_stack_strings(data: bytes, min_length: int, max_results: int) -> list[dict[str, Any]]:
    """Decode x86/x64 immediate-to-stack and push-immediate string construction sequences."""
    view = data[:_MAX_STACK_SCAN_BYTES]
    n = len(view)
    results: list[dict[str, Any]] = []
    seen_values: set[tuple[str, int]] = set()

    # Track per-frame stack slots: key=(base_reg) -> {disp: byte}
    active_base = ""
    active_slots: dict[int, int] = {}
    active_start = 0
    active_insts = 0
    last_inst_end = 0
    # Track recent `movabs reg64, imm64` -> {reg_id: (imm_bytes, end_offset)}
    recent_movabs: dict[int, tuple[bytes, int]] = {}
    # Track contiguous `push imm32` sequences
    push_chunks: list[bytes] = []
    push_start = 0
    push_last_end = 0

    def _flush_slots() -> None:
        nonlocal active_base, active_slots, active_start, active_insts
        if active_slots:
            for item in _decode_stack_slot_runs(
                active_slots,
                start_offset=active_start,
                arch_hint=active_base or "x86/x64",
                min_length=min_length,
                inst_count=active_insts,
            ):
                key = (item["value"], item["offset"])
                if key not in seen_values:
                    seen_values.add(key)
                    results.append(item)
        active_base = ""
        active_slots = {}
        active_start = 0
        active_insts = 0

    def _flush_pushes() -> None:
        nonlocal push_chunks, push_start, push_last_end
        if len(push_chunks) >= 2:
            # Avoid false positives where ASCII text happens to contain lowercase 'h' (0x68)
            ctx_lo = max(0, push_start - 2)
            ctx_hi = min(n, push_last_end + 2)
            ctx_slice = view[ctx_lo:ctx_hi]
            looks_like_plain_ascii = all(b in _PRINTABLE_BYTES for b in ctx_slice)
            has_nul_term = 0 in push_chunks[0]
            if not looks_like_plain_ascii and (len(push_chunks) >= 3 or has_nul_term):
                # Stack grows downward: last pushed dword sits at lowest address
                raw = b"".join(reversed(push_chunks))
                nul = raw.find(b"\x00")
                trimmed = raw[:nul] if nul >= 0 else raw
                if len(trimmed) >= min_length and all(b in _MULTILINE_PRINTABLE_BYTES for b in trimmed):
                    val = trimmed.decode("ascii", errors="ignore").strip()
                    if len(val) >= max(min_length, 6) and _is_plausible_text(val, min_length):
                        score, tags = _score_string(val)
                        key = (val, push_start)
                        if key not in seen_values:
                            seen_values.add(key)
                            results.append(
                                {
                                    "value": _redact_sensitive_text(val),
                                    "method": "stack",
                                    "encoding": "ascii",
                                    "offset": push_start,
                                    "offset_hex": hex(push_start),
                                    "arch": "x86_push",
                                    "instruction_count": len(push_chunks),
                                    "score": score + 3,
                                    "tags": tags,
                                }
                            )
        push_chunks = []
        push_start = 0
        push_last_end = 0

    def _record_slot_write(base: str, disp: int, payload: bytes, inst_off: int, inst_end: int) -> None:
        nonlocal active_base, active_slots, active_start, active_insts, last_inst_end
        if active_slots and (base != active_base or inst_off - last_inst_end > 20):
            _flush_slots()
        if not active_slots:
            active_base = base
            active_start = inst_off
        for idx, byte_val in enumerate(payload):
            active_slots[disp + idx] = byte_val
        active_insts += 1
        last_inst_end = inst_end

    i = 0
    while i < n and len(results) < max_results:
        b0 = view[i]

        # 1) `mov byte ptr [rbp/ebp + disp], imm8` / `[rsp/esp + disp], imm8`
        if b0 == 0xC6 and i + 3 < n:
            b1 = view[i + 1]
            if b1 == 0x45:  # [rbp + disp8], imm8
                disp = struct.unpack_from("<b", view, i + 2)[0]
                imm = view[i + 3 : i + 4]
                if imm[0] in _MULTILINE_PRINTABLE_BYTES or imm[0] == 0:
                    _record_slot_write("rbp", disp, imm, i, i + 4)
                    i += 4
                    continue
            elif b1 == 0x44 and i + 4 < n and view[i + 2] == 0x24:  # [rsp + disp8], imm8
                disp = struct.unpack_from("<b", view, i + 3)[0]
                imm = view[i + 4 : i + 5]
                if imm[0] in _MULTILINE_PRINTABLE_BYTES or imm[0] == 0:
                    _record_slot_write("rsp", disp, imm, i, i + 5)
                    i += 5
                    continue
            elif b1 == 0x85 and i + 6 < n:  # [rbp + disp32], imm8
                disp = struct.unpack_from("<i", view, i + 2)[0]
                imm = view[i + 6 : i + 7]
                if -65536 <= disp <= 65536 and (imm[0] in _MULTILINE_PRINTABLE_BYTES or imm[0] == 0):
                    _record_slot_write("rbp", disp, imm, i, i + 7)
                    i += 7
                    continue
            elif b1 == 0x84 and i + 7 < n and view[i + 2] == 0x24:  # [rsp + disp32], imm8
                disp = struct.unpack_from("<i", view, i + 3)[0]
                imm = view[i + 7 : i + 8]
                if -65536 <= disp <= 65536 and (imm[0] in _MULTILINE_PRINTABLE_BYTES or imm[0] == 0):
                    _record_slot_write("rsp", disp, imm, i, i + 8)
                    i += 8
                    continue

        # 2) `mov word ptr [rbp/rsp + disp], imm16` (0x66 0xC7 ...) — common for UTF-16LE stack strings
        if b0 == 0x66 and i + 5 < n and view[i + 1] == 0xC7:
            b2 = view[i + 2]
            if b2 == 0x45:  # [rbp + disp8], imm16
                disp = struct.unpack_from("<b", view, i + 3)[0]
                imm = view[i + 4 : i + 6]
                if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rbp", disp, imm, i, i + 6)
                    i += 6
                    continue
            elif b2 == 0x44 and i + 6 < n and view[i + 3] == 0x24:  # [rsp + disp8], imm16
                disp = struct.unpack_from("<b", view, i + 4)[0]
                imm = view[i + 5 : i + 7]
                if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rsp", disp, imm, i, i + 7)
                    i += 7
                    continue
            elif b2 == 0x85 and i + 8 < n:  # [rbp + disp32], imm16
                disp = struct.unpack_from("<i", view, i + 3)[0]
                imm = view[i + 7 : i + 9]
                if -65536 <= disp <= 65536 and all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rbp", disp, imm, i, i + 9)
                    i += 9
                    continue
            elif b2 == 0x84 and i + 9 < n and view[i + 3] == 0x24:  # [rsp + disp32], imm16
                disp = struct.unpack_from("<i", view, i + 4)[0]
                imm = view[i + 8 : i + 10]
                if -65536 <= disp <= 65536 and all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rsp", disp, imm, i, i + 10)
                    i += 10
                    continue

        # 3) `mov dword ptr [rbp/rsp + disp], imm32` (0xC7 ...)
        if b0 == 0xC7 and i + 6 < n:
            b1 = view[i + 1]
            if b1 == 0x45:  # [rbp + disp8], imm32
                disp = struct.unpack_from("<b", view, i + 2)[0]
                imm = view[i + 3 : i + 7]
                if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rbp", disp, imm, i, i + 7)
                    i += 7
                    continue
            elif b1 == 0x44 and i + 7 < n and view[i + 2] == 0x24:  # [rsp + disp8], imm32
                disp = struct.unpack_from("<b", view, i + 3)[0]
                imm = view[i + 4 : i + 8]
                if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rsp", disp, imm, i, i + 8)
                    i += 8
                    continue
            elif b1 == 0x85 and i + 9 < n:  # [rbp + disp32], imm32
                disp = struct.unpack_from("<i", view, i + 2)[0]
                imm = view[i + 6 : i + 10]
                if -65536 <= disp <= 65536 and all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rbp", disp, imm, i, i + 10)
                    i += 10
                    continue
            elif b1 == 0x84 and i + 10 < n and view[i + 2] == 0x24:  # [rsp + disp32], imm32
                disp = struct.unpack_from("<i", view, i + 3)[0]
                imm = view[i + 7 : i + 11]
                if -65536 <= disp <= 65536 and all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                    _record_slot_write("rsp", disp, imm, i, i + 11)
                    i += 11
                    continue

        # 4) x64 `movabs reg64, imm64` (48 B8..BF / 49 B8..BF) + `mov [rbp/rsp + disp], reg64` (48/4C 89 ...)
        if b0 in (0x48, 0x49) and i + 9 < n and 0xB8 <= view[i + 1] <= 0xBF:
            imm = view[i + 2 : i + 10]
            if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm):
                reg_id = (view[i + 1] - 0xB8) + (8 if b0 == 0x49 else 0)
                recent_movabs[reg_id] = (imm, i + 10)
                i += 10
                continue
        if b0 in (0x48, 0x4C) and i + 3 < n and view[i + 1] == 0x89:
            modrm = view[i + 2]
            mod = (modrm >> 6) & 0x3
            reg_id = ((modrm >> 3) & 0x7) + (8 if b0 == 0x4C else 0)
            rm = modrm & 0x7
            cached = recent_movabs.get(reg_id)
            if cached is not None and i - cached[1] <= 16:
                imm_bytes = cached[0]
                if mod == 1 and rm == 5 and i + 3 < n:  # [rbp + disp8]
                    disp = struct.unpack_from("<b", view, i + 3)[0]
                    _record_slot_write("rbp64", disp, imm_bytes, i, i + 4)
                    recent_movabs.pop(reg_id, None)
                    i += 4
                    continue
                if mod == 1 and rm == 4 and i + 4 < n and view[i + 3] == 0x24:  # [rsp + disp8]
                    disp = struct.unpack_from("<b", view, i + 4)[0]
                    _record_slot_write("rsp64", disp, imm_bytes, i, i + 5)
                    recent_movabs.pop(reg_id, None)
                    i += 5
                    continue
                if mod == 2 and rm == 5 and i + 6 < n:  # [rbp + disp32]
                    disp = struct.unpack_from("<i", view, i + 3)[0]
                    if -65536 <= disp <= 65536:
                        _record_slot_write("rbp64", disp, imm_bytes, i, i + 7)
                        recent_movabs.pop(reg_id, None)
                        i += 7
                        continue
                if mod == 2 and rm == 4 and i + 7 < n and view[i + 3] == 0x24:  # [rsp + disp32]
                    disp = struct.unpack_from("<i", view, i + 4)[0]
                    if -65536 <= disp <= 65536:
                        _record_slot_write("rsp64", disp, imm_bytes, i, i + 8)
                        recent_movabs.pop(reg_id, None)
                        i += 8
                        continue

        # 5) Contiguous `push imm32` (68 <imm32>)
        if b0 == 0x68 and i + 4 < n:
            imm = view[i + 1 : i + 5]
            if all(c in _MULTILINE_PRINTABLE_BYTES or c == 0 for c in imm) and any(c in _PRINTABLE_BYTES for c in imm):
                if push_chunks and i - push_last_end > 2:
                    _flush_pushes()
                if not push_chunks:
                    push_start = i
                push_chunks.append(imm)
                push_last_end = i + 5
                i += 5
                continue

        if push_chunks and i - push_last_end > 2:
            _flush_pushes()
        i += 1

    _flush_slots()
    _flush_pushes()
    return results


def _expand_ascii_around(
    data: bytes,
    pos: int,
    crib_len: int,
    decode_table: bytes,
) -> tuple[int, str]:
    """Locally decode around `pos` using `decode_table` and expand contiguous printable ASCII.

    Stops before raw zero-padding runs (`>= 3` consecutive `0x00` bytes) so un-encoded
    `.rdata`/`.data` NUL padding never bleeds repeated decoded characters onto the string.
    """
    win_start = max(0, pos - _MAX_EXPAND_BYTES)
    win_end = min(len(data), pos + crib_len + _MAX_EXPAND_BYTES)
    raw_win = data[win_start:win_end]
    decoded = raw_win.translate(decode_table)
    rel = pos - win_start
    left = rel
    while left > 0 and decoded[left - 1] in _MULTILINE_PRINTABLE_BYTES:
        if left >= 3 and raw_win[left - 3 : left] == b"\x00\x00\x00":
            break
        left -= 1
    right = rel + crib_len
    dlen = len(decoded)
    while right < dlen and decoded[right] in _MULTILINE_PRINTABLE_BYTES:
        if right + 3 <= dlen and raw_win[right : right + 3] == b"\x00\x00\x00":
            break
        right += 1
    # Trim leading/trailing raw NUL bytes that happened to decode to a printable char
    while left < rel and raw_win[left] == 0:
        left += 1
    while right > rel + crib_len and raw_win[right - 1] == 0:
        right -= 1
    text = decoded[left:right].decode("ascii", errors="ignore").strip()
    return win_start + left, text


def _expand_utf16le_around(
    data: bytes,
    pos: int,
    crib_len: int,
    decode_table: bytes,
) -> tuple[int, str]:
    """Locally decode around `pos` using `decode_table` and expand contiguous UTF-16LE."""
    win_start = max(0, pos - _MAX_EXPAND_BYTES)
    # Keep parity aligned with `pos`
    if (pos - win_start) % 2 != 0:
        win_start += 1
    win_end = min(len(data), pos + crib_len + _MAX_EXPAND_BYTES)
    decoded = data[win_start:win_end].translate(decode_table)
    rel = pos - win_start
    left = rel
    while left >= 2 and decoded[left - 2] in _MULTILINE_PRINTABLE_BYTES and decoded[left - 1] == 0:
        left -= 2
    right = rel + crib_len
    dlen = len(decoded)
    while right + 1 < dlen and decoded[right] in _MULTILINE_PRINTABLE_BYTES and decoded[right + 1] == 0:
        right += 2
    chars = bytes(decoded[k] for k in range(left, right, 2))
    text = chars.decode("ascii", errors="ignore").strip()
    return win_start + left, text


def _crib_single_byte_scan(
    data: bytes,
    *,
    method: str,
    keys: range,
    encode_tables: tuple[bytes, ...],
    decode_tables: tuple[bytes, ...],
    min_length: int,
    max_results: int,
) -> list[dict[str, Any]]:
    """C-speed `bytes.find` crib search across single-byte transforms (XOR / ADD / ROL)."""
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    utf16_cribs = tuple(crib.decode("ascii").encode("utf-16le") for crib in _SINGLE_BYTE_CRIBS)

    for key in keys:
        enc_tbl = encode_tables[key]
        dec_tbl = decode_tables[key]
        key_label = f"0x{key:02x}" if method in {"xor", "add"} else str(key)

        for is_wide, crib_list in ((False, _SINGLE_BYTE_CRIBS), (True, utf16_cribs)):
            for crib in crib_list:
                needle = crib.translate(enc_tbl)
                start = 0
                hits_for_crib = 0
                while hits_for_crib < 8 and len(results) < max_results:
                    pos = data.find(needle, start)
                    if pos < 0:
                        break
                    start = pos + max(1, len(needle))
                    hits_for_crib += 1

                    # Reject if crib is already plaintext at this position (redundant trivial match)
                    if data[pos : pos + len(crib)] == crib:
                        continue

                    if is_wide:
                        str_off, text = _expand_utf16le_around(data, pos, len(needle), dec_tbl)
                    else:
                        str_off, text = _expand_ascii_around(data, pos, len(needle), dec_tbl)

                    if not _is_plausible_text(text, max(min_length, 6)):
                        continue
                    redacted = _redact_sensitive_text(text)
                    dedup_key = (redacted, str_off)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    score, tags = _score_string(redacted)
                    results.append(
                        {
                            "value": redacted,
                            "method": method,
                            "encoding": "utf-16le" if is_wide else "ascii",
                            "key": key_label,
                            "offset": str_off,
                            "offset_hex": hex(str_off),
                            "score": score + 4,
                            "tags": tags,
                        }
                    )
            if len(results) >= max_results:
                return results
    return results


def _utf16le_freq_xor_scan(data: bytes, min_length: int, max_results: int) -> list[dict[str, Any]]:
    """Recover non-crib UTF-16LE single-byte XOR strings by probing top frequent non-zero bytes."""
    if len(data) < min_length * 2:
        return []
    # Sample up to 256 KiB evenly to identify dominant XOR-encoded NUL bytes
    step = max(1, len(data) // (256 * 1024))
    counts = Counter(data[::step])
    counts.pop(0, None)
    top_keys = [k for k, cnt in counts.most_common(6) if cnt >= max(min_length, 8)]

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    scan_len = min(len(data), 2 * 1024 * 1024)
    view = data[:scan_len]

    for key in top_keys:
        # Require at least 8 wide chars to keep false positives near zero
        min_wide = max(min_length, 8)
        i = 0
        n = len(view)
        while i + min_wide * 2 <= n and len(results) < max_results:
            # Fast check: odd byte == key (decodes to 0x00), even byte != key
            if view[i + 1] == key and (view[i] ^ key) in _PRINTABLE_BYTES:
                start = i
                chars: list[int] = []
                while i + 1 < n and view[i + 1] == key and len(chars) < 512:
                    ch = view[i] ^ key
                    if ch in _PRINTABLE_BYTES:
                        chars.append(ch)
                        i += 2
                    else:
                        break
                if len(chars) >= min_wide:
                    val = bytes(chars).decode("ascii", errors="ignore").strip()
                    if len(val) >= min_wide and _is_plausible_text(val, min_wide):
                        score, tags = _score_string(val)
                        # Require either high-signal tag or strong word-like structure
                        if score >= 3 or (len(val) >= 10 and sum(c.isalpha() for c in val) >= len(val) * 0.6):
                            redacted = _redact_sensitive_text(val)
                            dkey = (redacted, start)
                            if dkey not in seen:
                                seen.add(dkey)
                                results.append(
                                    {
                                        "value": redacted,
                                        "method": "xor",
                                        "encoding": "utf-16le",
                                        "key": f"0x{key:02x}",
                                        "offset": start,
                                        "offset_hex": hex(start),
                                        "score": score + 3,
                                        "tags": tags,
                                    }
                                )
            else:
                i += 1
    return results


def _rolling_xor_crib_scan(data: bytes, min_length: int, max_results: int) -> list[dict[str, Any]]:
    """Detect repeating multi-byte (2..16B) XOR strings via C-speed differential invariant search."""
    view = data[:_MAX_ROLLING_XOR_BYTES]
    if len(view) < 12:
        return []

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    chunk_size = 512 * 1024
    overlap = 64

    # Precompute differential patterns for each (period, crib) with len(crib) >= period + 3
    patterns_by_period: dict[int, list[tuple[bytes, bytes]]] = {}
    for period in range(2, 17):
        pats: list[tuple[bytes, bytes]] = []
        for crib in _ROLLING_XOR_CRIBS:
            if len(crib) >= period + 3:
                cdiff = bytes(crib[j] ^ crib[j + period] for j in range(len(crib) - period))
                pats.append((crib, cdiff))
        if pats:
            patterns_by_period[period] = pats

    for chunk_off in range(0, len(view), chunk_size - overlap):
        chunk = view[chunk_off : chunk_off + chunk_size]
        clen = len(chunk)
        if clen < 12:
            break
        for period, pats in patterns_by_period.items():
            if clen <= period + 3:
                continue
            a = int.from_bytes(chunk[:-period], "big")
            b = int.from_bytes(chunk[period:], "big")
            diff_bytes = (a ^ b).to_bytes(clen - period, "big")

            for crib, cdiff in pats:
                search_start = 0
                hits = 0
                while hits < 8 and len(results) < max_results:
                    rel_pos = diff_bytes.find(cdiff, search_start)
                    if rel_pos < 0:
                        break
                    search_start = rel_pos + 1
                    hits += 1

                    # Recover period-byte key at rel_pos
                    raw_key = bytes(chunk[rel_pos + j] ^ crib[j] for j in range(period))
                    # Reject all-zero or single-byte repeated keys (handled by plaintext / single-byte XOR)
                    if len(set(raw_key)) <= 1:
                        continue
                    # Reject non-minimal period (e.g. "ABAB" reported as period 4 when period 2 already matches)
                    if any(
                        period % sub == 0 and raw_key == raw_key[:sub] * (period // sub)
                        for sub in range(1, period)
                    ):
                        continue

                    abs_pos = chunk_off + rel_pos
                    # Expand backward and forward using repeating raw_key aligned at abs_pos
                    win_start = max(0, abs_pos - _MAX_EXPAND_BYTES)
                    win_end = min(len(view), abs_pos + len(crib) + _MAX_EXPAND_BYTES)
                    left = abs_pos
                    while left > win_start:
                        if left >= 4 and view[left - 4 : left] == b"\x00\x00\x00\x00":
                            break
                        prev_b = view[left - 1] ^ raw_key[(left - 1 - abs_pos) % period]
                        if prev_b in _MULTILINE_PRINTABLE_BYTES:
                            left -= 1
                        else:
                            break
                    right = abs_pos + len(crib)
                    while right < win_end:
                        if right + 4 <= win_end and view[right : right + 4] == b"\x00\x00\x00\x00":
                            break
                        next_b = view[right] ^ raw_key[(right - abs_pos) % period]
                        if next_b in _MULTILINE_PRINTABLE_BYTES:
                            right += 1
                        else:
                            break
                    while left < abs_pos and view[left] == 0:
                        left += 1
                    while right > abs_pos + len(crib) and view[right - 1] == 0:
                        right -= 1

                    decoded_bytes = bytes(
                        view[k] ^ raw_key[(k - abs_pos) % period] for k in range(left, right)
                    )
                    text = decoded_bytes.decode("ascii", errors="ignore").strip()
                    if not _is_plausible_text(text, max(min_length, 8)):
                        continue
                    # Re-align key to `left` so `xor_key_hex` decrypts from offset `left`
                    shift = (left - abs_pos) % period
                    aligned_key = raw_key[shift:] + raw_key[:shift]
                    redacted = _redact_sensitive_text(text)
                    dkey = (redacted, left)
                    if dkey in seen:
                        continue
                    seen.add(dkey)
                    score, tags = _score_string(redacted)
                    key_ascii = (
                        aligned_key.decode("ascii")
                        if all(0x20 <= kb <= 0x7E for kb in aligned_key)
                        else ""
                    )
                    entry: dict[str, Any] = {
                        "value": redacted,
                        "method": "xor_rolling",
                        "encoding": "ascii",
                        "key": aligned_key.hex(),
                        "key_length": period,
                        "offset": left,
                        "offset_hex": hex(left),
                        "score": score + 5,
                        "tags": tags,
                    }
                    if key_ascii:
                        entry["key_ascii"] = key_ascii
                    results.append(entry)
        if len(results) >= max_results:
            break
    return results


def _extract_inline_encoded(
    static_items: list[dict[str, Any]],
    min_length: int,
    max_results: int,
) -> list[dict[str, Any]]:
    """Decode embedded Base64 and Hex blobs found inside static strings."""
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for item in static_items:
        if len(results) >= max_results:
            break
        raw_text = str(item.get("value") or "")
        base_off = int(item.get("offset") or 0)

        # 1) Base64 tokens
        for m in _B64_TOKEN_RE.finditer(raw_text):
            if len(results) >= max_results:
                break
            token = m.group(0)
            # Skip pure hex strings or plain words (no digits/mixed case/padding/symbols)
            if token.isalpha() and (token.islower() or token.isupper()):
                continue
            if len(token) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in token):
                continue
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                if "-" in padded or "_" in padded:
                    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
                else:
                    decoded = base64.b64decode(padded.encode("ascii"), validate=True)
            except Exception:
                continue
            if len(decoded) < max(min_length, 6):
                continue
            # Check UTF-16LE or UTF-8/ASCII
            text = ""
            enc = "ascii"
            if len(decoded) >= 12 and len(decoded) % 2 == 0:
                zero_odd = sum(1 for k in range(1, len(decoded), 2) if decoded[k] == 0)
                if zero_odd >= (len(decoded) // 2) * 0.85:
                    try:
                        cand = decoded.decode("utf-16le").rstrip("\x00").strip()
                        if _is_plausible_text(cand, max(min_length, 6)):
                            text = cand
                            enc = "utf-16le"
                    except UnicodeDecodeError:
                        pass
            if not text:
                try:
                    cand = decoded.decode("utf-8").rstrip("\x00").strip()
                except UnicodeDecodeError:
                    continue
                if _is_plausible_text(cand, max(min_length, 6)):
                    text = cand
                    enc = "utf-8"
            if not text:
                continue
            score, tags = _score_string(text)
            # Require signal OR clean multi-token / JSON / URL / path text to suppress random b64 hits
            if score < 2 and not (text.startswith("{") and text.endswith("}")) and " " not in text:
                continue
            redacted = _redact_sensitive_text(text)
            dkey = ("base64", redacted)
            if dkey in seen:
                continue
            seen.add(dkey)
            results.append(
                {
                    "value": redacted,
                    "method": "base64",
                    "encoding": enc,
                    "offset": base_off + m.start(),
                    "offset_hex": hex(base_off + m.start()),
                    "source_preview": "[REDACTED]" if redacted != text else token[:48],
                    "score": score + 3,
                    "tags": tags,
                }
            )

        # 2) Hex tokens
        for m in _HEX_TOKEN_RE.finditer(raw_text):
            if len(results) >= max_results:
                break
            token = m.group(0)
            try:
                decoded = bytes.fromhex(token)
            except ValueError:
                continue
            if len(decoded) < max(min_length, 6):
                continue
            if not all(b in _MULTILINE_PRINTABLE_BYTES for b in decoded):
                continue
            text = decoded.decode("ascii", errors="ignore").strip()
            if not _is_plausible_text(text, max(min_length, 6)):
                continue
            score, tags = _score_string(text)
            if score < 2 and not (text.startswith("{") and text.endswith("}")):
                continue
            redacted = _redact_sensitive_text(text)
            dkey = ("hex", redacted)
            if dkey in seen:
                continue
            seen.add(dkey)
            results.append(
                {
                    "value": redacted,
                    "method": "hex",
                    "encoding": "ascii",
                    "offset": base_off + m.start(),
                    "offset_hex": hex(base_off + m.start()),
                    "source_preview": "[REDACTED]" if redacted != text else token[:48],
                    "score": score + 3,
                    "tags": tags,
                }
            )

    return results


def _sanitize_config_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _redact_sensitive_text(obj)
    if isinstance(obj, list):
        return [_sanitize_config_obj(x) for x in obj[:32]]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in list(obj.items())[:32]:
            k_str = str(k)
            if k_str.strip().lower() in _SENSITIVE_CONFIG_KEYS and isinstance(v, str) and v.strip():
                out[k_str] = "[REDACTED]"
            else:
                out[k_str] = _sanitize_config_obj(v)
        return out
    return obj


def _extract_embedded_configs(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse structured JSON or key=value C2/malware configs from recovered strings."""
    configs: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    for item in items:
        if len(configs) >= _MAX_CONFIGS:
            break
        text = str(item.get("value") or "").strip()
        if not text:
            continue

        # 1) Embedded JSON object
        brace_start = text.find("{")
        brace_end = text.rfind("}")
        if 0 <= brace_start < brace_end and (brace_end - brace_start) <= 8192:
            snippet = text[brace_start : brace_end + 1]
            try:
                parsed = json.loads(snippet)
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if isinstance(parsed, dict) and parsed:
                lower_keys = {str(k).lower() for k in parsed}
                if lower_keys & _CONFIG_KEY_HINTS:
                    sanitized = _sanitize_config_obj(parsed)
                    fp = hashlib.sha256(
                        json.dumps(sanitized, sort_keys=True, ensure_ascii=False).encode("utf-8", errors="replace")
                    ).hexdigest()[:16]
                    if fp not in seen_fps:
                        seen_fps.add(fp)
                        configs.append(
                            {
                                "format": "json",
                                "method": item.get("method", ""),
                                "key": item.get("key", ""),
                                "offset_hex": item.get("offset_hex", ""),
                                "fields": sanitized,
                            }
                        )
                    continue

        # 2) Delimited key=value config (>= 2 pairs with at least one config hint key)
        pairs = _KV_CONFIG_RE.findall(text[:8192])
        if len(pairs) >= 2:
            kv_dict = _sanitize_config_obj({k.strip(): v.strip() for k, v in pairs[:24]})
            if {k.lower() for k in kv_dict} & _CONFIG_KEY_HINTS:
                fp = hashlib.sha256(
                    json.dumps(kv_dict, sort_keys=True, ensure_ascii=False).encode("utf-8", errors="replace")
                ).hexdigest()[:16]
                if fp not in seen_fps:
                    seen_fps.add(fp)
                    configs.append(
                        {
                            "format": "kv",
                            "method": item.get("method", ""),
                            "key": item.get("key", ""),
                            "offset_hex": item.get("offset_hex", ""),
                            "fields": kv_dict,
                        }
                    )
    return configs


def _extract_iocs_from_items(items: list[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    text_sources: list[dict[str, str]] = []
    for item in items:
        if item.get("is_version_string"):
            continue
        val = str(item.get("value") or "").strip()
        if not val:
            continue
        method = str(item.get("method") or "string")
        off_hex = str(item.get("offset_hex") or "0x0")
        key = str(item.get("key") or "")
        sref = f"{method}({key})@{off_hex}" if key else f"{method}@{off_hex}"
        stype = "static_string" if method.startswith("static_") else "obfuscated_string"
        text_sources.append({"text": val, "source_type": stype, "source_ref": sref})

    found = _scan_text_sources(text_sources)
    categories: dict[str, list[dict[str, Any]]] = {
        cat: [
            {"value": entry["value"], "sources": entry["sources"]}
            for entry in sorted(values.values(), key=lambda it: str(it["value"]).lower())
        ]
        for cat, values in sorted(found.items())
    }
    counts = {cat: len(vals) for cat, vals in categories.items()}
    counts["total_iocs"] = sum(counts.values())
    return categories, counts


def build_ioc_payload_from_strings_result(
    strings_result: dict[str, Any],
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Build a versioned `reverselab-ioc-v1` payload directly from an obfuscated-strings result."""
    if not isinstance(strings_result, dict):
        raise ValueError("strings_result must be a dict")
    items = [
        it
        for it in (
            *(strings_result.get("obfuscated_strings") or []),
            *(strings_result.get("stack_strings") or []),
            *(strings_result.get("encoded_strings") or []),
            *(strings_result.get("static_strings") or []),
        )
        if isinstance(it, dict)
    ]
    text_sources: list[dict[str, str]] = []
    for item in items:
        if item.get("is_version_string"):
            continue
        val = str(item.get("value") or "").strip()
        if not val:
            continue
        method = str(item.get("method") or "string")
        off_hex = str(item.get("offset_hex") or "0x0")
        key = str(item.get("key") or "")
        sref = f"{method}({key})@{off_hex}" if key else f"{method}@{off_hex}"
        stype = "static_string" if method.startswith("static_") else "obfuscated_string"
        text_sources.append({"text": val, "source_type": stype, "source_ref": sref})

    found = _scan_text_sources(text_sources)
    behavior_tags: set[str] = set()
    if found.get("urls") or found.get("domains") or found.get("ipv4s"):
        behavior_tags.add("network")
    if found.get("registry_paths"):
        behavior_tags.add("persistence")
    for item in items:
        for tag in item.get("tags") or []:
            if tag == "c2_config":
                behavior_tags.add("network")
            elif tag == "winapi":
                behavior_tags.add("injection")
            elif tag == "crypto":
                behavior_tags.add("crypto")
            elif tag == "lolbin":
                behavior_tags.add("execution")

    sname = sample_name.strip() or str(strings_result.get("filename") or "sample")
    return _finalize_ioc_payload(
        sample_name=sname,
        program_sha256=str(strings_result.get("sha256") or ""),
        source_schema="reverselab-obfuscated-strings-v1",
        artifact_format=str(strings_result.get("artifact_format") or "unknown"),
        found=found,
        import_entries=[],
        behavior_tags=sorted(behavior_tags),
        text_source_count=len(text_sources),
        extra_fields={
            "source_evidence_id": str(strings_result.get("evidence_id") or ""),
            "recovered_config_count": len(strings_result.get("recovered_configs") or []),
        },
    )


def extract_obfuscated_strings_bytes(
    data: bytes | bytearray | memoryview,
    *,
    filename: str = "",
    min_length: int = 4,
    max_strings: int = 200,
    enable_xor: bool = True,
    enable_add: bool = True,
    enable_rol: bool = True,
    enable_stack: bool = True,
    enable_encoded: bool = True,
) -> dict[str, Any]:
    """Extract static, stack-constructed, XOR/ADD/ROL, Base64/Hex strings and C2 configs."""
    if isinstance(min_length, bool) or isinstance(max_strings, bool):
        raise ValueError("min_length and max_strings must be integers")
    for flag_name, flag_val in (
        ("enable_xor", enable_xor),
        ("enable_add", enable_add),
        ("enable_rol", enable_rol),
        ("enable_stack", enable_stack),
        ("enable_encoded", enable_encoded),
    ):
        if not isinstance(flag_val, bool):
            raise ValueError(f"{flag_name} must be a boolean")

    min_len = max(4, min(64, int(min_length)))
    limit = max(1, min(1000, int(max_strings)))
    raw_bytes = bytes(data) if not isinstance(data, bytes) else data
    total_size = len(raw_bytes)
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    artifact_format = _infer_artifact_format_from_bytes(raw_bytes, filename)

    unknowns: list[dict[str, str]] = []
    if total_size > _MAX_SCAN_BYTES:
        scan_bytes = raw_bytes[:_MAX_SCAN_BYTES]
        unknowns.append(
            {
                "scope": "scan_window_truncated",
                "detail": (
                    f"Input size {total_size} bytes exceeds {_MAX_SCAN_BYTES} byte scan cap; "
                    "only the leading window was scanned for obfuscated strings"
                ),
            }
        )
    else:
        scan_bytes = raw_bytes

    # 1) Static ASCII & UTF-16LE
    static_ascii = _extract_static_ascii(scan_bytes, min_len, _MAX_STATIC_COLLECT)
    static_wide = _extract_static_utf16le(scan_bytes, min_len, _MAX_STATIC_COLLECT // 2)
    static_all = static_ascii + static_wide
    # Deduplicate static strings preserving highest score & earliest offset
    static_dedup: dict[str, dict[str, Any]] = {}
    for it in static_all:
        val = str(it["value"])
        prev = static_dedup.get(val)
        if prev is None or int(it["score"]) > int(prev["score"]):
            static_dedup[val] = it
    static_ranked = sorted(
        static_dedup.values(),
        key=lambda it: (-int(it["score"]), int(it["offset"]), str(it["value"])),
    )

    # 2) Stack-constructed strings (x86 / x64)
    stack_items: list[dict[str, Any]] = []
    if enable_stack and scan_bytes:
        stack_items = _extract_stack_strings(scan_bytes, min_len, limit)
        stack_items.sort(key=lambda it: (-int(it["score"]), int(it["offset"]), str(it["value"])))

    # 3) Single-byte XOR / UTF-16LE XOR / Rolling XOR / ADD / ROL
    obf_items: list[dict[str, Any]] = []
    if enable_xor and scan_bytes:
        obf_items.extend(
            _diff_single_byte_scan(
                scan_bytes,
                method="xor",
                min_length=min_len,
                max_results=limit,
            )
        )
        obf_items.extend(_utf16le_freq_xor_scan(scan_bytes, min_len, max(16, limit // 2)))
        obf_items.extend(_rolling_xor_crib_scan(scan_bytes, min_len, max(16, limit // 2)))

    if enable_add and scan_bytes:
        obf_items.extend(
            _diff_single_byte_scan(
                scan_bytes,
                method="add",
                min_length=min_len,
                max_results=max(16, limit // 2),
            )
        )

    if enable_rol and scan_bytes:
        # Encoded byte = ROL(plain, s)  <=>  plain = ROR(enc, s)
        obf_items.extend(
            _crib_single_byte_scan(
                scan_bytes,
                method="rol",
                keys=range(1, 8),
                encode_tables=_ROL_TABLES,
                decode_tables=_ROR_TABLES,
                min_length=min_len,
                max_results=max(16, limit // 2),
            )
        )

    # Deduplicate obfuscated strings across methods/keys, keeping highest score
    obf_dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for it in obf_items:
        k = (str(it["value"]), str(it["method"]))
        prev = obf_dedup.get(k)
        if prev is None or int(it["score"]) > int(prev["score"]):
            obf_dedup[k] = it
    obf_ranked = sorted(
        obf_dedup.values(),
        key=lambda it: (-int(it["score"]), int(it["offset"]), str(it["value"])),
    )[:limit]

    # 4) Inline Base64 / Hex decoded strings (from static strings + obfuscated strings!)
    encoded_items: list[dict[str, Any]] = []
    if enable_encoded:
        encoded_items = _extract_inline_encoded(
            static_ranked[:400] + obf_ranked[:100] + stack_items[:100],
            min_len,
            limit,
        )
        encoded_items.sort(key=lambda it: (-int(it["score"]), int(it["offset"]), str(it["value"])))

    # 5) Config recovery + IOC extraction
    priority_items = obf_ranked + stack_items + encoded_items + static_ranked[:limit]
    recovered_configs = _extract_embedded_configs(priority_items)
    extracted_iocs, ioc_counts = _extract_iocs_from_items(priority_items)

    # Count methods actually recovered
    method_counts: dict[str, int] = {}
    for it in obf_ranked + stack_items + encoded_items:
        m = str(it.get("method") or "unknown")
        method_counts[m] = method_counts.get(m, 0) + 1

    # Flag explicit unknown if binary looks packed/encrypted yet no obfuscated strings recovered
    if total_size >= 4096 and not obf_ranked and not stack_items and not encoded_items:
        # Quick sample Shannon entropy check on first 64 KiB
        sample = scan_bytes[:65536]
        if sample:
            import math

            freq = Counter(sample)
            slen = len(sample)
            ent = -sum((c / slen) * math.log2(c / slen) for c in freq.values())
            if ent >= 7.2:
                unknowns.append(
                    {
                        "scope": "high_entropy_cipher",
                        "detail": (
                            f"Sample exhibits high entropy ({ent:.2f}) with no static XOR/ADD/ROL/stack strings recovered; "
                            "payload may use a strong cipher (AES/RC4/ChaCha20) or packer requiring dynamic tracing or unpacking"
                        ),
                    }
                )

    fp_blob = json.dumps(
        {
            "sha256": sha256,
            "obfuscated": [it["value"] for it in obf_ranked[:30]],
            "stack": [it["value"] for it in stack_items[:30]],
            "encoded": [it["value"] for it in encoded_items[:30]],
            "configs": len(recovered_configs),
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8", errors="replace")
    evidence_id = f"ev_str_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": "reverselab-obfuscated-strings-v1",
        "evidence_id": evidence_id,
        "filename": filename,
        "artifact_format": artifact_format,
        "file_size": total_size,
        "sha256": sha256,
        "counts": {
            "static_total": len(static_ranked),
            "static_returned": min(len(static_ranked), limit),
            "stack_strings": len(stack_items[:limit]),
            "obfuscated_strings": len(obf_ranked),
            "encoded_strings": len(encoded_items[:limit]),
            "recovered_configs": len(recovered_configs),
            "total_iocs": ioc_counts.get("total_iocs", 0),
        },
        "method_counts": method_counts,
        "obfuscated_strings": obf_ranked,
        "stack_strings": stack_items[:limit],
        "encoded_strings": encoded_items[:limit],
        "static_strings": static_ranked[:limit],
        "recovered_configs": recovered_configs,
        "extracted_iocs": extracted_iocs,
        "ioc_counts": ioc_counts,
        "unknowns": unknowns,
    }


def extract_obfuscated_strings(
    path: str | Path,
    *,
    min_length: int = 4,
    max_strings: int = 200,
    enable_xor: bool = True,
    enable_add: bool = True,
    enable_rol: bool = True,
    enable_stack: bool = True,
    enable_encoded: bool = True,
) -> dict[str, Any]:
    """Read a binary/dump file safely and run zero-dependency obfuscated string extraction."""
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"file does not exist: {p}")
    size = p.stat().st_size
    if size > 256 * 1024 * 1024:
        raise ValueError(f"file exceeds 256 MiB maximum size ({size} bytes): {p.name}")

    # Stream full SHA-256 while reading only up to _MAX_SCAN_BYTES into memory
    h = hashlib.sha256()
    head_chunks: list[bytes] = []
    head_remaining = _MAX_SCAN_BYTES
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            if head_remaining > 0:
                take = chunk[:head_remaining]
                head_chunks.append(take)
                head_remaining -= len(take)

    scan_bytes = b"".join(head_chunks)
    result = extract_obfuscated_strings_bytes(
        scan_bytes,
        filename=p.name,
        min_length=min_length,
        max_strings=max_strings,
        enable_xor=enable_xor,
        enable_add=enable_add,
        enable_rol=enable_rol,
        enable_stack=enable_stack,
        enable_encoded=enable_encoded,
    )
    # Restore exact full-file size, sha256, and evidence_id when truncated
    if size > _MAX_SCAN_BYTES:
        full_sha = h.hexdigest()
        result["file_size"] = size
        result["sha256"] = full_sha
        fp_blob = json.dumps(
            {
                "sha256": full_sha,
                "obfuscated": [it["value"] for it in result["obfuscated_strings"][:30]],
                "stack": [it["value"] for it in result["stack_strings"][:30]],
                "encoded": [it["value"] for it in result["encoded_strings"][:30]],
                "configs": len(result["recovered_configs"]),
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8", errors="replace")
        result["evidence_id"] = f"ev_str_{hashlib.sha256(fp_blob).hexdigest()[:16]}"
        if not any(u.get("scope") == "scan_window_truncated" for u in result["unknowns"]):
            result["unknowns"].append(
                {
                    "scope": "scan_window_truncated",
                    "detail": (
                        f"Input size {size} bytes exceeds {_MAX_SCAN_BYTES} byte scan cap; "
                        "only the leading 16 MiB window was scanned"
                    ),
                }
            )
    result["path"] = str(p)
    return result


__all__ = [
    "IOC_EXPORT_SCHEMA",
    "build_ioc_payload_from_strings_result",
    "extract_obfuscated_strings",
    "extract_obfuscated_strings_bytes",
]
