"""Zero-dependency pure-Python static analyzer for delivery artifacts & malicious documents.

Supports four high-frequency initial-access / delivery formats without executing any
target code or requiring external tools:
  - Windows Shortcut (`.lnk`, MS-SHLLINK binary header, LinkInfo, StringData,
    TrackerDataBlock machine_id/MAC forensics, EnvironmentVariableDataBlock & LOLBins)
  - Office OOXML (`.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm` external template/rel
    injection, embedded `vbaProject.bin` macro inspection, DDE, ActiveX & embeddings)
  - MS-CFB / OLE2 compound documents (`.doc`/`.xls`/`.ppt`/`.msi` FAT & directory stream
    walk with cycle protection, VBA macro stream & keyword extraction, MSI detection)
  - PDF documents (`.pdf` version, object/stream counts, high-risk actions like
    `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/URI` & entropy hints)
"""

from __future__ import annotations

import hashlib
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from .._binary import (
    LNK_HEADER_PREFIX,
    OLE2_MAGIC,
    PDF_MAGIC,
    is_lnk_magic,
    sha256_bytes,
    shannon_entropy,
    u16_le,
    u32_le,
)

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_ZIP_ENTRIES = 10_000
_MAX_XML_MEMBER_BYTES = 2 * 1024 * 1024
_MAX_VBA_MEMBER_BYTES = 8 * 1024 * 1024
_MAX_OLE_SECTORS = 2048
_MAX_OLE_DIR_ENTRIES = 4096
_MAX_URLS = 80

_LNK_SHOW_COMMANDS: dict[int, str] = {
    1: "SW_SHOWNORMAL",
    3: "SW_SHOWMAXIMIZED",
    7: "SW_SHOWMINNOACTIVE",
}

_LOLBIN_RE = re.compile(
    r"\b(powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|"
    r"msiexec|forfiles|conhost|curl|odbcconf|installutil|msbuild|regasm|regsvcs|pcalua)(?:\.exe)?\b",
    re.IGNORECASE,
)

_SUSPICIOUS_CMD_TOKENS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("encoded_command", re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\b", re.IGNORECASE)),
    ("hidden_window", re.compile(r"(?:^|\s)-(?:w|win|windowstyle)\s+(?:hidden|1)\b", re.IGNORECASE)),
    ("execution_policy_bypass", re.compile(r"-(?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)\b", re.IGNORECASE)),
    ("iex_download", re.compile(r"\b(?:iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|frombase64string)\b", re.IGNORECASE)),
    ("mshta_or_script_uri", re.compile(r"\b(?:ms-msdt:|javascript:|vbscript:|script:)\S+", re.IGNORECASE)),
)

_URL_RE = re.compile(
    r"(?:https?|ftp|smb|ms-msdt|file)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}"
    r"|ms-msdt:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}",
    re.IGNORECASE,
)
_UNC_RE = re.compile(r"\\\\[A-Za-z0-9._-]{2,64}\\[A-Za-z0-9._$\\-]{1,128}")

_VBA_AUTOEXEC_KEYWORDS: tuple[str, ...] = (
    "AutoOpen",
    "AutoExec",
    "AutoClose",
    "Auto_Open",
    "Document_Open",
    "Document_Close",
    "Workbook_Open",
    "Workbook_Activate",
)

_VBA_SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "WScript.Shell",
    "CreateObject",
    "GetObject",
    "Shell",
    "PowerShell",
    "cmd.exe",
    "URLDownloadToFile",
    "MSXML2.XMLHTTP",
    "WinHttp.WinHttpRequest",
    "ADODB.Stream",
    "CallByName",
    "VirtualAlloc",
    "RtlMoveMemory",
    "CreateThread",
    "Environ",
)

_PDF_ACTION_PATTERNS: tuple[tuple[str, bytes], ...] = (
    ("/JavaScript", b"/JavaScript"),
    ("/JS", b"/JS"),
    ("/OpenAction", b"/OpenAction"),
    ("/AA", b"/AA"),
    ("/Launch", b"/Launch"),
    ("/SubmitForm", b"/SubmitForm"),
    ("/GoToR", b"/GoToR"),
    ("/RichMedia", b"/RichMedia"),
    ("/EmbeddedFile", b"/EmbeddedFile"),
    ("/ObjStm", b"/ObjStm"),
    ("/Encrypt", b"/Encrypt"),
    ("/XFA", b"/XFA"),
    ("/AcroForm", b"/AcroForm"),
)

_PDF_URI_RE = re.compile(rb"/URI\s*\(([^()]{3,300})\)")
_PDF_VER_RE = re.compile(rb"%PDF-([0-9]+\.[0-9]+)")
_PDF_OBJ_RE = re.compile(rb"\b\d+\s+\d+\s+obj\b")
_PDF_STREAM_RE = re.compile(rb"\bstream\r?\n")
_DDE_RE = re.compile(r"\bDDEAUTO\b|\bDDE\s+\"[^\"]+\"", re.IGNORECASE)


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest().upper(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest().upper(),
        "sha256": sha256_bytes(data),
    }


def _empty_result(name: str, data: bytes) -> dict[str, Any]:
    h = _hashes(data)
    return {
        "is_delivery_artifact": False,
        "format": "unknown",
        "name": name,
        "file_size": len(data),
        **h,
        "risk_level": "low",
        "indicators": [],
        "urls": [],
        "lolbins": [],
        "unknowns": [],
    }


def _extract_urls_and_unc(text: str, out: list[str], seen: set[str]) -> None:
    for pat in (_URL_RE, _UNC_RE):
        for m in pat.finditer(text):
            val = m.group(0).rstrip(".,;'\")>]")
            if val and val not in seen and len(out) < _MAX_URLS:
                seen.add(val)
                out.append(val)


def _format_guid_le(raw: bytes) -> str:
    if len(raw) != 16:
        return ""
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    d4 = raw[8:10].hex()
    d5 = raw[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _extract_mac_from_v1_guid(raw: bytes) -> str:
    """Extract IEEE 802 MAC address from a UUIDv1 node field (if version == 1)."""
    if len(raw) != 16:
        return ""
    time_hi_ver = u16_le(raw, 6)
    version = (time_hi_ver >> 12) & 0xF
    if version != 1:
        return ""
    node = raw[10:16]
    if node == b"\x00" * 6:
        return ""
    return ":".join(f"{b:02x}" for b in node)


def _read_cstr_latin1(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= limit:
        return ""
    end = data.find(b"\x00", offset, limit)
    raw = data[offset : limit if end < 0 else end]
    return raw.decode("latin-1", errors="replace").strip("\x00")


def _read_cstr_utf16(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset + 2 > limit:
        return ""
    pos = offset
    while pos + 2 <= limit:
        if data[pos] == 0 and data[pos + 1] == 0:
            break
        pos += 2
    return data[offset:pos].decode("utf-16-le", errors="replace").strip("\x00")


def _inspect_lnk_bytes(data: bytes, name: str) -> dict[str, Any]:
    """Parse a Windows Shell Link (.lnk) binary following MS-SHLLINK."""
    size = len(data)
    h = _hashes(data)
    link_flags = u32_le(data, 20)
    file_attrs = u32_le(data, 24)
    target_file_size = u32_le(data, 52)
    icon_index = struct.unpack_from("<i", data, 56)[0]
    show_cmd_val = u32_le(data, 60)
    show_cmd = _LNK_SHOW_COMMANDS.get(show_cmd_val, f"0x{show_cmd_val:x}")

    has_idlist = bool(link_flags & 0x0001)
    has_link_info = bool(link_flags & 0x0002)
    has_name = bool(link_flags & 0x0004)
    has_rel_path = bool(link_flags & 0x0008)
    has_working_dir = bool(link_flags & 0x0010)
    has_arguments = bool(link_flags & 0x0020)
    has_icon_loc = bool(link_flags & 0x0040)
    is_unicode = bool(link_flags & 0x0080)
    has_exp_string = bool(link_flags & 0x0200)

    pos = 76
    truncated = False

    # 1. Optional LinkTargetIDList
    if has_idlist:
        if pos + 2 > size:
            truncated = True
        else:
            idlist_size = u16_le(data, pos)
            pos += 2
            if pos + idlist_size > size:
                truncated = True
                pos = size
            else:
                pos += idlist_size

    # 2. Optional LinkInfo
    local_base_path = ""
    common_path_suffix = ""
    network_share_name = ""
    if not truncated and has_link_info:
        if pos + 4 > size:
            truncated = True
        else:
            li_start = pos
            li_size = u32_le(data, pos)
            if li_size < 28 or li_start + li_size > size:
                truncated = True
                pos = min(size, li_start + max(li_size, 4))
            else:
                li_end = li_start + li_size
                li_hdr_size = u32_le(data, li_start + 4)
                li_flags = u32_le(data, li_start + 8)
                local_off = u32_le(data, li_start + 16)
                cnrl_off = u32_le(data, li_start + 20)
                suffix_off = u32_le(data, li_start + 24)
                if (li_flags & 0x01) and local_off:
                    local_base_path = _read_cstr_latin1(data, li_start + local_off, li_end)
                if suffix_off:
                    common_path_suffix = _read_cstr_latin1(data, li_start + suffix_off, li_end)
                if li_hdr_size >= 36 and li_start + 36 <= li_end:
                    local_uni_off = u32_le(data, li_start + 28)
                    suffix_uni_off = u32_le(data, li_start + 32)
                    if (li_flags & 0x01) and local_uni_off:
                        uni_val = _read_cstr_utf16(data, li_start + local_uni_off, li_end)
                        if uni_val:
                            local_base_path = uni_val
                    if suffix_uni_off:
                        uni_suf = _read_cstr_utf16(data, li_start + suffix_uni_off, li_end)
                        if uni_suf:
                            common_path_suffix = uni_suf
                if (li_flags & 0x02) and cnrl_off and li_start + cnrl_off + 20 <= li_end:
                    cnrl_start = li_start + cnrl_off
                    net_name_off = u32_le(data, cnrl_start + 8)
                    if net_name_off:
                        network_share_name = _read_cstr_latin1(data, cnrl_start + net_name_off, li_end)
                pos = li_end

    # 3. Optional StringData (strict MS-SHLLINK order)
    string_data: dict[str, str] = {}
    for flag_set, field_name in (
        (has_name, "description"),
        (has_rel_path, "relative_path"),
        (has_working_dir, "working_dir"),
        (has_arguments, "arguments"),
        (has_icon_loc, "icon_location"),
    ):
        if truncated or not flag_set:
            continue
        if pos + 2 > size:
            truncated = True
            break
        char_count = u16_le(data, pos)
        pos += 2
        byte_len = char_count * (2 if is_unicode else 1)
        if pos + byte_len > size:
            truncated = True
            raw_str = data[pos:size]
            pos = size
        else:
            raw_str = data[pos : pos + byte_len]
            pos += byte_len
        if is_unicode:
            string_data[field_name] = raw_str.decode("utf-16-le", errors="replace").strip("\x00")
        else:
            string_data[field_name] = raw_str.decode("latin-1", errors="replace").strip("\x00")

    # 4. ExtraData blocks (bounded)
    tracker: dict[str, str] = {}
    env_target: dict[str, str] = {}
    extra_blocks: list[str] = []
    block_count = 0
    while not truncated and pos + 4 <= size and block_count < 64:
        block_size = u32_le(data, pos)
        if block_size < 4:
            break  # terminal block (0x00000000)
        if pos + block_size > size or block_size < 8:
            truncated = True
            break
        sig = u32_le(data, pos + 4)
        extra_blocks.append(f"0x{sig:08x}")
        block = data[pos : pos + block_size]
        if sig == 0xA0000003 and len(block) >= 96:
            # TrackerDataBlock: machine_id (16B at 16..32), droid (32B at 32..64)
            machine_id = block[16:32].split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()
            vol_guid = _format_guid_le(block[32:48])
            file_guid = _format_guid_le(block[48:64])
            mac = _extract_mac_from_v1_guid(block[48:64])
            tracker = {
                "machine_id": machine_id,
                "droid_volume_id": vol_guid,
                "droid_file_id": file_guid,
                "mac_address": mac,
            }
        elif sig == 0xA0000001 and len(block) >= 788:
            # EnvironmentVariableDataBlock: 260B ANSI at 8..268, 520B UTF-16LE at 268..788
            t_ansi = block[8:268].split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()
            t_uni = _read_cstr_utf16(block, 268, 788)
            env_target = {"target_ansi": t_ansi, "target_unicode": t_uni}
        pos += block_size
        block_count += 1

    target_path = (
        env_target.get("target_unicode")
        or env_target.get("target_ansi")
        or (
            f"{local_base_path}\\{common_path_suffix}".strip("\\")
            if local_base_path and common_path_suffix
            else local_base_path
        )
        or network_share_name
        or string_data.get("relative_path", "")
    )
    arguments = string_data.get("arguments", "")
    combined_cmd = " ".join(p for p in (target_path, arguments, string_data.get("working_dir", "")) if p)

    lolbins = sorted({m.group(1).lower() for m in _LOLBIN_RE.finditer(combined_cmd)})
    indicators: list[str] = []
    if show_cmd_val == 7:
        indicators.append("hidden_window_show_command(SW_SHOWMINNOACTIVE)")
    if lolbins:
        indicators.append(f"lolbin_execution({','.join(lolbins)})")
    if has_exp_string or env_target:
        indicators.append("environment_variable_target_block")
    if len(arguments) >= 180:
        indicators.append(f"long_command_line_arguments({len(arguments)} chars)")
    for label, pat in _SUSPICIOUS_CMD_TOKENS:
        if pat.search(combined_cmd):
            indicators.append(label)
    if tracker.get("machine_id"):
        indicators.append(f"tracker_machine_id({tracker['machine_id']})")
    if network_share_name:
        indicators.append("remote_unc_target")

    urls: list[str] = []
    seen_urls: set[str] = set()
    _extract_urls_and_unc(combined_cmd, urls, seen_urls)
    if network_share_name:
        _extract_urls_and_unc(network_share_name, urls, seen_urls)

    risk_level = "high" if (lolbins and (urls or show_cmd_val == 7 or len(indicators) >= 3)) else (
        "medium" if (lolbins or urls or indicators) else "low"
    )

    unknowns: list[dict[str, str]] = []
    if urls or any("iex" in i or "encoded" in i for i in indicators):
        unknowns.append(
            {
                "scope": "lnk_staged_payload",
                "detail": "LNK command references remote URL or encoded/staged script payload; second-stage content is not fetched statically.",
            }
        )
    if truncated:
        unknowns.append(
            {
                "scope": "lnk_truncated",
                "detail": "LNK binary ended before declared section bounds; trailing structures or appended overlay payloads may be incomplete.",
            }
        )

    return {
        "is_delivery_artifact": True,
        "format": "lnk",
        "name": name,
        "file_size": size,
        **h,
        "link_flags": f"0x{link_flags:08x}",
        "file_attributes": f"0x{file_attrs:08x}",
        "target_file_size": target_file_size,
        "icon_index": icon_index,
        "show_command": show_cmd,
        "target_path": target_path,
        "local_base_path": local_base_path,
        "network_share_name": network_share_name,
        "string_data": string_data,
        "arguments": arguments,
        "environment_target": env_target,
        "tracker": tracker,
        "extra_blocks": extra_blocks,
        "has_macros": False,
        "external_relations": [],
        "ole_streams": [],
        "pdf_actions": [],
        "lolbins": lolbins,
        "urls": urls,
        "indicators": indicators,
        "risk_level": risk_level,
        "truncated": truncated,
        "unknowns": unknowns,
    }


def _parse_ole2_directory(data: bytes) -> dict[str, Any]:
    """Safely parse MS-CFB (OLE2) header, FAT chain, and directory entries with cycle guard."""
    size = len(data)
    if size < 512 or data[:8] != OLE2_MAGIC:
        return {"valid": False, "streams": [], "storages": [], "truncated": True}

    major_ver = u16_le(data, 26)
    sec_shift = u16_le(data, 30)
    if sec_shift < 7 or sec_shift > 16:
        sec_shift = 9 if major_ver == 3 else 12
    sec_size = 1 << sec_shift
    first_dir_sec = u32_le(data, 48)
    num_fat_secs = u32_le(data, 44)

    # Read up to 109 DIFAT entries from header (offset 76..512)
    fat_sectors: list[int] = []
    for i in range(109):
        off = 76 + i * 4
        if off + 4 > size:
            break
        sid = u32_le(data, off)
        if sid in (0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC):
            continue
        fat_sectors.append(sid)
        if len(fat_sectors) >= min(num_fat_secs, 256):
            break

    # Build bounded FAT table
    fat: list[int] = []
    entries_per_sec = sec_size // 4
    for sid in fat_sectors:
        sec_off = (sid + 1) * sec_size
        if sec_off + sec_size > size:
            continue
        for j in range(entries_per_sec):
            fat.append(u32_le(data, sec_off + j * 4))
        if len(fat) >= _MAX_OLE_SECTORS * 4:
            break

    # Walk directory sector chain with strict cycle protection
    streams: list[str] = []
    storages: list[str] = []
    visited: set[int] = set()
    cur = first_dir_sec
    truncated = False
    steps = 0

    while cur not in (0xFFFFFFFF, 0xFFFFFFFE) and steps < _MAX_OLE_SECTORS:
        if cur in visited:
            truncated = True
            break
        visited.add(cur)
        sec_off = (cur + 1) * sec_size
        if sec_off + sec_size > size:
            truncated = True
            break
        for ent_off in range(sec_off, sec_off + sec_size, 128):
            if ent_off + 128 > size:
                break
            obj_type = data[ent_off + 66]
            if obj_type not in (1, 2, 5):  # 1=storage, 2=stream, 5=root
                continue
            name_len = u16_le(data, ent_off + 64)
            if name_len < 2 or name_len > 64:
                continue
            raw_name = data[ent_off : ent_off + name_len - 2]
            entry_name = raw_name.decode("utf-16-le", errors="replace").strip("\x00")
            if not entry_name:
                continue
            if obj_type == 1:
                storages.append(entry_name)
            elif obj_type == 2:
                streams.append(entry_name)
            if len(streams) + len(storages) >= _MAX_OLE_DIR_ENTRIES:
                truncated = True
                break
        if truncated:
            break
        steps += 1
        cur = fat[cur] if cur < len(fat) else 0xFFFFFFFE

    return {
        "valid": True,
        "major_version": major_ver,
        "sector_size": sec_size,
        "streams": streams,
        "storages": storages,
        "truncated": truncated,
    }


def _scan_vba_keywords(blob: bytes) -> tuple[list[str], list[str], list[str]]:
    """Scan raw OLE2/VBA bytes (ASCII + UTF-16LE) for autoexec hooks, suspicious VBA APIs, and URLs."""
    text_ascii = blob.decode("latin-1", errors="ignore")
    # Also extract ASCII-in-UTF16LE segments (every second byte NUL) cheaply
    text_utf16 = blob[::2].decode("latin-1", errors="ignore")
    combined = text_ascii + "\n" + text_utf16
    lower = combined.lower()

    autoexec = [kw for kw in _VBA_AUTOEXEC_KEYWORDS if kw.lower() in lower]
    suspicious = [kw for kw in _VBA_SUSPICIOUS_KEYWORDS if kw.lower() in lower]
    urls: list[str] = []
    seen: set[str] = set()
    _extract_urls_and_unc(text_ascii, urls, seen)
    return autoexec, suspicious, urls


def _inspect_ole2_bytes(data: bytes, name: str) -> dict[str, Any]:
    h = _hashes(data)
    ole = _parse_ole2_directory(data)
    streams = ole.get("streams") or []
    storages = ole.get("storages") or []
    all_entries = [*storages, *streams]
    lower_set = {e.lower() for e in all_entries}

    is_msi = (
        name.lower().endswith(".msi")
        or any("customaction" in e.lower() for e in all_entries)
        or (any(e.startswith("\x05SummaryInformation") or "summaryinformation" in e.lower() for e in all_entries) and any(e.startswith("!") for e in all_entries))
    )
    fmt = "msi" if is_msi else "ole2"

    has_macros = any(
        tok in lower_set or any(tok in e.lower() for e in all_entries)
        for tok in ("vba", "macros", "_vba_project_cur", "_vba_project", "dir")
        if tok != "dir" or ("vba" in lower_set or "macros" in lower_set)
    )
    has_embedded_obj = any(tok in lower_set for tok in ("objectpool", "package", "\x01ole10native", "ole10native"))

    autoexec, susp_vba, urls = _scan_vba_keywords(data[: min(len(data), _MAX_VBA_MEMBER_BYTES)])
    lolbins = sorted({m.group(1).lower() for m in _LOLBIN_RE.finditer(data[: min(len(data), _MAX_VBA_MEMBER_BYTES)].decode("latin-1", errors="ignore"))})

    indicators: list[str] = []
    if has_macros:
        indicators.append("ole2_vba_macros_present")
    if autoexec:
        indicators.append(f"vba_autoexec({','.join(autoexec[:5])})")
    if susp_vba:
        indicators.append(f"vba_suspicious_apis({','.join(susp_vba[:6])})")
    if has_embedded_obj:
        indicators.append("ole2_embedded_object_present")
    if is_msi:
        indicators.append("windows_msi_installer_package")
    if lolbins:
        indicators.append(f"lolbin_reference({','.join(lolbins[:6])})")

    risk_level = "high" if (has_macros and (autoexec or susp_vba or lolbins)) or (is_msi and lolbins) else (
        "medium" if (has_macros or has_embedded_obj or urls or lolbins) else "low"
    )

    unknowns: list[dict[str, str]] = []
    if has_macros:
        unknowns.append(
            {
                "scope": "maldoc_vba_decompression",
                "detail": "OLE2 VBA project streams detected; full MS-OVBA RLE decompression and p-code decompilation require olevba/pcodedmp.",
            }
        )
    if is_msi:
        unknowns.append(
            {
                "scope": "msi_embedded_cab",
                "detail": "MSI installer compound streams detected; embedded CAB payloads and CustomAction scripts require msiextract/lessmsi inspection.",
            }
        )
    if ole.get("truncated"):
        unknowns.append(
            {
                "scope": "ole2_truncated",
                "detail": "OLE2 FAT/directory traversal reached safety bounds or detected a cyclic chain.",
            }
        )

    return {
        "is_delivery_artifact": True,
        "format": fmt,
        "name": name,
        "file_size": len(data),
        **h,
        "ole_major_version": ole.get("major_version", 0),
        "ole_sector_size": ole.get("sector_size", 0),
        "ole_storages": storages[:100],
        "ole_streams": streams[:200],
        "has_macros": has_macros,
        "vba_autoexec": autoexec,
        "vba_suspicious_apis": susp_vba,
        "external_relations": [],
        "tracker": {},
        "pdf_actions": [],
        "lolbins": lolbins,
        "urls": urls,
        "indicators": indicators,
        "risk_level": risk_level,
        "truncated": bool(ole.get("truncated")),
        "unknowns": unknowns,
    }


def _read_zip_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> tuple[bytes, bool]:
    with zf.open(info, "r") as stream:
        blob = stream.read(max_bytes + 1)
    if len(blob) > max_bytes:
        return blob[:max_bytes], True
    return blob, False


def _inspect_ooxml_path(target: Path, file_size: int, h: dict[str, str]) -> dict[str, Any]:
    try:
        zf_ctx = zipfile.ZipFile(target, "r")
    except (zipfile.BadZipFile, OSError, struct.error) as exc:
        raise ValueError(f"invalid OOXML ZIP container: {exc}") from exc

    with zf_ctx as zf:
        infos = zf.infolist()
        truncated = len(infos) > _MAX_ZIP_ENTRIES
        bounded = infos[:_MAX_ZIP_ENTRIES]
        names = [i.filename for i in bounded]

        if "[Content_Types].xml" not in names:
            return {
                "is_delivery_artifact": False,
                "format": "unknown",
                "name": target.name,
                "file_size": file_size,
                **h,
                "risk_level": "low",
                "indicators": [],
                "urls": [],
                "lolbins": [],
                "unknowns": [],
            }

        doc_kind = "ooxml"
        if any(n.startswith("word/") for n in names):
            doc_kind = "ooxml_word"
        elif any(n.startswith("xl/") for n in names):
            doc_kind = "ooxml_excel"
        elif any(n.startswith("ppt/") for n in names):
            doc_kind = "ooxml_powerpoint"

        external_relations: list[dict[str, str]] = []
        urls: list[str] = []
        seen_urls: set[str] = set()
        has_macros = False
        vba_autoexec: list[str] = []
        vba_suspicious: list[str] = []
        ole_streams: list[str] = []
        embedded_files: list[str] = []
        activex_files: list[str] = []
        dde_detected = False
        lolbin_set: set[str] = set()

        for info in bounded:
            fname = info.filename
            low = fname.lower()
            if low.endswith(".rels"):
                try:
                    raw, rel_trunc = _read_zip_bounded(zf, info, _MAX_XML_MEMBER_BYTES)
                    if rel_trunc:
                        truncated = True
                    root = ET.fromstring(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                for elem in root:
                    if not elem.tag.endswith("Relationship"):
                        continue
                    mode = (elem.attrib.get("TargetMode") or "").strip()
                    target_val = (elem.attrib.get("Target") or "").strip()
                    rel_type = (elem.attrib.get("Type") or "").strip()
                    if mode.lower() == "external" or target_val.lower().startswith(("http://", "https://", "file://", "smb://", "ms-msdt:", "\\\\")):
                        short_type = rel_type.rsplit("/", 1)[-1] if "/" in rel_type else rel_type
                        external_relations.append(
                            {"source": fname, "type": short_type, "target": target_val}
                        )
                        _extract_urls_and_unc(target_val, urls, seen_urls)
            elif low.endswith("vbaproject.bin"):
                has_macros = True
                try:
                    vba_blob, vba_trunc = _read_zip_bounded(zf, info, _MAX_VBA_MEMBER_BYTES)
                    if vba_trunc:
                        truncated = True
                    ole = _parse_ole2_directory(vba_blob)
                    ole_streams.extend(ole.get("streams") or [])
                    ae, sv, vurls = _scan_vba_keywords(vba_blob)
                    vba_autoexec.extend(x for x in ae if x not in vba_autoexec)
                    vba_suspicious.extend(x for x in sv if x not in vba_suspicious)
                    for u in vurls:
                        if u not in seen_urls and len(urls) < _MAX_URLS:
                            seen_urls.add(u)
                            urls.append(u)
                    for m in _LOLBIN_RE.finditer(vba_blob.decode("latin-1", errors="ignore")):
                        lolbin_set.add(m.group(1).lower())
                except Exception:
                    truncated = True
            elif "/embeddings/" in low or low.startswith("embeddings/"):
                embedded_files.append(fname)
            elif "/activex/" in low or low.startswith("activex/"):
                activex_files.append(fname)
            elif low in {"word/document.xml", "xl/sharedstrings.xml"} or (
                low.startswith(("word/", "xl/worksheets/", "ppt/slides/")) and low.endswith(".xml")
            ):
                try:
                    xml_raw, xml_trunc = _read_zip_bounded(zf, info, _MAX_XML_MEMBER_BYTES)
                    if xml_trunc:
                        truncated = True
                    xml_text = xml_raw.decode("utf-8", errors="ignore")
                    if _DDE_RE.search(xml_text):
                        dde_detected = True
                        for m in _LOLBIN_RE.finditer(xml_text):
                            lolbin_set.add(m.group(1).lower())
                except Exception:
                    continue

        indicators: list[str] = []
        if has_macros:
            indicators.append("ooxml_vba_macro_project")
        if vba_autoexec:
            indicators.append(f"vba_autoexec({','.join(vba_autoexec[:5])})")
        if vba_suspicious:
            indicators.append(f"vba_suspicious_apis({','.join(vba_suspicious[:6])})")
        template_exts = [r for r in external_relations if "template" in r["type"].lower() or "oleobject" in r["type"].lower()]
        if template_exts:
            indicators.append(f"remote_template_or_ole_injection({len(template_exts)})")
        elif external_relations:
            indicators.append(f"external_relationships({len(external_relations)})")
        if dde_detected:
            indicators.append("ooxml_dde_command_field")
        if activex_files:
            indicators.append(f"ooxml_activex_controls({len(activex_files)})")
        if embedded_files:
            indicators.append(f"ooxml_embedded_objects({len(embedded_files)})")
        lolbins = sorted(lolbin_set)
        if lolbins:
            indicators.append(f"lolbin_reference({','.join(lolbins[:6])})")

        risk_level = "high" if (template_exts or dde_detected or (has_macros and (vba_autoexec or vba_suspicious or lolbins))) else (
            "medium" if (has_macros or external_relations or activex_files or embedded_files) else "low"
        )

        unknowns: list[dict[str, str]] = []
        if has_macros:
            unknowns.append(
                {
                    "scope": "maldoc_vba_decompression",
                    "detail": "Embedded vbaProject.bin detected; full MS-OVBA stream decompression and p-code audit require olevba/pcodedmp.",
                }
            )
        if template_exts or external_relations:
            unknowns.append(
                {
                    "scope": "maldoc_external_payload",
                    "detail": "Document references external remote relationship/template target(s); remote payload is not fetched statically.",
                }
            )
        if embedded_files:
            unknowns.append(
                {
                    "scope": "maldoc_embedded_objects",
                    "detail": f"{len(embedded_files)} embedded object(s) present under embeddings/; extract and inspect individually.",
                }
            )
        if truncated:
            unknowns.append(
                {
                    "scope": "ooxml_truncated",
                    "detail": "OOXML archive exceeded static entry or XML byte bounds.",
                }
            )

        return {
            "is_delivery_artifact": True,
            "format": "ooxml",
            "ooxml_kind": doc_kind,
            "name": target.name,
            "file_size": file_size,
            **h,
            "entry_count": len(infos),
            "has_macros": has_macros,
            "vba_autoexec": vba_autoexec,
            "vba_suspicious_apis": vba_suspicious,
            "external_relations": external_relations[:80],
            "dde_detected": dde_detected,
            "activex_files": activex_files[:40],
            "embedded_files": embedded_files[:40],
            "ole_streams": ole_streams[:200],
            "tracker": {},
            "pdf_actions": [],
            "lolbins": lolbins,
            "urls": urls,
            "indicators": indicators,
            "risk_level": risk_level,
            "truncated": truncated,
            "unknowns": unknowns,
        }


def _inspect_pdf_bytes(data: bytes, name: str) -> dict[str, Any]:
    h = _hashes(data)
    ver_m = _PDF_VER_RE.search(data[:1024])
    pdf_version = ver_m.group(1).decode("ascii", errors="replace") if ver_m else "unknown"
    object_count = len(_PDF_OBJ_RE.findall(data))
    stream_count = len(_PDF_STREAM_RE.findall(data))

    action_counts: dict[str, int] = {}
    for label, token in _PDF_ACTION_PATTERNS:
        cnt = data.count(token)
        if cnt > 0:
            action_counts[label] = cnt

    pdf_actions = sorted(action_counts)
    urls: list[str] = []
    seen_urls: set[str] = set()
    for m in _PDF_URI_RE.finditer(data):
        uri = m.group(1).decode("latin-1", errors="replace").strip()
        if uri and uri not in seen_urls and len(urls) < _MAX_URLS:
            seen_urls.add(uri)
            urls.append(uri)
    _extract_urls_and_unc(data[: min(len(data), 4 * 1024 * 1024)].decode("latin-1", errors="ignore"), urls, seen_urls)

    lolbins = sorted(
        {m.group(1).lower() for m in _LOLBIN_RE.finditer(data[: min(len(data), 4 * 1024 * 1024)].decode("latin-1", errors="ignore"))}
    )
    overall_entropy = shannon_entropy(data[: min(len(data), 1024 * 1024)], decimals=4)

    indicators: list[str] = []
    high_risk_actions = set(pdf_actions) & {"/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA"}
    if high_risk_actions:
        indicators.append(f"pdf_high_risk_actions({','.join(sorted(high_risk_actions))})")
    if "/OpenAction" in action_counts or "/AA" in action_counts:
        indicators.append("pdf_auto_trigger_action")
    if "/Encrypt" in action_counts:
        indicators.append("pdf_encrypted")
    if lolbins:
        indicators.append(f"lolbin_reference({','.join(lolbins[:6])})")

    risk_level = "high" if (high_risk_actions and ("/OpenAction" in action_counts or "/AA" in action_counts or "/Launch" in action_counts)) else (
        "medium" if (high_risk_actions or "/OpenAction" in action_counts or "/AA" in action_counts or urls) else "low"
    )

    unknowns: list[dict[str, str]] = []
    if stream_count > 0 or "/ObjStm" in action_counts:
        unknowns.append(
            {
                "scope": "pdf_stream_decoding",
                "detail": f"PDF contains {stream_count} stream(s); FlateDecode/ObjStm compressed JavaScript or embedded payloads require pdf-parser/peepdf/qpdf decompression.",
            }
        )
    if "/Encrypt" in action_counts:
        unknowns.append(
            {
                "scope": "pdf_encryption",
                "detail": "PDF contains /Encrypt dictionary; encrypted streams cannot be audited statically without key/password.",
            }
        )

    return {
        "is_delivery_artifact": True,
        "format": "pdf",
        "name": name,
        "file_size": len(data),
        **h,
        "pdf_version": pdf_version,
        "object_count": object_count,
        "stream_count": stream_count,
        "overall_entropy": overall_entropy,
        "pdf_actions": pdf_actions,
        "pdf_action_counts": action_counts,
        "has_macros": False,
        "external_relations": [],
        "ole_streams": [],
        "tracker": {},
        "lolbins": lolbins,
        "urls": urls,
        "indicators": indicators,
        "risk_level": risk_level,
        "truncated": False,
        "unknowns": unknowns,
    }


def inspect_delivery_artifact_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Inspect in-memory `.lnk`, OLE2/MSI, or PDF bytes without execution."""
    if is_lnk_magic(data):
        return _inspect_lnk_bytes(data, name)
    if len(data) >= 8 and data[:8] == OLE2_MAGIC:
        return _inspect_ole2_bytes(data, name)
    if PDF_MAGIC in data[:1024]:
        return _inspect_pdf_bytes(data, name)
    return _empty_result(name, data)


def inspect_delivery_artifact(path: str | Path) -> dict[str, Any]:
    """Statically inspect Windows `.lnk`, Office OOXML/OLE2/MSI, or PDF delivery artifacts."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"target file does not exist: {target}")

    file_size = target.stat().st_size
    with target.open("rb") as fh:
        head = fh.read(min(file_size, 1024))

    if head.startswith(b"PK\x03\x04"):
        md5_h = hashlib.md5(usedforsecurity=False)
        sha1_h = hashlib.sha1(usedforsecurity=False)
        sha256_h = hashlib.sha256()
        with target.open("rb") as fh:
            rem = _MAX_FILE_BYTES
            while rem > 0:
                chunk = fh.read(min(1024 * 1024, rem))
                if not chunk:
                    break
                md5_h.update(chunk)
                sha1_h.update(chunk)
                sha256_h.update(chunk)
                rem -= len(chunk)
        hashes = {
            "md5": md5_h.hexdigest().upper(),
            "sha1": sha1_h.hexdigest().upper(),
            "sha256": sha256_h.hexdigest(),
        }
        return _inspect_ooxml_path(target, file_size, hashes)

    with target.open("rb") as fh:
        data = fh.read(min(file_size, _MAX_FILE_BYTES))
    return inspect_delivery_artifact_bytes(data, name=target.name)


__all__ = [
    "LNK_HEADER_PREFIX",
    "OLE2_MAGIC",
    "PDF_MAGIC",
    "inspect_delivery_artifact",
    "inspect_delivery_artifact_bytes",
    "is_lnk_magic",
]
