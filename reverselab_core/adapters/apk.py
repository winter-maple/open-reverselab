"""Zero-dependency pure-Python static APK / AXML / DEX / native-lib triage engine.

Designed for offline, emulator-free Android triage: parses APK ZIP entries,
Android binary XML (`AndroidManifest.xml`), standalone or bundled DEX
headers/class/string samples, native `.so` ABI inventory + JNI hints, signing
metadata (v1/v2/v3), and known Android packer / framework signatures.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from .._binary import u32_le as _u32
from ._axml import (
    _HIGH_RISK_PERMISSIONS as _HIGH_RISK_PERMISSIONS,
    _parse_axml_manifest as _parse_axml_manifest,
)

_MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_MAX_DEX_READ_BYTES = 16 * 1024 * 1024
_MAX_SO_SCAN_BYTES = 8 * 1024 * 1024
_MAX_ZIP_ENTRIES = 20_000
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"

_PACKER_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Qihoo 360 Jiagu", ("libjiagu.so", "libjiagu_x86.so", "libjiagu_a64.so", "assets/libjiagu.so", "assets/.appkey")),
    ("Tencent Legu / TP", ("libshella-", "libshellx-", "libtup.so", "libexec.so", "assets/tosversion", "libtxshield")),
    ("Bangcle / SecNeo", ("libsecexe.so", "libsecmain.so", "libSecShell.so", "assets/secData0.jar", "libDexHelper.so")),
    ("Ijiami", ("libexecmain.so", "assets/ijiami.dat", "assets/ijm_lib/")),
    ("Alibaba / AliGuard", ("libsgmain.so", "libmobisec.so", "libdemolish.so", "libaliprotect.so")),
    ("Baidu Protect", ("libbaiduprotect.so", "assets/baiduprotect")),
    ("NetEase", ("libnesec.so", "assets/data.db")),
    ("DexProtector / Virbox", ("libdpboot.so", "libvirbox", "libvmp")),
)

_FRAMEWORK_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Flutter", ("libflutter.so", "libapp.so")),
    ("Unity IL2CPP", ("libil2cpp.so", "assets/bin/Data/Managed/Metadata/global-metadata.dat")),
    ("Unity Mono", ("libmono.so", "libmonobdwgc-2.0.so")),
    ("React Native", ("libreactnativejni.so", "assets/index.android.bundle")),
    ("Xamarin / .NET MAUI", ("libmonodroid.so", "assemblies/")),
    ("Cordova / Capacitor", ("assets/www/cordova.js", "assets/capacitor.config.json")),
)

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

_URL_OR_SECRET_RE = re.compile(r"(?:https?://[^\s'\"<>]{4,120}|wss?://[^\s'\"<>]{4,120}|AES/[A-Z0-9/]+|RSA/[A-Z0-9/]+)")


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data) and shift < 35:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, pos


def _read_zip_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> tuple[bytes, bool]:
    """Read at most `max_bytes` from a ZIP entry to defend against spoofed uncompressed sizes."""
    with zf.open(info, "r") as fh:
        blob = fh.read(max_bytes + 1)
    if len(blob) > max_bytes:
        return blob[:max_bytes], True
    return blob, False


def _inspect_dex_bytes(name: str, data: bytes, *, max_classes: int = 80, max_strings: int = 80) -> dict[str, Any]:
    """Parse DEX header + bounded sample of class names and high-signal strings."""
    if len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0:
        return {"name": name, "valid_dex": False, "size": len(data)}
    version = data[4:7].decode("ascii", errors="replace")
    if len(version) != 3 or not version.isdigit():
        return {"name": name, "valid_dex": False, "size": len(data)}
    string_ids_size = _u32(data, 56)
    string_ids_off = _u32(data, 60)
    type_ids_size = _u32(data, 64)
    type_ids_off = _u32(data, 68)
    method_ids_size = _u32(data, 88)
    class_defs_size = _u32(data, 96)
    class_defs_off = _u32(data, 100)

    def _get_string(idx: int) -> str:
        if idx < 0 or idx >= string_ids_size:
            return ""
        off_pos = string_ids_off + idx * 4
        if off_pos + 4 > len(data):
            return ""
        str_data_off = _u32(data, off_pos)
        if str_data_off >= len(data):
            return ""
        _utf16_len, p = _read_uleb128(data, str_data_off)
        end = data.find(b"\x00", p, min(len(data), p + 512))
        if end < 0:
            return ""
        return data[p:end].decode("utf-8", errors="replace")

    sample_classes: list[str] = []
    for i in range(min(class_defs_size, max_classes * 4)):
        cd_pos = class_defs_off + i * 32
        if cd_pos + 4 > len(data):
            break
        class_type_idx = _u32(data, cd_pos)
        if class_type_idx >= type_ids_size:
            continue
        t_pos = type_ids_off + class_type_idx * 4
        if t_pos + 4 > len(data):
            continue
        desc = _get_string(_u32(data, t_pos))
        if desc:
            sample_classes.append(desc)
            if len(sample_classes) >= max_classes:
                break

    interesting_strings: list[str] = []
    seen_str: set[str] = set()
    scan_limit = min(string_ids_size, 4000)
    for i in range(scan_limit):
        s = _get_string(i)
        if not s or s in seen_str:
            continue
        if _URL_OR_SECRET_RE.search(s) or "JNI" in s or "SecretKeySpec" in s or "Cipher" in s:
            seen_str.add(s)
            interesting_strings.append(s[:200])
            if len(interesting_strings) >= max_strings:
                break

    return {
        "name": name,
        "valid_dex": True,
        "version": version,
        "size": len(data),
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "method_count": method_ids_size,
        "class_count": class_defs_size,
        "sample_classes": sample_classes,
        "interesting_strings": interesting_strings,
    }


def inspect_dex_bytes(
    data: bytes,
    *,
    name: str = "<memory>",
    max_classes: int = 80,
    max_strings: int = 80,
) -> dict[str, Any]:
    """Public wrapper to inspect raw DEX bytecode bytes without external tools."""
    return _inspect_dex_bytes(name, data, max_classes=max_classes, max_strings=max_strings)


def inspect_dex(path: str | Path) -> dict[str, Any]:
    """Pure-Python static triage of a standalone Android DEX file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"DEX file not found: {target}")

    sha256_hash = hashlib.sha256()
    buf = bytearray()
    file_size = 0
    with target.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            sha256_hash.update(chunk)
            file_size += len(chunk)
            if len(buf) < _MAX_DEX_READ_BYTES:
                remaining = _MAX_DEX_READ_BYTES - len(buf)
                buf.extend(chunk[:remaining])

    dex_info = _inspect_dex_bytes(target.name, bytes(buf))
    if not dex_info.get("valid_dex"):
        raise ValueError(f"not a valid DEX file: {target}")

    unknowns: list[dict[str, str]] = []
    if file_size > _MAX_DEX_READ_BYTES:
        unknowns.append(
            {
                "scope": "dex",
                "detail": f"{target.name} exceeded {_MAX_DEX_READ_BYTES} bytes cap; parsed prefix only",
            }
        )

    return {
        "is_apk": False,
        "is_dex": True,
        "format": "dex",
        "path": str(target),
        "name": target.name,
        "size": file_size,
        "sha256": sha256_hash.hexdigest(),
        "entry_count": 1,
        "suspicious_zip_paths": [],
        "manifest": {"parsed": False},
        "signing": {"v1_cert_entries": [], "v2_or_v3_sig_block": False},
        "packers": [],
        "frameworks": [],
        "abis": [],
        "dex_files": [dex_info],
        "native_libs": [],
        "unknowns": unknowns,
    }


def _inspect_so_header(name: str, data: bytes) -> dict[str, Any]:
    parts = name.split("/")
    abi = parts[1] if len(parts) >= 3 and parts[0] == "lib" else ""
    info: dict[str, Any] = {
        "path": name,
        "abi": abi,
        "size": len(data),
        "valid_elf": False,
        "bits": None,
        "arch": "",
        "has_jni_onload": b"JNI_OnLoad" in data,
        "java_jni_exports": sorted(
            {m.decode("ascii", errors="replace") for m in re.findall(rb"Java_[A-Za-z0-9_]{4,120}", data)}
        )[:30],
    }
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        info["valid_elf"] = True
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else ">"
        info["bits"] = 32 if ei_class == 1 else (64 if ei_class == 2 else None)
        e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
        info["arch"] = _ELF_MACHINES.get(e_machine, f"machine_{e_machine}")
    return info


def _has_apk_sig_block_v2_v3(path: Path) -> bool:
    """Detect APK Signing Block v2/v3 magic before the ZIP EOCD."""
    try:
        size = path.stat().st_size
        tail_len = min(size, 65_558)
        with path.open("rb") as fh:
            fh.seek(max(0, size - tail_len))
            tail = fh.read(tail_len)
        eocd_idx = tail.rfind(b"PK\x05\x06")
        if eocd_idx < 0 or eocd_idx + 20 > len(tail):
            return False
        cd_offset = struct.unpack_from("<I", tail, eocd_idx + 16)[0]
        if cd_offset < 24 or cd_offset > size:
            return False
        with path.open("rb") as fh:
            fh.seek(cd_offset - 16)
            return fh.read(16) == _APK_SIG_BLOCK_MAGIC
    except OSError:
        return False


def inspect_apk(path: str | Path) -> dict[str, Any]:
    """Pure-Python static triage of an Android APK archive or standalone DEX file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"APK file not found: {target}")

    try:
        with target.open("rb") as fh:
            head = fh.read(8)
    except OSError:
        head = b""
    if head.startswith(b"dex\n") and (
        (len(head) >= 8 and head[4:7].isdigit() and head[7:8] == b"\x00")
        or target.suffix.lower() == ".dex"
    ):
        return inspect_dex(target)

    sha256_hash = hashlib.sha256()
    with target.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            sha256_hash.update(chunk)

    unknowns: list[dict[str, str]] = []
    if not zipfile.is_zipfile(target):
        raise ValueError(f"not a valid ZIP/APK archive: {target}")

    with zipfile.ZipFile(target, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ZIP_ENTRIES:
            unknowns.append(
                {"scope": "archive", "detail": f"APK contains {len(infos)} entries; scanned first {_MAX_ZIP_ENTRIES}"}
            )
            infos = infos[:_MAX_ZIP_ENTRIES]

        names = [zi.filename for zi in infos]
        suspicious_zip_paths = [n for n in names if ".." in Path(n).parts or n.startswith(("/", "\\"))]

        manifest_info: dict[str, Any] = {"parsed": False}
        if "AndroidManifest.xml" in names:
            m_info = zf.getinfo("AndroidManifest.xml")
            if m_info.file_size <= _MAX_MANIFEST_BYTES:
                manifest_bytes, m_exceeded = _read_zip_bounded(zf, m_info, _MAX_MANIFEST_BYTES)
                if m_exceeded:
                    unknowns.append(
                        {"scope": "manifest", "detail": f"AndroidManifest.xml exceeds {_MAX_MANIFEST_BYTES} bytes cap"}
                    )
                else:
                    manifest_info = _parse_axml_manifest(manifest_bytes)
                    if not manifest_info.get("parsed"):
                        unknowns.append(
                            {"scope": "manifest", "detail": "AndroidManifest.xml binary XML could not be decoded cleanly"}
                        )
            else:
                unknowns.append(
                    {"scope": "manifest", "detail": f"AndroidManifest.xml exceeds {_MAX_MANIFEST_BYTES} bytes cap"}
                )
        else:
            unknowns.append({"scope": "manifest", "detail": "AndroidManifest.xml missing from APK root"})

        # Detect packers & cross-platform frameworks
        lower_names = [n.lower() for n in names]
        packers: list[dict[str, Any]] = []
        for label, patterns in _PACKER_SIGNATURES:
            matched = [p for p in patterns if any(p.lower() in ln for ln in lower_names)]
            if matched:
                packers.append({"name": label, "matched_indicators": matched})

        frameworks: list[dict[str, Any]] = []
        for label, patterns in _FRAMEWORK_SIGNATURES:
            matched = [p for p in patterns if any(p.lower() in ln for ln in lower_names)]
            if matched:
                frameworks.append({"name": label, "matched_indicators": matched})

        if packers:
            unknowns.append(
                {
                    "scope": "packer",
                    "detail": f"Detected packer indicators ({', '.join(p['name'] for p in packers)}); static DEX view may be stub-only",
                }
            )

        # Inspect DEX files
        dex_entries = [zi for zi in infos if zi.filename.endswith(".dex")]
        dex_files: list[dict[str, Any]] = []
        for zi in dex_entries[:16]:
            if zi.file_size > _MAX_DEX_READ_BYTES:
                dex_files.append({"name": zi.filename, "valid_dex": False, "size": zi.file_size, "skipped": "size_cap"})
                unknowns.append({"scope": "dex", "detail": f"{zi.filename} exceeded {_MAX_DEX_READ_BYTES} bytes cap"})
                continue
            dex_bytes, dex_exceeded = _read_zip_bounded(zf, zi, _MAX_DEX_READ_BYTES)
            if dex_exceeded:
                dex_files.append({"name": zi.filename, "valid_dex": False, "size": zi.file_size, "skipped": "size_cap"})
                unknowns.append({"scope": "dex", "detail": f"{zi.filename} exceeded {_MAX_DEX_READ_BYTES} bytes cap"})
                continue
            dex_files.append(_inspect_dex_bytes(zi.filename, dex_bytes))

        # Inspect native .so libraries
        so_entries = [zi for zi in infos if zi.filename.startswith("lib/") and zi.filename.endswith(".so")]
        native_libs: list[dict[str, Any]] = []
        abis: set[str] = set()
        for zi in so_entries[:64]:
            parts = zi.filename.split("/")
            if len(parts) >= 3:
                abis.add(parts[1])
            so_bytes, so_exceeded = _read_zip_bounded(zf, zi, _MAX_SO_SCAN_BYTES)
            native_libs.append(_inspect_so_header(zi.filename, so_bytes))
            if zi.file_size > _MAX_SO_SCAN_BYTES or so_exceeded:
                unknowns.append(
                    {"scope": "native", "detail": f"{zi.filename} truncated to {_MAX_SO_SCAN_BYTES} bytes for JNI scan"}
                )

        # Signing metadata
        v1_certs = [
            n
            for n in names
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        ]
        has_v2_v3 = _has_apk_sig_block_v2_v3(target)

    return {
        "is_apk": True,
        "is_dex": False,
        "format": "apk",
        "path": str(target),
        "name": target.name,
        "size": target.stat().st_size,
        "sha256": sha256_hash.hexdigest(),
        "entry_count": len(names),
        "suspicious_zip_paths": suspicious_zip_paths,
        "manifest": manifest_info,
        "signing": {
            "v1_cert_entries": v1_certs,
            "v2_or_v3_sig_block": has_v2_v3,
        },
        "packers": packers,
        "frameworks": frameworks,
        "abis": sorted(abis),
        "dex_files": dex_files,
        "native_libs": native_libs,
        "unknowns": unknowns,
    }
