"""Zero-dependency pure-Python static APK / AXML / DEX / native-lib triage engine.

Designed for offline, emulator-free Android triage: parses APK ZIP entries,
Android binary XML (`AndroidManifest.xml`), DEX headers/class/string samples,
native `.so` ABI inventory + JNI hints, signing metadata (v1/v2/v3), and
known Android packer / framework signatures.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

_MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_MAX_DEX_READ_BYTES = 16 * 1024 * 1024
_MAX_SO_SCAN_BYTES = 8 * 1024 * 1024
_MAX_ZIP_ENTRIES = 20_000
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"

# AXML chunk types
_RES_XML_TYPE = 0x0003
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103

# AXML attribute value types
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_COMPONENT_TAGS: frozenset[str] = frozenset({"activity", "activity-alias", "service", "receiver", "provider"})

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

_HIGH_RISK_PERMISSIONS: frozenset[str] = frozenset(
    {
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_PHONE_STATE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.QUERY_ALL_PACKAGES",
    }
)

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

_URL_OR_SECRET_RE = re.compile(r"(?:https?://[^\s'\"<>]{4,120}|wss?://[^\s'\"<>]{4,120}|AES/[A-Z0-9/]+|RSA/[A-Z0-9/]+)")


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _i32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def _read_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    if first & 0x80:
        return (((first & 0x7F) << 8) | data[pos + 1]), pos + 2
    return first, pos + 1


def _read_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    first = _u16(data, pos)
    if first & 0x8000:
        second = _u16(data, pos + 2)
        return (((first & 0x7FFF) << 16) | second), pos + 4
    return first, pos + 2


def _parse_axml_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    if chunk_start + 28 > len(data):
        return []
    string_count = _u32(data, chunk_start + 8)
    flags = _u32(data, chunk_start + 16)
    strings_start = _u32(data, chunk_start + 20)
    is_utf8 = bool(flags & (1 << 8))
    chunk_end = min(len(data), chunk_start + chunk_size)
    offsets_base = chunk_start + 28
    pool_base = chunk_start + strings_start

    strings: list[str] = []
    max_count = min(string_count, 50_000)
    for i in range(max_count):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > chunk_end:
            break
        str_off = _u32(data, off_pos)
        pos = pool_base + str_off
        if pos >= chunk_end:
            strings.append("")
            continue
        try:
            if is_utf8:
                _char_len, pos = _read_utf8_len(data, pos)
                byte_len, pos = _read_utf8_len(data, pos)
                raw = data[pos : min(chunk_end, pos + byte_len)]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _read_utf16_len(data, pos)
                raw = data[pos : min(chunk_end, pos + char_len * 2)]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _parse_axml_manifest(data: bytes) -> dict[str, Any]:
    """Parse Android binary XML (`AndroidManifest.xml`) without external tools."""
    out: dict[str, Any] = {
        "parsed": False,
        "package": "",
        "version_name": "",
        "version_code": None,
        "min_sdk": None,
        "target_sdk": None,
        "application_name": "",
        "debuggable": False,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "permissions": [],
        "high_risk_permissions": [],
        "components": {
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
        },
        "exported_components": [],
    }
    if len(data) < 8:
        return out

    # Support plaintext XML manifests (synthetic or unpacked fixtures) as well as binary AXML.
    stripped = data.lstrip()
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<manifest"):
        text = data.decode("utf-8", errors="replace")
        pkg_m = re.search(r'\bpackage="([^"]+)"', text)
        out["package"] = pkg_m.group(1) if pkg_m else ""
        ver_m = re.search(r'versionName="([^"]+)"', text)
        out["version_name"] = ver_m.group(1) if ver_m else ""
        vc_m = re.search(r'versionCode="(\d+)"', text)
        out["version_code"] = int(vc_m.group(1)) if vc_m else None
        out["permissions"] = sorted(set(re.findall(r'<uses-permission[^>]+name="([^"]+)"', text)))
        out["high_risk_permissions"] = [p for p in out["permissions"] if p in _HIGH_RISK_PERMISSIONS]
        out["debuggable"] = 'debuggable="true"' in text
        out["parsed"] = True
        return out

    chunk_type = _u16(data, 0)
    header_size = _u16(data, 2)
    if chunk_type != _RES_XML_TYPE or header_size < 8:
        return out

    strings: list[str] = []
    pos = header_size
    limit = min(len(data), _u32(data, 4) or len(data))
    stack: list[dict[str, Any]] = []
    permissions_seen: set[str] = set()

    def _str_at(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= limit:
        ctype = _u16(data, pos)
        cheader = _u16(data, pos + 2)
        csize = _u32(data, pos + 4)
        if csize < 8 or pos + csize > limit:
            break

        if ctype == _RES_STRING_POOL_TYPE:
            strings = _parse_axml_string_pool(data, pos, csize)
        elif ctype == _RES_XML_START_ELEMENT_TYPE and pos + 36 <= limit:
            name_idx = _i32(data, pos + 20)
            attr_start = _u16(data, pos + 24)
            attr_size = _u16(data, pos + 26)
            attr_count = _u16(data, pos + 28)
            tag_name = _str_at(name_idx)

            attrs: dict[str, Any] = {}
            attr_base = pos + cheader + attr_start
            if attr_size >= 20:
                for i in range(min(attr_count, 256)):
                    ap = attr_base + i * attr_size
                    if ap + 20 > pos + csize:
                        break
                    aname = _str_at(_i32(data, ap + 4))
                    raw_val_idx = _i32(data, ap + 8)
                    val_type = data[ap + 15]
                    val_data = _i32(data, ap + 16)
                    if val_type == _TYPE_STRING:
                        val: Any = _str_at(val_data) if val_data >= 0 else _str_at(raw_val_idx)
                    elif val_type == _TYPE_INT_BOOLEAN:
                        val = val_data != 0
                    elif val_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
                        val = val_data
                    elif raw_val_idx >= 0:
                        val = _str_at(raw_val_idx)
                    else:
                        val = val_data
                    if aname:
                        attrs[aname] = val

            node = {"tag": tag_name, "attrs": attrs, "has_intent_filter": False}
            if tag_name == "intent-filter" and stack:
                stack[-1]["has_intent_filter"] = True
            stack.append(node)

            if tag_name == "manifest":
                out["package"] = str(attrs.get("package") or "")
                out["version_name"] = str(attrs.get("versionName") or "")
                if isinstance(attrs.get("versionCode"), int):
                    out["version_code"] = attrs["versionCode"]
            elif tag_name == "uses-sdk":
                if isinstance(attrs.get("minSdkVersion"), int):
                    out["min_sdk"] = attrs["minSdkVersion"]
                if isinstance(attrs.get("targetSdkVersion"), int):
                    out["target_sdk"] = attrs["targetSdkVersion"]
            elif tag_name == "uses-permission":
                perm = str(attrs.get("name") or "").strip()
                if perm:
                    permissions_seen.add(perm)
            elif tag_name == "application":
                out["application_name"] = str(attrs.get("name") or "")
                if isinstance(attrs.get("debuggable"), bool):
                    out["debuggable"] = attrs["debuggable"]
                if isinstance(attrs.get("allowBackup"), bool):
                    out["allow_backup"] = attrs["allowBackup"]
                if isinstance(attrs.get("usesCleartextTraffic"), bool):
                    out["uses_cleartext_traffic"] = attrs["usesCleartextTraffic"]

        elif ctype == _RES_XML_END_ELEMENT_TYPE and stack:
            closed = stack.pop()
            ctag = closed["tag"]
            if ctag in _COMPONENT_TAGS:
                cattrs = closed["attrs"]
                cname = str(cattrs.get("name") or "").strip()
                explicit_exported = cattrs.get("exported")
                is_exported = (
                    explicit_exported
                    if isinstance(explicit_exported, bool)
                    else bool(closed["has_intent_filter"])
                )
                entry = {
                    "type": ctag,
                    "name": cname,
                    "exported": is_exported,
                    "has_intent_filter": bool(closed["has_intent_filter"]),
                }
                bucket_map = {
                    "activity": "activities",
                    "activity-alias": "activities",
                    "service": "services",
                    "receiver": "receivers",
                    "provider": "providers",
                }
                out["components"][bucket_map[ctag]].append(entry)
                if is_exported:
                    out["exported_components"].append(entry)

        pos += csize

    out["permissions"] = sorted(permissions_seen)
    out["high_risk_permissions"] = [p for p in out["permissions"] if p in _HIGH_RISK_PERMISSIONS]
    out["parsed"] = bool(strings or out["package"])
    return out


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


def _inspect_dex_bytes(name: str, data: bytes, *, max_classes: int = 80, max_strings: int = 80) -> dict[str, Any]:
    """Parse DEX header + bounded sample of class names and high-signal strings."""
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return {"name": name, "valid_dex": False, "size": len(data)}
    version = data[4:7].decode("ascii", errors="replace")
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
    """Pure-Python static triage of an Android APK archive."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"APK file not found: {target}")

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
                manifest_info = _parse_axml_manifest(zf.read(m_info))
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
            dex_files.append(_inspect_dex_bytes(zi.filename, zf.read(zi)))

        # Inspect native .so libraries
        so_entries = [zi for zi in infos if zi.filename.startswith("lib/") and zi.filename.endswith(".so")]
        native_libs: list[dict[str, Any]] = []
        abis: set[str] = set()
        for zi in so_entries[:64]:
            parts = zi.filename.split("/")
            if len(parts) >= 3:
                abis.add(parts[1])
            if zi.file_size <= _MAX_SO_SCAN_BYTES:
                native_libs.append(_inspect_so_header(zi.filename, zf.read(zi)))
            else:
                with zf.open(zi, "r") as sf:
                    native_libs.append(_inspect_so_header(zi.filename, sf.read(_MAX_SO_SCAN_BYTES)))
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
