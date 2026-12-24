"""Zero-dependency Android binary XML (AXML) manifest decoder."""

from __future__ import annotations

import re
import struct
from typing import Any

from .._binary import u16_le as _u16, u32_le as _u32

# AXML chunk types
_RES_XML_TYPE = 0x0003
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103

_ANDROID_ATTR_RES_IDS: dict[int, str] = {
    0x01010003: "name",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
}

# AXML attribute value types
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_COMPONENT_TAGS: frozenset[str] = frozenset({"activity", "activity-alias", "service", "receiver", "provider"})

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
        min_m = re.search(r'minSdkVersion="(\d+)"', text)
        out["min_sdk"] = int(min_m.group(1)) if min_m else None
        tgt_m = re.search(r'targetSdkVersion="(\d+)"', text)
        out["target_sdk"] = int(tgt_m.group(1)) if tgt_m else None
        app_m = re.search(r'<application\b[^>]*\b(?:android:)?name="([^"]+)"', text)
        if app_m:
            out["application_name"] = app_m.group(1)
        backup_m = re.search(r'allowBackup="(true|false)"', text)
        if backup_m:
            out["allow_backup"] = backup_m.group(1) == "true"
        clear_m = re.search(r'usesCleartextTraffic="(true|false)"', text)
        if clear_m:
            out["uses_cleartext_traffic"] = clear_m.group(1) == "true"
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
    res_ids: list[int] = []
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
        elif ctype == _RES_XML_RESOURCE_MAP_TYPE and cheader >= 8:
            count = min((csize - cheader) // 4, 4096)
            res_start = pos + cheader
            res_ids = [
                _u32(data, res_start + i * 4)
                for i in range(count)
                if res_start + i * 4 + 4 <= pos + csize
            ]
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
                    attr_name_idx = _i32(data, ap + 4)
                    aname = _str_at(attr_name_idx)
                    if 0 <= attr_name_idx < len(res_ids) and res_ids[attr_name_idx] in _ANDROID_ATTR_RES_IDS:
                        aname = _ANDROID_ATTR_RES_IDS[res_ids[attr_name_idx]]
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
