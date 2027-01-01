"""Zero-dependency pure-Python static APK / AXML / DEX / native-lib triage engine.

Designed for offline, emulator-free Android triage: parses APK ZIP entries,
Android binary XML (`AndroidManifest.xml`), standalone or bundled DEX
headers/class/string samples, native `.so` ABI inventory + JNI hints, signing
metadata (v1/v2/v3), and known Android packer / framework signatures.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .._binary import redact_url_and_token_secrets, u32_le as _u32
from ._axml import (
    _HIGH_RISK_PERMISSIONS as _HIGH_RISK_PERMISSIONS,
    _parse_axml_manifest as _parse_axml_manifest,
)

_MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_MAX_DEX_READ_BYTES = 16 * 1024 * 1024
_MAX_SO_SCAN_BYTES = 8 * 1024 * 1024
_MAX_FLUTTER_SO_BYTES = 32 * 1024 * 1024
_MAX_IL2CPP_META_BYTES = 32 * 1024 * 1024
_MAX_APK_DECOMP_BUDGET = 128 * 1024 * 1024
_MAX_XAPK_DECOMP_BUDGET = 256 * 1024 * 1024
_MAX_NESTED_APK_BYTES = 64 * 1024 * 1024
_MAX_SPLIT_APKS = 16
_MAX_XAPK_MANIFEST_BYTES = 1024 * 1024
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


def _read_zip_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int,
    budget: list[int] | None = None,
) -> tuple[bytes | None, bool, str]:
    """Read at most `max_bytes` safely, tracking cumulative decompression budget & ZIP errors."""
    eff_cap = max_bytes
    if budget is not None:
        if budget[0] <= 0:
            return None, True, "cumulative decompression budget exhausted"
        eff_cap = min(max_bytes, budget[0])
    try:
        with zf.open(info, "r") as fh:
            blob = fh.read(eff_cap + 1)
    except (RuntimeError, NotImplementedError, zlib.error, zipfile.BadZipFile, EOFError, OSError) as exc:
        return None, False, str(exc)
    if budget is not None:
        budget[0] = max(0, budget[0] - min(len(blob), eff_cap))
    if len(blob) > eff_cap:
        return blob[:eff_cap], True, ""
    return blob, False, ""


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
            interesting_strings.append(redact_url_and_token_secrets(s)[:200])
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
    jni_exports_set: set[str] = set()
    for m in re.finditer(rb"Java_[A-Za-z0-9_]{4,120}", data):
        jni_exports_set.add(m.group(0).decode("ascii", errors="replace"))
        if len(jni_exports_set) >= 30:
            break
    info: dict[str, Any] = {
        "path": name,
        "abi": abi,
        "size": len(data),
        "valid_elf": False,
        "bits": None,
        "arch": "",
        "has_jni_onload": b"JNI_OnLoad" in data,
        "java_jni_exports": sorted(jni_exports_set),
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


def _has_apk_sig_block_v2_v3_bytes(data: bytes) -> bool:
    """Detect APK Signing Block v2/v3 magic in-memory before the ZIP EOCD."""
    size = len(data)
    if size < 24:
        return False
    tail = data[max(0, size - 65_558) :]
    eocd_idx = tail.rfind(b"PK\x05\x06")
    if eocd_idx < 0 or eocd_idx + 20 > len(tail):
        return False
    cd_offset = struct.unpack_from("<I", tail, eocd_idx + 16)[0]
    if cd_offset < 24 or cd_offset > size:
        return False
    return data[cd_offset - 16 : cd_offset] == _APK_SIG_BLOCK_MAGIC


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


def _merge_named_indicators(
    target: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
) -> None:
    by_name = {str(item["name"]): item for item in target}
    for item in incoming:
        label = str(item["name"])
        if label not in by_name:
            copied = {"name": label, "matched_indicators": list(item.get("matched_indicators") or [])}
            target.append(copied)
            by_name[label] = copied
        else:
            existing = by_name[label]["matched_indicators"]
            for ind in item.get("matched_indicators") or []:
                if ind not in existing:
                    existing.append(ind)


def _inspect_apk_zip(
    zf: zipfile.ZipFile,
    *,
    has_v2_v3: bool,
    dex_prefix: str = "",
    decomp_budget: list[int] | None = None,
) -> dict[str, Any]:
    """Parse a single APK ZIP container (standalone or nested inside XAPK)."""
    budget = decomp_budget if decomp_budget is not None else [_MAX_APK_DECOMP_BUDGET]
    unknowns: list[dict[str, str]] = []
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
            manifest_bytes, m_exceeded, m_err = _read_zip_bounded(zf, m_info, _MAX_MANIFEST_BYTES, budget)
            if m_err:
                unknowns.append({"scope": "manifest", "detail": f"AndroidManifest.xml unreadable: {m_err}"})
            elif m_exceeded or manifest_bytes is None:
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

    dex_entries = [zi for zi in infos if zi.filename.endswith(".dex")]
    dex_files: list[dict[str, Any]] = []
    for zi in dex_entries[:16]:
        display_name = f"{dex_prefix}:{zi.filename}" if dex_prefix else zi.filename
        if zi.file_size > _MAX_DEX_READ_BYTES:
            dex_files.append({"name": display_name, "valid_dex": False, "size": zi.file_size, "skipped": "size_cap"})
            unknowns.append({"scope": "dex", "detail": f"{display_name} exceeded {_MAX_DEX_READ_BYTES} bytes cap"})
            continue
        dex_bytes, dex_exceeded, dex_err = _read_zip_bounded(zf, zi, _MAX_DEX_READ_BYTES, budget)
        if dex_err:
            dex_files.append({"name": display_name, "valid_dex": False, "size": zi.file_size, "skipped": "unreadable"})
            unknowns.append({"scope": "dex", "detail": f"{display_name} unreadable: {dex_err}"})
            continue
        if dex_exceeded or dex_bytes is None:
            dex_files.append({"name": display_name, "valid_dex": False, "size": zi.file_size, "skipped": "size_cap"})
            unknowns.append({"scope": "dex", "detail": f"{display_name} exceeded {_MAX_DEX_READ_BYTES} bytes cap"})
            continue
        dex_files.append(_inspect_dex_bytes(display_name, dex_bytes))

    so_entries = [zi for zi in infos if zi.filename.startswith("lib/") and zi.filename.endswith(".so")]
    native_libs: list[dict[str, Any]] = []
    abis: set[str] = set()
    flutter_snapshot: dict[str, Any] | None = None
    for zi in so_entries[:64]:
        parts = zi.filename.split("/")
        if len(parts) >= 3:
            abis.add(parts[1])
        is_libapp = zi.filename.lower().endswith("/libapp.so")
        so_cap = _MAX_FLUTTER_SO_BYTES if is_libapp else _MAX_SO_SCAN_BYTES
        so_bytes, so_exceeded, so_err = _read_zip_bounded(zf, zi, so_cap, budget)
        if so_err or so_bytes is None:
            unknowns.append({"scope": "native", "detail": f"{zi.filename} unreadable: {so_err}"})
            continue
        native_libs.append(_inspect_so_header(zi.filename, so_bytes[:_MAX_SO_SCAN_BYTES]))
        if zi.file_size > so_cap or so_exceeded:
            unknowns.append(
                {"scope": "native", "detail": f"{zi.filename} truncated to {so_cap} bytes for static scan"}
            )
        if flutter_snapshot is None and is_libapp:
            from .il2cpp import inspect_il2cpp_metadata_bytes

            try:
                dart_res = inspect_il2cpp_metadata_bytes(so_bytes, name=zi.filename)
                if dart_res.get("is_flutter_snapshot"):
                    flutter_snapshot = {
                        "source_entry": f"{dex_prefix}:{zi.filename}" if dex_prefix else zi.filename,
                        **(dart_res.get("flutter_snapshot") or {}),
                        "urls": dart_res.get("urls") or [],
                    }
                    unknowns.extend(dart_res.get("unknowns") or [])
            except ValueError:
                pass

    # Also check any libapp.so beyond the first 64 .so entries
    if flutter_snapshot is None and len(so_entries) > 64:
        for zi in so_entries[64:]:
            if not zi.filename.lower().endswith("/libapp.so"):
                continue
            so_bytes, _so_exc, so_err = _read_zip_bounded(zf, zi, _MAX_FLUTTER_SO_BYTES, budget)
            if so_err or so_bytes is None:
                continue
            from .il2cpp import inspect_il2cpp_metadata_bytes

            try:
                dart_res = inspect_il2cpp_metadata_bytes(so_bytes, name=zi.filename)
                if dart_res.get("is_flutter_snapshot"):
                    flutter_snapshot = {
                        "source_entry": f"{dex_prefix}:{zi.filename}" if dex_prefix else zi.filename,
                        **(dart_res.get("flutter_snapshot") or {}),
                        "urls": dart_res.get("urls") or [],
                    }
                    unknowns.extend(dart_res.get("unknowns") or [])
                    break
            except ValueError:
                continue

    il2cpp_metadata: dict[str, Any] | None = None
    meta_candidates = [zi for zi in infos if zi.filename.lower().endswith("global-metadata.dat")]
    meta_candidates.sort(
        key=lambda zi: (
            0 if zi.filename.lower() == "assets/bin/data/managed/metadata/global-metadata.dat" else 1,
            -zi.file_size,
        )
    )
    for meta_entry in meta_candidates[:4]:
        from .il2cpp import inspect_il2cpp_metadata_bytes

        if meta_entry.file_size > _MAX_IL2CPP_META_BYTES:
            unknowns.append(
                {
                    "scope": "il2cpp_metadata",
                    "detail": f"{meta_entry.filename} exceeded {_MAX_IL2CPP_META_BYTES} bytes cap",
                }
            )
            continue
        meta_bytes, meta_exceeded, meta_err = _read_zip_bounded(zf, meta_entry, _MAX_IL2CPP_META_BYTES, budget)
        if meta_err or meta_bytes is None:
            unknowns.append({"scope": "il2cpp_metadata", "detail": f"{meta_entry.filename} unreadable: {meta_err}"})
            continue
        if meta_exceeded:
            unknowns.append(
                {
                    "scope": "il2cpp_metadata",
                    "detail": f"{meta_entry.filename} exceeded {_MAX_IL2CPP_META_BYTES} bytes cap",
                }
            )
            continue
        try:
            il2cpp_res = inspect_il2cpp_metadata_bytes(meta_bytes, name=meta_entry.filename)
            il2cpp_metadata = {
                "source_entry": f"{dex_prefix}:{meta_entry.filename}" if dex_prefix else meta_entry.filename,
                "is_il2cpp_metadata": bool(il2cpp_res.get("is_il2cpp_metadata")),
                "encrypted_or_obfuscated": bool(il2cpp_res.get("encrypted_or_obfuscated")),
                "metadata_version": il2cpp_res.get("metadata_version"),
                "counts": il2cpp_res.get("counts") or {},
                "user_assemblies": il2cpp_res.get("user_assemblies") or [],
                "suspicious_methods": (il2cpp_res.get("suspicious_methods") or [])[:40],
                "high_signal_literals": (il2cpp_res.get("high_signal_literals") or [])[:40],
                "urls": il2cpp_res.get("urls") or [],
                "ips": il2cpp_res.get("ips") or [],
            }
            unknowns.extend(il2cpp_res.get("unknowns") or [])
            break
        except ValueError:
            continue

    v1_certs = [
        (f"{dex_prefix}:{n}" if dex_prefix else n)
        for n in names
        if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
    ]

    return {
        "names": names,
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
        "il2cpp_metadata": il2cpp_metadata,
        "flutter_snapshot": flutter_snapshot,
        "unknowns": unknowns,
    }


def _parse_xapk_manifest_json(zf: zipfile.ZipFile, infos: list[zipfile.ZipInfo]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    unknowns: list[dict[str, str]] = []
    mj_info = next((zi for zi in infos if zi.filename == "manifest.json"), None)
    if mj_info is None:
        return {}, unknowns
    raw, exceeded, err = _read_zip_bounded(zf, mj_info, _MAX_XAPK_MANIFEST_BYTES)
    if err or raw is None:
        unknowns.append({"scope": "xapk_manifest", "detail": f"manifest.json unreadable: {err}"})
        return {}, unknowns
    if exceeded:
        unknowns.append({"scope": "xapk_manifest", "detail": f"manifest.json exceeded {_MAX_XAPK_MANIFEST_BYTES} bytes cap"})
        return {}, unknowns
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        unknowns.append({"scope": "xapk_manifest", "detail": "manifest.json could not be parsed as JSON"})
        return {}, unknowns
    if not isinstance(parsed, dict):
        return {}, unknowns
    summary: dict[str, Any] = {}
    for key in (
        "xapk_version",
        "package_name",
        "name",
        "version_name",
        "version_code",
        "min_sdk_version",
        "target_sdk_version",
        "permissions",
        "expansions",
        "split_apks",
    ):
        if key in parsed:
            summary[key] = parsed[key]
    return summary, unknowns


def _safe_int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _inspect_xapk_bundle(
    zf: zipfile.ZipFile,
    target: Path,
    sha256_hex: str,
    infos: list[zipfile.ZipInfo],
    nested_apk_infos: list[zipfile.ZipInfo],
    suspicious_zip_paths: list[str],
    initial_unknowns: list[dict[str, str]],
) -> dict[str, Any]:
    """Aggregate manifest, DEX, native libs, signing, and signatures across split APKs in an XAPK."""
    unknowns = list(initial_unknowns)
    xapk_manifest, mj_unknowns = _parse_xapk_manifest_json(zf, infos)
    unknowns.extend(mj_unknowns)
    pkg_hint = str(xapk_manifest.get("package_name") or "").strip().lower()

    def _split_sort_key(zi: zipfile.ZipInfo) -> tuple[int, str]:
        base = Path(zi.filename).name.lower()
        if base == "base.apk" or (pkg_hint and base == f"{pkg_hint}.apk"):
            return (0, base)
        if not base.startswith(("config.", "split_")):
            return (1, base)
        return (2, base)

    ordered = sorted(nested_apk_infos, key=_split_sort_key)
    if len(ordered) > _MAX_SPLIT_APKS:
        unknowns.append(
            {"scope": "archive", "detail": f"XAPK contains {len(ordered)} nested APKs; scanned first {_MAX_SPLIT_APKS}"}
        )
        ordered = ordered[:_MAX_SPLIT_APKS]

    primary_manifest: dict[str, Any] = {"parsed": False}
    combined_dex: list[dict[str, Any]] = []
    combined_libs: list[dict[str, Any]] = []
    combined_abis: set[str] = set()
    combined_packers: list[dict[str, Any]] = []
    combined_frameworks: list[dict[str, Any]] = []
    il2cpp_metadata: dict[str, Any] | None = None
    flutter_snapshot: dict[str, Any] | None = None
    v1_certs: list[str] = []
    has_v2_v3 = False
    split_names: list[str] = []

    xapk_budget = [_MAX_XAPK_DECOMP_BUDGET]
    for zi in ordered:
        split_name = zi.filename
        split_names.append(split_name)
        raw, exceeded, err = _read_zip_bounded(zf, zi, _MAX_NESTED_APK_BYTES, xapk_budget)
        if err or raw is None:
            unknowns.append({"scope": "split_apk", "detail": f"{split_name} unreadable: {err}"})
            continue
        if exceeded:
            unknowns.append(
                {"scope": "split_apk", "detail": f"{split_name} exceeded {_MAX_NESTED_APK_BYTES} bytes cap"}
            )
            continue
        split_v2_v3 = _has_apk_sig_block_v2_v3_bytes(raw)
        try:
            with zipfile.ZipFile(io.BytesIO(raw), "r") as inner_zf:
                res = _inspect_apk_zip(inner_zf, has_v2_v3=split_v2_v3, dex_prefix=split_name, decomp_budget=xapk_budget)
        except (zipfile.BadZipFile, ValueError, OSError, RuntimeError, zlib.error):
            unknowns.append(
                {"scope": "split_apk", "detail": f"{split_name} is not a valid nested APK archive"}
            )
            continue

        suspicious_zip_paths.extend(f"{split_name}:{p}" for p in res["suspicious_zip_paths"])
        if not primary_manifest.get("parsed") and (res["manifest"] or {}).get("parsed"):
            primary_manifest = res["manifest"]
        combined_dex.extend(res["dex_files"])
        combined_libs.extend(res["native_libs"])
        combined_abis.update(res["abis"])
        _merge_named_indicators(combined_packers, res["packers"])
        _merge_named_indicators(combined_frameworks, res["frameworks"])
        if il2cpp_metadata is None and res.get("il2cpp_metadata") is not None:
            il2cpp_metadata = res["il2cpp_metadata"]
        if flutter_snapshot is None and res.get("flutter_snapshot") is not None:
            flutter_snapshot = res["flutter_snapshot"]
        v1_certs.extend(res["signing"]["v1_cert_entries"])
        if res["signing"]["v2_or_v3_sig_block"]:
            has_v2_v3 = True
        for unk in res["unknowns"]:
            if unk.get("scope") == "manifest" and primary_manifest.get("parsed"):
                continue
            unknowns.append({"scope": unk.get("scope", "split_apk"), "detail": f"[{split_name}] {unk.get('detail', '')}"})

    if not primary_manifest.get("parsed") and xapk_manifest:
        raw_perms = xapk_manifest.get("permissions")
        perms = sorted({p.strip() for p in raw_perms if isinstance(p, str) and p.strip()}) if isinstance(raw_perms, list) else []
        pkg = str(xapk_manifest.get("package_name") or "").strip()
        primary_manifest = {
            "parsed": bool(pkg),
            "package": pkg,
            "version_name": str(xapk_manifest.get("version_name") or ""),
            "version_code": _safe_int_or_none(xapk_manifest.get("version_code")),
            "min_sdk": _safe_int_or_none(xapk_manifest.get("min_sdk_version")),
            "target_sdk": _safe_int_or_none(xapk_manifest.get("target_sdk_version")),
            "application_name": "",
            "debuggable": False,
            "allow_backup": None,
            "uses_cleartext_traffic": None,
            "permissions": perms,
            "high_risk_permissions": [p for p in perms if p in _HIGH_RISK_PERMISSIONS],
            "components": {"activities": [], "services": [], "receivers": [], "providers": []},
            "exported_components": [],
        }

    out: dict[str, Any] = {
        "is_apk": True,
        "is_dex": False,
        "format": "xapk",
        "path": str(target),
        "name": target.name,
        "size": target.stat().st_size,
        "sha256": sha256_hex,
        "entry_count": len(infos),
        "split_apks": split_names,
        "suspicious_zip_paths": suspicious_zip_paths,
        "manifest": primary_manifest,
        "signing": {
            "v1_cert_entries": v1_certs,
            "v2_or_v3_sig_block": has_v2_v3,
        },
        "packers": combined_packers,
        "frameworks": combined_frameworks,
        "abis": sorted(combined_abis),
        "dex_files": combined_dex,
        "native_libs": combined_libs,
        "unknowns": unknowns,
    }
    if xapk_manifest:
        out["xapk_manifest"] = xapk_manifest
    if il2cpp_metadata is not None:
        out["il2cpp_metadata"] = il2cpp_metadata
    if flutter_snapshot is not None:
        out["flutter_snapshot"] = flutter_snapshot
    return out


def inspect_apk(path: str | Path) -> dict[str, Any]:
    """Pure-Python static triage of an Android APK, XAPK split bundle, or standalone DEX file."""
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
    sha256_hex = sha256_hash.hexdigest()

    if not zipfile.is_zipfile(target):
        raise ValueError(f"not a valid ZIP/APK archive: {target}")

    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            outer_unknowns: list[dict[str, str]] = []
            if len(infos) > _MAX_ZIP_ENTRIES:
                outer_unknowns.append(
                    {"scope": "archive", "detail": f"Archive contains {len(infos)} entries; scanned first {_MAX_ZIP_ENTRIES}"}
                )
                infos = infos[:_MAX_ZIP_ENTRIES]

            names = [zi.filename for zi in infos]
            suspicious_zip_paths = [n for n in names if ".." in Path(n).parts or n.startswith(("/", "\\"))]
            nested_apk_infos = [
                zi
                for zi in infos
                if zi.filename.lower().endswith(".apk")
                and ".." not in Path(zi.filename).parts
                and not zi.filename.startswith(("/", "\\"))
            ]
            if "AndroidManifest.xml" not in names and nested_apk_infos:
                return _inspect_xapk_bundle(
                    zf,
                    target,
                    sha256_hex,
                    infos,
                    nested_apk_infos,
                    suspicious_zip_paths,
                    outer_unknowns,
                )

            res = _inspect_apk_zip(zf, has_v2_v3=_has_apk_sig_block_v2_v3(target))
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError) as exc:
        raise ValueError(f"invalid or corrupted ZIP/APK archive {target}: {exc}") from exc

    out = {
        "is_apk": True,
        "is_dex": False,
        "format": "apk",
        "path": str(target),
        "name": target.name,
        "size": target.stat().st_size,
        "sha256": sha256_hex,
        "entry_count": len(res["names"]),
        "suspicious_zip_paths": res["suspicious_zip_paths"],
        "manifest": res["manifest"],
        "signing": res["signing"],
        "packers": res["packers"],
        "frameworks": res["frameworks"],
        "abis": res["abis"],
        "dex_files": res["dex_files"],
        "native_libs": res["native_libs"],
        "unknowns": res["unknowns"],
    }
    if res.get("il2cpp_metadata") is not None:
        out["il2cpp_metadata"] = res["il2cpp_metadata"]
    if res.get("flutter_snapshot") is not None:
        out["flutter_snapshot"] = res["flutter_snapshot"]
    return out
