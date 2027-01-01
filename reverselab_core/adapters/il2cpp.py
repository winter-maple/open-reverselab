"""Zero-dependency Unity IL2CPP `global-metadata.dat` & Flutter Dart AOT snapshot analyzer.

Pure-Python static triage for mobile/desktop game & cross-platform app runtimes:
  - Unity IL2CPP `global-metadata.dat` (metadata versions v16-v31):
      * Header validation (`0xFAB11BAF` sanity + version) & encrypted/custom-header detection
      * String literal table (`Il2CppStringLiteral` + UTF-8 literal pool) with automatic
        order verification (`(length, dataIndex)` vs `(dataIndex, length)`)
      * Assembly/image inventory (`*.dll`, splitting user assemblies vs Unity/System)
      * Type definitions (`Namespace.TypeName`) & Method definitions (`Type::Method`)
        with version-aware validated stride probing across v21-v31
      * High-signal URL, IPv4, crypto/auth/anti-cheat method & literal extraction
  - Flutter Dart AOT Snapshot (`libapp.so`, iOS `App`, or standalone snapshot):
      * Dart VM snapshot header (`0xF5F5DCDC`), kind (`FullAOT`, `FullJIT`, etc.),
        32-hex engine version hash, and runtime feature flags (`product`, `null-safety`,
        `compressed-pointers`, ABI/architecture)
      * Embedded `package:<pkg>/<path>.dart` user vs framework library URI recovery
      * High-signal endpoints & TLS/BoringSSL pinning hints
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from .._binary import (
    DART_SNAPSHOT_MAGIC,
    IL2CPP_METADATA_MAGIC,
    redact_url_and_token_secrets,
    sha256_bytes,
    shannon_entropy,
    u32_le,
    u64_le,
)

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_DART_SCAN_BYTES = 32 * 1024 * 1024
_MAX_LITERALS_SCAN = 50_000
_MAX_LITERALS_RETURN = 120
_MAX_TYPES_SCAN = 40_000
_MAX_TYPES_RETURN = 150
_MAX_METHODS_SCAN = 60_000
_MAX_METHODS_RETURN = 150
_MAX_STRING_POOL_SCAN = 128_000

_DART_SNAPSHOT_KINDS: dict[int, str] = {
    0: "Full",
    1: "FullCore",
    2: "FullJIT",
    3: "FullAOT",
    4: "Message",
    5: "None",
}

_FRAMEWORK_ASM_PREFIXES: tuple[str, ...] = (
    "unityengine",
    "unity.",
    "system",
    "mscorlib",
    "mono.",
    "microsoft.",
    "netstandard",
    "__generated",
    "textmeshpro",
    "cinemachine",
    "newtonsoft.",
)

_FLUTTER_FRAMEWORK_PKGS: frozenset[str] = frozenset(
    {
        "flutter",
        "flutter_web_plugins",
        "vector_math",
        "collection",
        "meta",
        "typed_data",
        "async",
        "characters",
        "material_color_utilities",
        "sky_engine",
        "path",
        "clock",
        "matcher",
        "stack_trace",
        "term_glyph",
        "boolean_selector",
        "source_span",
        "string_scanner",
        "stream_channel",
    }
)

_SECURITY_SYMBOL_KEYWORDS: tuple[str, ...] = (
    "decrypt",
    "encrypt",
    "cipher",
    "aes",
    "rsa",
    "hmac",
    "sha256",
    "rc4",
    "chacha",
    "xor",
    "license",
    "auth",
    "token",
    "verify",
    "signature",
    "signing",
    "ssl",
    "tls",
    "pinning",
    "certificate",
    "anticheat",
    "anti_cheat",
    "tamper",
    "rootcheck",
    "jailbreak",
    "frida",
    "debugger",
    "hook",
    "cheat",
    "purchase",
    "iap",
    "billing",
    "c2",
    "beacon",
    "exfil",
    "implant",
    "shellcode",
)

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,240}")
_CTRL_OR_SURR_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IDENT_RE = re.compile(r"^[A-Za-z_<>`$.][A-Za-z0-9_<>`$.\[\], +\-/]{0,160}$")
_NS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.`<>]{0,160}$")
_DART_PKG_URI_RE = re.compile(rb"package:([a-zA-Z0-9_]{1,64})/([a-zA-Z0-9_./-]{1,160}\.dart)")
_DART_VERSION_RE = re.compile(rb"\b([23]\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)\s+\((?:stable|beta|dev)\)")
_DART_HEX32_RE = re.compile(rb"^[0-9a-f]{32}$")
_DART_FEATURE_RE = re.compile(rb"^[a-zA-Z0-9_ -]{4,240}$")
_BORINGSSL_HINTS: tuple[bytes, ...] = (
    b"ssl_client",
    b"ssl_crypto_x509_session_verify_cert_chain",
    b"BoringSSL",
    b"CERTIFICATE_VERIFY_FAILED",
    b"badCertificateCallback",
    b"SecurityContext",
)


def _clean_text(text: str, *, max_len: int = 240) -> str:
    # Pre-slice before C-level control/surrogate scrubbing and credential redaction
    pre = text[: max_len * 2] if max_len > 0 else text
    cleaned = _CTRL_OR_SURR_RE.sub("", pre)
    cleaned = redact_url_and_token_secrets(cleaned)
    return cleaned[:max_len] if max_len > 0 else cleaned


def _read_pool_cstr(data: bytes, pool_off: int, pool_end: int, index: int) -> str | None:
    if index < 0:
        return None
    pos = pool_off + index
    if pos < pool_off or pos >= pool_end:
        return None
    nul = data.find(b"\x00", pos, min(pool_end, pos + 256))
    if nul < 0:
        return None
    raw = data[pos:nul]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text


def _is_user_assembly(name: str) -> bool:
    low = name.lower()
    if not low.endswith((".dll", ".exe", ".netmodule")):
        return False
    return not any(low.startswith(pref) for pref in _FRAMEWORK_ASM_PREFIXES)


def _is_security_interesting(name: str) -> bool:
    low = name.lower()
    return any(kw in low for kw in _SECURITY_SYMBOL_KEYWORDS)


def _is_interesting_literal(text: str) -> bool:
    if len(text) < 4:
        return False
    if _URL_RE.search(text) or _IPV4_RE.search(text):
        return True
    low = text.lower()
    return any(
        tok in low
        for tok in (
            "http",
            "aes",
            "rsa",
            "hmac",
            "bearer ",
            "authorization",
            "api_key",
            "apikey",
            "secret",
            "password",
            "token",
            "license",
            "debug",
            "frida",
            "root",
            "select ",
            "insert ",
            "-----begin ",
            "key=",
            "iv=",
        )
    )


def _parse_string_literals(
    data: bytes,
    lit_off: int,
    lit_size: int,
    lit_data_off: int,
    lit_data_size: int,
) -> tuple[int, list[str], list[str], list[str], list[str]]:
    """Parse `Il2CppStringLiteral` entries; auto-detects `(length, dataIndex)` vs `(dataIndex, length)`."""
    if lit_off <= 0 or lit_size < 8 or lit_data_off <= 0 or lit_data_size <= 0:
        return 0, [], [], [], []
    if lit_off + lit_size > len(data) or lit_data_off + lit_data_size > len(data):
        return 0, [], [], [], []

    total_count = lit_size // 8
    probe_n = min(total_count, 64)
    if probe_n == 0:
        return 0, [], [], [], []

    # Score both field orders using bounds + monotonic adjacency checks
    score_len_first = 0
    score_idx_first = 0
    pairs: list[tuple[int, int]] = []
    for i in range(probe_n):
        a, b = struct.unpack_from("<II", data, lit_off + i * 8)
        pairs.append((a, b))

    for i, (a, b) in enumerate(pairs):
        if a <= 65_536 and b <= lit_data_size and b + a <= lit_data_size:
            score_len_first += 1
            if i == 0 and b == 0:
                score_len_first += 3
            if i + 1 < len(pairs) and pairs[i + 1][1] == b + a:
                score_len_first += 2
        if b <= 65_536 and a <= lit_data_size and a + b <= lit_data_size:
            score_idx_first += 1
            if i == 0 and a == 0:
                score_idx_first += 3
            if i + 1 < len(pairs) and pairs[i + 1][0] == a + b:
                score_idx_first += 2

    length_first = score_len_first >= score_idx_first

    scan_n = min(total_count, _MAX_LITERALS_SCAN)
    high_signal: list[str] = []
    sample_literals: list[str] = []
    urls: list[str] = []
    ips: list[str] = []
    seen_high: set[str] = set()
    seen_sample: set[str] = set()
    seen_urls: set[str] = set()
    seen_ips: set[str] = set()

    seen_slices: set[tuple[int, int]] = set()
    for i in range(scan_n):
        a, b = struct.unpack_from("<II", data, lit_off + i * 8)
        length, data_idx = (a, b) if length_first else (b, a)
        if length == 0 or length > 8192 or data_idx + length > lit_data_size:
            continue
        slice_key = (data_idx, length)
        if slice_key in seen_slices:
            continue
        seen_slices.add(slice_key)
        raw = data[lit_data_off + data_idx : lit_data_off + data_idx + length]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        # Extract URLs/IPs from full sanitized literal (up to 8192 chars) before truncating display string to 240
        full_sanitized = _clean_text(text, max_len=8192)
        if not full_sanitized:
            continue
        for m in _URL_RE.findall(full_sanitized):
            if m not in seen_urls and len(urls) < 60:
                seen_urls.add(m)
                urls.append(m)
        for ip in _IPV4_RE.findall(full_sanitized):
            if ip not in seen_ips and len(ips) < 40:
                seen_ips.add(ip)
                ips.append(ip)
        cleaned = full_sanitized[:240]
        if _is_interesting_literal(full_sanitized):
            if cleaned not in seen_high and len(high_signal) < _MAX_LITERALS_RETURN:
                seen_high.add(cleaned)
                high_signal.append(cleaned)
        elif len(sample_literals) < 40 and len(cleaned) >= 4 and cleaned not in seen_sample:
            seen_sample.add(cleaned)
            sample_literals.append(cleaned)

    combined = high_signal + [s for s in sample_literals if s not in seen_high][: max(0, 40 - len(high_signal))]
    return total_count, combined[:_MAX_LITERALS_RETURN], high_signal, urls, ips


def _probe_images_table(
    data: bytes,
    str_off: int,
    str_end: int,
    version: int,
) -> tuple[list[dict[str, Any]], int]:
    """Locate and decode `Il2CppImageDefinition` entries across v21-v31 header layouts."""
    candidate_header_slots = [0xA8, 0xB0, 0xB8] if version >= 25 else [0xB0, 0xA8, 0xB8]
    candidate_strides = (40, 36, 32, 28, 24, 44, 48)
    best_images: list[dict[str, Any]] = []
    best_stride = 0
    best_score = 0

    for slot in candidate_header_slots:
        if slot + 8 > len(data):
            continue
        tbl_off = u32_le(data, slot)
        tbl_size = u32_le(data, slot + 4)
        if tbl_off <= 0 or tbl_size < 24 or tbl_off + tbl_size > len(data):
            continue
        for stride in candidate_strides:
            if tbl_size % stride != 0:
                continue
            count = tbl_size // stride
            if count <= 0 or count > 4096:
                continue
            valid = 0
            dll_hits = 0
            parsed: list[dict[str, Any]] = []
            for i in range(min(count, 256)):
                ep = tbl_off + i * stride
                name_idx = struct.unpack_from("<i", data, ep)[0]
                name = _read_pool_cstr(data, str_off, str_end, name_idx)
                if not name or not _IDENT_RE.match(name):
                    continue
                valid += 1
                if name.lower().endswith((".dll", ".exe", ".netmodule")):
                    dll_hits += 1
                type_start = struct.unpack_from("<i", data, ep + 8)[0] if stride >= 16 else -1
                type_count = u32_le(data, ep + 12) if stride >= 16 else 0
                parsed.append(
                    {
                        "name": name,
                        "is_user_assembly": _is_user_assembly(name),
                        "type_start": type_start,
                        "type_count": type_count,
                    }
                )
            sample_n = min(count, 256)
            if sample_n > 0 and dll_hits >= max(1, int(sample_n * 0.6)):
                score = dll_hits * 4 + valid
                if score > best_score:
                    best_score = score
                    best_images = parsed
                    best_stride = stride

    if best_images:
        return best_images, best_stride

    # Fallback: harvest `.dll` entries directly from the `#string` pool
    fallback: list[dict[str, Any]] = []
    seen: set[str] = set()
    pos = str_off
    scanned = 0
    while pos < str_end and scanned < _MAX_STRING_POOL_SCAN:
        nul = data.find(b"\x00", pos, min(str_end, pos + 256))
        if nul < 0:
            break
        raw = data[pos:nul]
        pos = nul + 1
        scanned += 1
        if len(raw) < 5 or not raw.lower().endswith(b".dll"):
            continue
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if name not in seen and _IDENT_RE.match(name):
            seen.add(name)
            fallback.append(
                {
                    "name": name,
                    "is_user_assembly": _is_user_assembly(name),
                    "type_start": -1,
                    "type_count": 0,
                }
            )
            if len(fallback) >= 256:
                break
    return fallback, 0


def _probe_type_definitions(
    data: bytes,
    str_off: int,
    str_end: int,
) -> tuple[int, list[dict[str, Any]], int, dict[int, str]]:
    """Decode `Il2CppTypeDefinition` table at header offset `0xA0` with validated stride probing."""
    if 0xA8 > len(data):
        return 0, [], 0, {}
    tbl_off = u32_le(data, 0xA0)
    tbl_size = u32_le(data, 0xA4)
    if tbl_off <= 0 or tbl_size < 64 or tbl_off + tbl_size > len(data):
        return 0, [], 0, {}

    candidate_strides = (88, 92, 96, 100, 104, 108, 84, 80, 112, 76, 72)
    best_stride = 0
    best_score = -1

    for stride in candidate_strides:
        if tbl_size % stride != 0:
            continue
        count = tbl_size // stride
        if count <= 0 or count > 250_000:
            continue
        probe_n = min(count, 64)
        valid = 0
        has_module_zero = False
        for i in range(probe_n):
            ep = tbl_off + i * stride
            name_idx, ns_idx = struct.unpack_from("<ii", data, ep)
            name = _read_pool_cstr(data, str_off, str_end, name_idx)
            ns = _read_pool_cstr(data, str_off, str_end, ns_idx)
            if name is None or ns is None or not name:
                continue
            if not _IDENT_RE.match(name):
                continue
            if ns and not _NS_RE.match(ns):
                continue
            valid += 1
            if i == 0 and name == "<Module>":
                has_module_zero = True
        if probe_n > 0 and valid >= max(1, int(probe_n * 0.75)):
            score = valid * 2 + (10 if has_module_zero else 0)
            if score > best_score:
                best_score = score
                best_stride = stride

    if best_stride <= 0:
        return 0, [], 0, {}

    total_count = tbl_size // best_stride
    scan_n = min(total_count, _MAX_TYPES_SCAN)
    idx_to_full: dict[int, str] = {}
    high_signal: list[dict[str, Any]] = []
    regular: list[dict[str, Any]] = []

    for i in range(scan_n):
        ep = tbl_off + i * best_stride
        name_idx, ns_idx = struct.unpack_from("<ii", data, ep)
        raw_name = _read_pool_cstr(data, str_off, str_end, name_idx)
        raw_ns = _read_pool_cstr(data, str_off, str_end, ns_idx)
        if not raw_name or raw_ns is None:
            continue
        name = _clean_text(raw_name, max_len=160)
        ns = _clean_text(raw_ns, max_len=160)
        if not name:
            continue
        full_name = f"{ns}.{name}" if ns else name
        idx_to_full[i] = full_name
        if name == "<Module>":
            continue
        ns_low = ns.lower()
        is_fw = bool(ns_low and any(ns_low == p or ns_low.startswith(p + ".") for p in ("system", "unity", "unityengine", "mono", "microsoft")))
        entry = {
            "index": i,
            "namespace": ns,
            "name": name,
            "full_name": full_name,
            "is_user_type": not is_fw,
        }
        if _is_security_interesting(full_name) or (not is_fw and len(high_signal) < _MAX_TYPES_RETURN):
            if len(high_signal) < _MAX_TYPES_RETURN:
                high_signal.append(entry)
        elif len(regular) < 40:
            regular.append(entry)

    combined = high_signal + regular[: max(0, _MAX_TYPES_RETURN - len(high_signal))]
    return total_count, combined[:_MAX_TYPES_RETURN], best_stride, idx_to_full


def _probe_method_definitions(
    data: bytes,
    str_off: int,
    str_end: int,
    type_index_map: dict[int, str],
) -> tuple[int, list[dict[str, Any]], list[str], int]:
    """Decode `Il2CppMethodDefinition` table at header offset `0x30` with validated stride probing."""
    if 0x38 > len(data):
        return 0, [], [], 0
    tbl_off = u32_le(data, 0x30)
    tbl_size = u32_le(data, 0x34)
    if tbl_off <= 0 or tbl_size < 28 or tbl_off + tbl_size > len(data):
        return 0, [], [], 0

    candidate_strides = (32, 36, 40, 44, 48, 52, 56, 28)
    best_stride = 0
    best_score = -1

    for stride in candidate_strides:
        if tbl_size % stride != 0:
            continue
        count = tbl_size // stride
        if count <= 0 or count > 1_000_000:
            continue
        probe_n = min(count, 64)
        valid = 0
        type_match = 0
        for i in range(probe_n):
            ep = tbl_off + i * stride
            name_idx, decl_type = struct.unpack_from("<ii", data, ep)
            name = _read_pool_cstr(data, str_off, str_end, name_idx)
            if not name or not _IDENT_RE.match(name):
                continue
            valid += 1
            if decl_type in type_index_map:
                type_match += 1
        if probe_n > 0 and valid >= max(1, int(probe_n * 0.75)):
            score = valid * 2 + type_match
            if score > best_score:
                best_score = score
                best_stride = stride

    if best_stride <= 0:
        return 0, [], [], 0

    total_count = tbl_size // best_stride
    scan_n = min(total_count, _MAX_METHODS_SCAN)
    suspicious_methods: list[str] = []
    seen_susp: set[str] = set()
    sample_methods: list[dict[str, Any]] = []

    for i in range(scan_n):
        ep = tbl_off + i * best_stride
        name_idx, decl_type = struct.unpack_from("<ii", data, ep)
        raw_name = _read_pool_cstr(data, str_off, str_end, name_idx)
        if not raw_name:
            continue
        name = _clean_text(raw_name, max_len=160)
        if not name:
            continue
        decl_name = type_index_map.get(decl_type, "")
        qualified = f"{decl_name}::{name}" if decl_name else name
        is_susp = _is_security_interesting(name) or _is_security_interesting(decl_name)
        if is_susp and qualified not in seen_susp and len(suspicious_methods) < 80:
            seen_susp.add(qualified)
            suspicious_methods.append(qualified)
        if (is_susp or (decl_name and not decl_name.startswith(("System.", "UnityEngine.")))) and (
            len(sample_methods) < _MAX_METHODS_RETURN
        ):
            sample_methods.append(
                {
                    "index": i,
                    "declaring_type": decl_name,
                    "name": name,
                    "qualified": qualified,
                    "security_relevant": is_susp,
                }
            )

    return total_count, sample_methods, suspicious_methods, best_stride


def _parse_il2cpp_metadata(data: bytes, *, name: str) -> dict[str, Any]:
    version = u32_le(data, 4)
    lit_off, lit_size = struct.unpack_from("<II", data, 8)
    lit_data_off, lit_data_size = struct.unpack_from("<II", data, 16)
    str_off, str_size = struct.unpack_from("<II", data, 24)
    str_end = min(len(data), str_off + str_size) if str_off < len(data) else 0

    unknowns: list[dict[str, str]] = []
    if str_off >= len(data) or str_size == 0 or str_off + str_size > len(data):
        unknowns.append(
            {
                "scope": "il2cpp_string_pool",
                "detail": "Metadata string pool offset/size is out of bounds or truncated.",
            }
        )

    lit_count, sample_literals, high_signal_literals, urls, ips = _parse_string_literals(
        data, lit_off, lit_size, lit_data_off, lit_data_size
    )
    images, image_stride = _probe_images_table(data, str_off, str_end, version)
    type_count, types, type_stride, type_map = _probe_type_definitions(data, str_off, str_end)
    method_count, methods, suspicious_methods, method_stride = _probe_method_definitions(
        data, str_off, str_end, type_map
    )

    user_assemblies = [img["name"] for img in images if img.get("is_user_assembly")]

    if type_stride == 0 and len(data) >= 0xA8 and u32_le(data, 0xA4) > 0:
        unknowns.append(
            {
                "scope": "il2cpp_typedefs",
                "detail": (
                    f"Could not match Il2CppTypeDefinition stride for metadata v{version}; "
                    "struct layout may be customized."
                ),
            }
        )
    if method_stride == 0 and len(data) >= 0x38 and u32_le(data, 0x34) > 0:
        unknowns.append(
            {
                "scope": "il2cpp_methods",
                "detail": (
                    f"Could not match Il2CppMethodDefinition stride for metadata v{version}; "
                    "struct layout may be customized."
                ),
            }
        )

    return {
        "is_il2cpp_metadata": True,
        "is_flutter_snapshot": False,
        "encrypted_or_obfuscated": False,
        "format": "il2cpp_metadata",
        "name": name,
        "size": len(data),
        "sha256": sha256_bytes(data),
        "entropy": shannon_entropy(data[: min(len(data), 1024 * 1024)]),
        "metadata_version": version,
        "table_strides": {
            "image_definition": image_stride,
            "type_definition": type_stride,
            "method_definition": method_stride,
        },
        "counts": {
            "string_literals": lit_count,
            "images": len(images),
            "user_assemblies": len(user_assemblies),
            "type_definitions": type_count,
            "method_definitions": method_count,
            "suspicious_methods": len(suspicious_methods),
        },
        "user_assemblies": user_assemblies[:64],
        "images": images[:100],
        "type_definitions": types,
        "method_definitions": methods,
        "suspicious_methods": suspicious_methods,
        "high_signal_literals": high_signal_literals,
        "string_literals": sample_literals,
        "urls": urls,
        "ips": ips,
        "flutter_snapshot": None,
        "unknowns": unknowns,
    }


def _parse_flutter_dart_snapshot(data: bytes, *, name: str) -> dict[str, Any] | None:
    """Locate and parse embedded or standalone Flutter/Dart VM AOT snapshot headers."""
    scan_view = data[:_MAX_DART_SCAN_BYTES]
    snapshots: list[dict[str, Any]] = []
    pos = 0
    while len(snapshots) < 8:
        idx = scan_view.find(DART_SNAPSHOT_MAGIC, pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx + 64 > len(scan_view):
            continue
        snap_len = u64_le(scan_view, idx + 4)
        kind_raw = struct.unpack_from("<q", scan_view, idx + 12)[0]
        if kind_raw not in _DART_SNAPSHOT_KINDS:
            continue
        ver_raw = scan_view[idx + 20 : idx + 52]
        if not _DART_HEX32_RE.match(ver_raw):
            continue
        feat_end = scan_view.find(b"\x00", idx + 52, min(len(scan_view), idx + 320))
        features_str = ""
        if feat_end > idx + 52:
            feat_raw = scan_view[idx + 52 : feat_end]
            if _DART_FEATURE_RE.match(feat_raw):
                features_str = feat_raw.decode("ascii", errors="replace").strip()
        features = [f for f in features_str.split() if f]
        snapshots.append(
            {
                "offset": hex(idx),
                "length": snap_len,
                "kind": _DART_SNAPSHOT_KINDS[kind_raw],
                "version_hash": ver_raw.decode("ascii"),
                "features": features,
                "product_mode": "product" in features,
                "null_safety": "null-safety" in features,
                "compressed_pointers": "compressed-pointers" in features,
                "dwarf_stack_traces": "dwarf_stack_traces_mode" in features
                and "no-dwarf_stack_traces_mode" not in features,
            }
        )

    if not snapshots:
        return None

    # Extract Dart SDK version hints, package URIs, URLs, and TLS/BoringSSL hints
    sdk_versions_set: set[str] = set()
    for m in _DART_VERSION_RE.finditer(scan_view):
        sdk_versions_set.add(m.group(1).decode("ascii", errors="replace"))
        if len(sdk_versions_set) >= 8:
            break
    sdk_versions = sorted(sdk_versions_set)

    app_packages: set[str] = set()
    framework_packages: set[str] = set()
    app_dart_uris: list[str] = []
    seen_uris: set[str] = set()
    for m in _DART_PKG_URI_RE.finditer(scan_view):
        pkg = m.group(1).decode("ascii", errors="replace")
        rel = m.group(2).decode("ascii", errors="replace")
        if pkg in _FLUTTER_FRAMEWORK_PKGS:
            if len(framework_packages) < 64:
                framework_packages.add(pkg)
        else:
            if len(app_packages) < 64:
                app_packages.add(pkg)
            uri = f"package:{pkg}/{rel}"
            if uri not in seen_uris and len(app_dart_uris) < 120:
                seen_uris.add(uri)
                app_dart_uris.append(uri)
        if len(app_dart_uris) >= 120 and len(app_packages) >= 64:
            break

    urls: list[str] = []
    seen_urls: set[str] = set()
    for m in re.finditer(rb"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}", scan_view):
        url = _clean_text(m.group(0).decode("ascii", errors="replace"))
        if url and url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
            if len(urls) >= 60:
                break

    tls_hints = [h.decode("ascii") for h in _BORINGSSL_HINTS if h in scan_view]
    unknowns: list[dict[str, str]] = []
    if len(data) > _MAX_DART_SCAN_BYTES:
        unknowns.append(
            {
                "scope": "flutter_snapshot",
                "detail": f"File exceeded {_MAX_DART_SCAN_BYTES} bytes scan cap; scanned prefix only.",
            }
        )
    if any(s.get("product_mode") for s in snapshots):
        unknowns.append(
            {
                "scope": "flutter_aot",
                "detail": (
                    "Dart AOT snapshot compiled in product mode (no Dart VM service); "
                    "use blutter/reFlutter or BoringSSL Frida hooks for full Dart object pool & TLS recovery."
                ),
            }
        )

    snap_summary = {
        "snapshot_count": len(snapshots),
        "primary_version_hash": snapshots[0]["version_hash"],
        "primary_kind": snapshots[0]["kind"],
        "snapshots": snapshots,
        "dart_sdk_versions": sdk_versions,
        "app_packages": sorted(app_packages)[:64],
        "framework_packages": sorted(framework_packages)[:64],
        "app_dart_uris": app_dart_uris,
        "tls_pinning_hints": tls_hints,
    }
    return {
        "is_il2cpp_metadata": False,
        "is_flutter_snapshot": True,
        "encrypted_or_obfuscated": False,
        "format": "flutter_dart_snapshot",
        "name": name,
        "size": len(data),
        "sha256": sha256_bytes(data),
        "entropy": shannon_entropy(data[: min(len(data), 1024 * 1024)]),
        "metadata_version": None,
        "table_strides": {},
        "counts": {
            "string_literals": 0,
            "images": 0,
            "user_assemblies": 0,
            "type_definitions": 0,
            "method_definitions": 0,
            "suspicious_methods": 0,
            "snapshots": len(snapshots),
            "app_packages": len(app_packages),
            "app_dart_uris": len(app_dart_uris),
        },
        "user_assemblies": [],
        "images": [],
        "type_definitions": [],
        "method_definitions": [],
        "suspicious_methods": [],
        "high_signal_literals": [],
        "string_literals": [],
        "urls": urls,
        "ips": [],
        "flutter_snapshot": snap_summary,
        "unknowns": unknowns,
    }


def inspect_il2cpp_metadata_bytes(data: bytes, *, name: str = "<memory>") -> dict[str, Any]:
    """Inspect raw Unity IL2CPP `global-metadata.dat` or Flutter Dart AOT snapshot bytes."""
    if len(data) < 32:
        raise ValueError(f"input too small ({len(data)} bytes) for IL2CPP metadata or Dart AOT snapshot")

    if data[:4] == IL2CPP_METADATA_MAGIC:
        version = u32_le(data, 4)
        if 16 <= version <= 40:
            return _parse_il2cpp_metadata(data, name=name)

    dart_res = _parse_flutter_dart_snapshot(data, name=name)
    if dart_res is not None:
        return dart_res

    low_name = name.lower()
    if "global-metadata" in low_name:
        head_hex = data[:16].hex()
        ent = shannon_entropy(data[: min(len(data), 1024 * 1024)])
        return {
            "is_il2cpp_metadata": False,
            "is_flutter_snapshot": False,
            "encrypted_or_obfuscated": True,
            "format": "il2cpp_metadata_encrypted",
            "name": name,
            "size": len(data),
            "sha256": sha256_bytes(data),
            "entropy": ent,
            "header_magic_hex": head_hex,
            "metadata_version": None,
            "table_strides": {},
            "counts": {
                "string_literals": 0,
                "images": 0,
                "user_assemblies": 0,
                "type_definitions": 0,
                "method_definitions": 0,
                "suspicious_methods": 0,
            },
            "user_assemblies": [],
            "images": [],
            "type_definitions": [],
            "method_definitions": [],
            "suspicious_methods": [],
            "high_signal_literals": [],
            "string_literals": [],
            "urls": [],
            "ips": [],
            "flutter_snapshot": None,
            "unknowns": [
                {
                    "scope": "il2cpp_metadata",
                    "detail": (
                        f"Header magic 0x{data[:4].hex()} does not match standard IL2CPP 0xaf1bb1fa "
                        f"(entropy={ent}); global-metadata.dat appears encrypted or custom-XORed "
                        "— dump decrypted metadata from MetadataLoader::LoadMetadataFile at runtime."
                    ),
                }
            ],
        }

    raise ValueError(f"not a recognized Unity IL2CPP global-metadata.dat or Flutter Dart AOT snapshot: {name}")


def inspect_il2cpp_metadata(path: str | Path) -> dict[str, Any]:
    """Statically inspect a Unity IL2CPP `global-metadata.dat` or Flutter `libapp.so`/snapshot file."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"IL2CPP/Flutter artifact not found: {target}")
    size = target.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte static inspection cap: {size}")
    raw = target.read_bytes()
    result = inspect_il2cpp_metadata_bytes(raw, name=target.name)
    result["path"] = str(target)
    return result


__all__ = [
    "DART_SNAPSHOT_MAGIC",
    "IL2CPP_METADATA_MAGIC",
    "inspect_il2cpp_metadata",
    "inspect_il2cpp_metadata_bytes",
]
