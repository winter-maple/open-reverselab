"""Zero-dependency IOC extraction plus YARA & Sigma detection stub renderers.

Operates on both isomorphic IDA/Ghidra static summary JSON files
(`reverselab-ida-summary-v1`, `reverselab-ghidra-summary-v1/v2`, or legacy) AND
all 14 zero-dependency native adapters / raw artifacts (`pe`/`.NET`, `script_stager`,
`maldoc`, `pcap`, `java_jar`, `apk`, `elf`, `macho`, `rust`, `go`, `python_bundle`,
`electron`, `firmware`, `wasm`), emitting `reverselab-ioc-v1` payloads compatible
with MCP `refine_ioc_sources`, `make_yara_stub`, and `make_sigma_stub`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import urlparse

IOC_EXPORT_SCHEMA = "reverselab-ioc-v1"
SUMMARY_ACCEPTED_SCHEMAS: frozenset[str] = frozenset(
    {
        "reverselab-ghidra-summary-v1",
        "reverselab-ghidra-summary-v2",
        "reverselab-ida-summary-v1",
        "legacy",
    }
)
MAX_SUMMARY_JSON_BYTES = 64 * 1024 * 1024

URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>`]+", re.IGNORECASE)
EMAIL_RE = re.compile(
    r"(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9-]{1,63}(?:\.[a-zA-Z0-9-]{1,63}){1,8}\b"
)
IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n\"']+",
    re.IGNORECASE,
)
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\r\n\"'<>|?*]+")
ENV_PATH_RE = re.compile(
    r"%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA|TEMP|TMP|USERPROFILE|PUBLIC)%\\[^\r\n\"']*",
    re.IGNORECASE,
)
DLL_RE = re.compile(r"(?<![a-zA-Z0-9._-])[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\.(?:dll|drv|exe|sys)\b", re.IGNORECASE)

BEHAVIOR_API_MARKERS: dict[str, frozenset[str]] = {
    "file": frozenset(
        {
            "createfilea",
            "createfilew",
            "readfile",
            "writefile",
            "deletefilea",
            "deletefilew",
            "movefileexa",
            "movefileexw",
            "copyfilea",
            "copyfilew",
            "findfirstfilea",
            "findfirstfilew",
        }
    ),
    "registry": frozenset(
        {
            "regopenkeya",
            "regopenkeyw",
            "regopenkeyexa",
            "regopenkeyexw",
            "regcreatekeya",
            "regcreatekeyw",
            "regcreatekeyexa",
            "regcreatekeyexw",
            "regsetvaluea",
            "regsetvaluew",
            "regsetvalueexa",
            "regsetvalueexw",
            "regqueryvalueexa",
            "regqueryvalueexw",
            "regdeletekeya",
            "regdeletekeyw",
            "regdeletevaluea",
            "regdeletevaluew",
        }
    ),
    "process": frozenset(
        {
            "createprocessa",
            "createprocessw",
            "shellexecutea",
            "shellexecutew",
            "winexec",
            "createremotethread",
            "createremotethreadex",
            "openprocess",
            "writeprocessmemory",
            "readprocessmemory",
            "virtualalloc",
            "virtualallocex",
            "virtualprotect",
            "virtualprotectex",
            "createthread",
            "ntcreatethreadex",
        }
    ),
    "network": frozenset(
        {
            "internetopena",
            "internetopenw",
            "internetopenurla",
            "internetopenurlw",
            "internetconnecta",
            "internetconnectw",
            "httpopenrequesta",
            "httpopenrequestw",
            "httpsendrequesta",
            "httpsendrequestw",
            "winhttpopen",
            "winhttpconnect",
            "winhttpopenrequest",
            "winhttpsendrequest",
            "winhttpreceiveresponse",
            "winhttpreaddata",
            "connect",
            "send",
            "recv",
            "wsaconnect",
            "wsasend",
            "wsarecv",
        }
    ),
    "image": frozenset(
        {
            "loadlibrarya",
            "loadlibraryw",
            "loadlibraryexa",
            "loadlibraryexw",
            "getprocaddress",
            "freelibrary",
        }
    ),
    "crypto": frozenset(
        {
            "cryptacquirecontexta",
            "cryptacquirecontextw",
            "cryptcreatehash",
            "crypthashdata",
            "cryptderivekey",
            "cryptencrypt",
            "cryptdecrypt",
            "bcryptopenalgorithmprovider",
            "bcryptgeneratesymmetrickey",
            "bcryptencrypt",
            "bcryptdecrypt",
            "bcrypthashdata",
        }
    ),
    "antidebug": frozenset(
        {
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "ntqueryinformationprocess",
            "outputdebugstringa",
            "outputdebugstringw",
            "gettickcount",
            "gettickcount64",
            "queryperformancecounter",
        }
    ),
}

_LOCAL_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_YAML_RESERVED = frozenset({"true", "false", "null", "yes", "no", "on", "off", "~", "=", ".inf", "+.inf", "-.inf", ".nan"})
_YAML_NUM_RE = re.compile(
    r"^[+-]?(?:0[xXoObB][0-9A-Fa-f_]+|(?:\d[\d_]*)(?:\.[\d_]*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)$"
)
_YAML_DATE_RE = re.compile(r"^\d{4}-\d{1,2}-\d{1,2}(?:[Tt ]\d{1,2}:\d{2}:\d{2}.*)?$")
_URL_CRED_RE = re.compile(r"((?:https?|wss?|ftp)://)[^\s/@\"'<>`]+@", re.IGNORECASE)
_AUTH_HDR_RE = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s\"';,]{6,256})")
_NON_DOMAIN_EXTS = frozenset({".dll", ".drv", ".exe", ".sys", ".ocx", ".cpl", ".scr", ".pdb"})
_LINUX_LOLBINS = frozenset({"bash", "sh", "nc", "ncat", "curl", "wget", "python", "python3"})
_MAX_SOURCES_PER_IOC = 64
_COMMON_DLLS = frozenset(
    {
        "advapi32.dll",
        "bcrypt.dll",
        "comdlg32.dll",
        "crypt32.dll",
        "gdi32.dll",
        "kernel32.dll",
        "mscoree.dll",
        "msvcrt.dll",
        "ntdll.dll",
        "ole32.dll",
        "oleaut32.dll",
        "rpcrt4.dll",
        "secur32.dll",
        "shell32.dll",
        "shlwapi.dll",
        "ucrtbase.dll",
        "urlmon.dll",
        "user32.dll",
        "winhttp.dll",
        "wininet.dll",
        "ws2_32.dll",
    }
)
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_BENIGN_SCHEMA_HOSTS = frozenset(
    {
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "schemas.xmlsoap.org",
        "www.w3.org",
        "w3.org",
        "purl.org",
        "ns.adobe.com",
    }
)
_VERSION_QUAD_PREFIX_RE = re.compile(
    r"(?:fileversion|productversion|manifestversion|assemblyversion|version|ver|build|release)\s*[:=]\s*['\"]?$",
    re.IGNORECASE,
)
_HIGH_SIGNAL_LIBS = frozenset(
    {
        "advapi32.dll",
        "bcrypt.dll",
        "crypt32.dll",
        "kernel32.dll",
        "ntdll.dll",
        "urlmon.dll",
        "winhttp.dll",
        "wininet.dll",
        "ws2_32.dll",
    }
)


def _valid_ipv4(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        for part in parts:
            if not part or (len(part) > 1 and part[0] == "0"):
                return False
            if not (0 <= int(part) <= 255):
                return False
        return True
    except ValueError:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_local_network_indicator(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in {"localhost", "::1", "127.0.0.1", "255.255.255.255"}:
        return True
    try:
        ip = ipaddress.ip_address(lowered)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return (
            any(ip in net for net in _LOCAL_NETS)
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_reserved
            or str(ip) == "255.255.255.255"
        )
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private or ip.is_multicast


def _normalize_url(url: str) -> str:
    cleaned = url.rstrip(").,;]")
    return _URL_CRED_RE.sub(r"\1[REDACTED]@", cleaned)


def _is_valid_domain(host: str) -> bool:
    low = host.strip().lower()
    if not low or len(low) > 253 or not _DOMAIN_LABEL_RE.fullmatch(low):
        return False
    tld = low.rsplit(".", 1)[-1]
    if tld.isdigit():
        return False
    if any(low.endswith(ext) for ext in _NON_DOMAIN_EXTS):
        return False
    return True


def _is_benign_schema_host(host: str) -> bool:
    return host.strip().lower() in _BENIGN_SCHEMA_HOSTS


def _is_template_url(url: str) -> bool:
    probe = url.replace("[REDACTED]@", "")
    try:
        parsed = urlparse(probe)
    except ValueError:
        return True
    netloc = parsed.netloc or ""
    if "{" in netloc or "}" in netloc or "$" in netloc or "%" in netloc:
        return True
    host = (parsed.hostname or "").strip()
    return not (host and (_is_ip_literal(host) or _is_valid_domain(host)))


def _url_host(url: str) -> str:
    probe = url.replace("[REDACTED]@", "")
    try:
        host = (urlparse(probe).hostname or "").strip()
    except ValueError:
        return ""
    if _is_ip_literal(host) or _is_valid_domain(host):
        return host
    return ""


def _push_match(
    store: dict[str, dict[str, Any]],
    category: str,
    value: str,
    source_type: str,
    source_ref: str,
) -> None:
    bucket = store.setdefault(category, {})
    normalized = value.strip()
    if not normalized:
        return
    key = normalized.lower()
    entry: dict[str, Any] | None = bucket.get(key)
    if entry is None:
        src_keys: set[tuple[str, str]] = set()
        sources_list: list[dict[str, str]] = []
        entry = {"value": normalized, "sources": sources_list, "_src_keys": src_keys}
        bucket[key] = entry
    else:
        src_keys = entry["_src_keys"]
        sources_list = entry["sources"]
    ref_key = (source_type, source_ref)
    if ref_key not in src_keys and len(src_keys) < _MAX_SOURCES_PER_IOC:
        src_keys.add(ref_key)
        sources_list.append({"source_type": source_type, "source_ref": source_ref})


def _collect_text_sources(summary: dict[str, Any]) -> list[dict[str, str]]:
    sources: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    def _add(source_type: str, source_ref: str, text: str) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        pair = (source_ref, cleaned)
        if pair in seen_pairs:
            return
        seen_pairs.add(pair)
        sources.append({"source_type": source_type, "source_ref": source_ref, "text": cleaned})

    raw_strings = summary.get("strings")
    if isinstance(raw_strings, list):
        for idx, item in enumerate(raw_strings):
            if isinstance(item, dict):
                val = str(item.get("value") or item.get("text") or "")
                ref = str(item.get("address") or f"str:{idx}")
                _add("summary_string", ref, val)
            elif isinstance(item, str):
                _add("summary_string", f"str:{idx}", item)

    raw_funcs = summary.get("functions")
    if isinstance(raw_funcs, list):
        for fn in raw_funcs:
            if not isinstance(fn, dict):
                continue
            fn_ref = str(fn.get("entry") or fn.get("address") or fn.get("name") or "fn")
            for field in ("string_refs", "strings"):
                fn_strs = fn.get(field)
                if not isinstance(fn_strs, list):
                    continue
                for item in fn_strs:
                    if isinstance(item, dict):
                        val = str(item.get("value") or item.get("text") or "")
                    else:
                        val = str(item or "")
                    _add("summary_string", fn_ref, val)
    return sources


def _collect_imports_and_behaviors(summary: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    import_entries: list[dict[str, Any]] = []
    api_names: set[str] = set()
    seen: set[tuple[str, str, str]] = set()

    raw_imports = summary.get("imports")
    if isinstance(raw_imports, list):
        for item in raw_imports:
            if isinstance(item, dict):
                lib = str(
                    item.get("libname")
                    or item.get("namespace")
                    or item.get("library")
                    or item.get("dll")
                    or item.get("module")
                    or ""
                ).strip()
                name = str(item.get("name") or item.get("symbol") or "").strip()
                addr = item.get("plt", item.get("address", ""))
            elif isinstance(item, str) and item.strip():
                if "!" in item:
                    lib, name = (part.strip() for part in item.split("!", 1))
                else:
                    lib, name = "", item.strip()
                addr = ""
            else:
                continue
            if not name:
                continue
            key = (lib.lower(), name.lower(), str(addr).lower())
            if key in seen:
                continue
            seen.add(key)
            import_entries.append({"library": lib, "name": name, "address": addr})
            api_names.add(name.lower())

    raw_funcs = summary.get("functions")
    if isinstance(raw_funcs, list):
        for fn in raw_funcs:
            if not isinstance(fn, dict):
                continue
            for field in ("callees", "calls", "import_refs"):
                refs = fn.get(field)
                if not isinstance(refs, list):
                    continue
                for ref in refs:
                    if isinstance(ref, dict):
                        cname = str(ref.get("name") or ref.get("target") or "").strip()
                    else:
                        cname = str(ref or "").strip()
                    if cname:
                        api_names.add(cname.lower())

    behavior_tags = [
        tag
        for tag, markers in BEHAVIOR_API_MARKERS.items()
        if api_names.intersection(markers)
    ]
    return import_entries, behavior_tags


_REGISTRY_PS_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC):\\[^\r\n\"']+",
    re.IGNORECASE,
)


def _scan_text_sources(
    text_sources: list[dict[str, str]],
    *,
    found: dict[str, dict[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    store: dict[str, dict[str, Any]] = found if found is not None else {}
    for src in text_sources:
        raw_text = src["text"]
        # Redact embedded URL credentials and Authorization tokens BEFORE running EMAIL_RE or other scanners
        text = _AUTH_HDR_RE.sub(r"\1[REDACTED]", _URL_CRED_RE.sub(r"\1[REDACTED]@", raw_text))
        stype = src["source_type"]
        sref = src["source_ref"]

        for raw in URL_RE.findall(text):
            url = _normalize_url(raw)
            if _is_template_url(url):
                continue
            host = _url_host(url)
            if host and _is_benign_schema_host(host):
                continue
            _push_match(store, "urls", url, stype, sref)
            if host and not _is_ip_literal(host):
                _push_match(store, "domains", host, stype, sref)

        for raw in EMAIL_RE.findall(text):
            domain = raw.split("@", 1)[-1].strip()
            if not _is_valid_domain(domain) or _is_benign_schema_host(domain):
                continue
            _push_match(store, "emails", raw, stype, sref)
            _push_match(store, "domains", domain, stype, sref)

        for match in IPV4_RE.finditer(text):
            raw = match.group(0)
            if not _valid_ipv4(raw):
                continue
            prefix = text[max(0, match.start() - 32) : match.start()]
            if _VERSION_QUAD_PREFIX_RE.search(prefix):
                continue
            _push_match(store, "ipv4s", raw, stype, sref)

        for raw in REGISTRY_RE.findall(text):
            _push_match(store, "registry_paths", raw.rstrip(").,;]`"), stype, sref)

        for raw in _REGISTRY_PS_RE.findall(text):
            _push_match(store, "registry_paths", raw.replace(":\\", "\\", 1).rstrip(").,;]`"), stype, sref)

        for raw in WIN_PATH_RE.findall(text):
            _push_match(store, "file_paths", raw.rstrip(").,;]`"), stype, sref)

        for raw in ENV_PATH_RE.findall(text):
            _push_match(store, "file_paths", raw.rstrip(").,;]`"), stype, sref)

        for raw in DLL_RE.findall(text):
            _push_match(store, "file_artifacts", raw, stype, sref)
    return store


def _finalize_ioc_payload(
    *,
    sample_name: str,
    program_sha256: str,
    source_schema: str,
    artifact_format: str,
    found: dict[str, dict[str, Any]],
    import_entries: list[dict[str, Any]],
    behavior_tags: list[str],
    text_source_count: int,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    categories: dict[str, list[dict[str, Any]]] = {
        cat: [
            {"value": item["value"], "sources": item["sources"]}
            for item in sorted(values.values(), key=lambda it: str(it["value"]).lower())
        ]
        for cat, values in sorted(found.items())
    }
    counts: dict[str, int] = {cat: len(items) for cat, items in categories.items()}
    counts["total_iocs"] = sum(len(items) for items in categories.values())
    counts["imports"] = len(import_entries)
    counts["text_sources"] = text_source_count

    fp_blob = json.dumps(
        {
            "sample_name": sample_name,
            "categories": {cat: [it["value"] for it in items] for cat, items in categories.items()},
            "behavior_tags": behavior_tags,
            "imports": [f"{it['library']}!{it['name']}" for it in import_entries[:30]],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8", errors="replace")
    evidence_id = f"ev_ioc_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    payload: dict[str, Any] = {
        "export_schema": IOC_EXPORT_SCHEMA,
        "evidence_id": evidence_id,
        "sample_name": sample_name,
        "program_sha256": program_sha256,
        "source_schema": source_schema,
        "artifact_format": artifact_format,
        "behavior_tags": behavior_tags,
        "categories": categories,
        "counts": counts,
        "top_imports": import_entries[:30],
    }
    if extra_fields:
        payload.update(extra_fields)
    return payload


def _infer_summary_artifact_format(summary: dict[str, Any], program: dict[str, Any]) -> str:
    raw_fmt = str(
        program.get("executable_format")
        or program.get("format")
        or summary.get("executable_format")
        or summary.get("file_format")
        or ""
    ).strip().lower()
    if not raw_fmt:
        return "pe"
    if "elf" in raw_fmt:
        return "elf"
    if "mach" in raw_fmt:
        return "macho"
    if "wasm" in raw_fmt or "webassembly" in raw_fmt:
        return "wasm"
    if "dex" in raw_fmt or "apk" in raw_fmt:
        return "apk"
    if "pe" in raw_fmt or "portable executable" in raw_fmt or "coff" in raw_fmt or "mz" in raw_fmt:
        return "pe"
    return "unknown"


def extract_iocs_from_summary_dict(
    summary: dict[str, Any],
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Extract IOCs, behavior tags, and deterministic evidence_id from a static summary dict."""
    if not isinstance(summary, dict):
        raise ValueError("static summary root must be a JSON object")
    if "export_schema" not in summary:
        schema = "legacy"
    else:
        raw_schema = summary["export_schema"]
        if not isinstance(raw_schema, str) or not raw_schema.strip():
            raise ValueError(
                f"invalid summary export_schema {raw_schema!r}; expected one of {sorted(SUMMARY_ACCEPTED_SCHEMAS)}"
            )
        schema = raw_schema.strip()
    if schema not in SUMMARY_ACCEPTED_SCHEMAS:
        raise ValueError(
            f"unknown summary export schema {schema!r}; expected one of {sorted(SUMMARY_ACCEPTED_SCHEMAS)}"
        )

    program = summary.get("program") if isinstance(summary.get("program"), dict) else {}
    resolved_name = (
        sample_name.strip()
        or str(program.get("name") or summary.get("program_name") or "").strip()
        or "sample"
    )
    program_sha256 = str(program.get("sha256") or summary.get("sha256") or "").strip()
    artifact_format = _infer_summary_artifact_format(summary, program)

    text_sources = _collect_text_sources(summary)
    found = _scan_text_sources(text_sources)
    import_entries, behavior_tags = _collect_imports_and_behaviors(summary)
    return _finalize_ioc_payload(
        sample_name=resolved_name,
        program_sha256=program_sha256,
        source_schema=schema,
        artifact_format=artifact_format,
        found=found,
        import_entries=import_entries,
        behavior_tags=behavior_tags,
        text_source_count=len(text_sources),
    )


def extract_iocs_from_adapter_findings(
    adapter_name: str,
    findings: dict[str, Any],
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Extract unified `reverselab-ioc-v1` IOCs directly from any built-in native adapter output."""
    if not isinstance(findings, dict):
        raise ValueError("adapter findings must be a dict")
    resolved_name = sample_name.strip() or str(findings.get("name") or "").strip() or "sample"
    sha256 = str(findings.get("sha256") or "").strip()
    fmt = str(findings.get("format") or findings.get("language") or adapter_name).strip().lower() or adapter_name

    found: dict[str, dict[str, Any]] = {}
    text_sources: list[dict[str, str]] = []
    seen_src: set[tuple[str, str]] = set()
    import_entries: list[dict[str, Any]] = []
    seen_imp: set[tuple[str, str]] = set()
    api_names: set[str] = set()
    extra_tags: list[str] = []
    lolbins: list[str] = []

    def _add_text(stype: str, sref: str, val: Any) -> None:
        txt = str(val or "").strip()
        if not txt:
            return
        key = (sref, txt)
        if key not in seen_src:
            seen_src.add(key)
            text_sources.append({"source_type": stype, "source_ref": sref, "text": txt})

    def _add_imp(lib: str, name: str, addr: str = "") -> None:
        l_clean, n_clean = lib.strip(), name.strip()
        if not n_clean:
            return
        key = (l_clean.lower(), n_clean.lower())
        if key not in seen_imp:
            seen_imp.add(key)
            import_entries.append({"library": l_clean, "name": n_clean, "address": addr})
            api_names.add(n_clean.lower())

    def _add_tag(tag: str) -> None:
        if tag and tag not in extra_tags:
            extra_tags.append(tag)

    # 1. Generic list-of-strings / direct IOC fields shared across adapters
    for u in findings.get("urls") or []:
        url = _normalize_url(str(u))
        host = _url_host(url) if url else ""
        if url and not _is_template_url(url) and not (host and _is_benign_schema_host(host)):
            _push_match(found, "urls", url, f"adapter:{adapter_name}", "urls")
            if host and not _is_ip_literal(host):
                _push_match(found, "domains", host, f"adapter:{adapter_name}", "urls")
    for d in findings.get("domains") or []:
        dom = str(d).strip()
        if _is_valid_domain(dom) and not _is_ip_literal(dom) and not _is_benign_schema_host(dom):
            _push_match(found, "domains", dom, f"adapter:{adapter_name}", "domains")
    for ip in findings.get("ips") or []:
        ip_s = str(ip).strip()
        if _valid_ipv4(ip_s):
            _push_match(found, "ipv4s", ip_s, f"adapter:{adapter_name}", "ips")
    for rk in findings.get("registry_keys") or []:
        rk_s = str(rk).strip().replace(":\\", "\\", 1)
        if rk_s:
            _push_match(found, "registry_paths", rk_s, f"adapter:{adapter_name}", "registry_keys")
    for fp in findings.get("file_paths") or []:
        fp_s = str(fp).strip()
        if fp_s:
            _push_match(found, "file_paths", fp_s, f"adapter:{adapter_name}", "file_paths")
    for unc in findings.get("unc_paths") or []:
        unc_s = str(unc).strip()
        if unc_s:
            _push_match(found, "file_paths", unc_s, f"adapter:{adapter_name}", "unc_paths")
    for lb in findings.get("lolbins") or []:
        lb_s = str(lb).strip().lower()
        if lb_s and lb_s not in lolbins:
            lolbins.append(lb_s)

    # 2. Adapter-specific rich structured extraction
    if adapter_name == "pe":
        fmt = "pe"
        for item in findings.get("imports_flat") or []:
            if isinstance(item, dict):
                _add_imp(str(item.get("dll") or ""), str(item.get("name") or item.get("ordinal") or ""))
        raw_pe_imps = findings.get("imports")
        if isinstance(raw_pe_imps, dict):
            for dll, funcs in raw_pe_imps.items():
                for fn in funcs or []:
                    if isinstance(fn, dict):
                        _add_imp(str(dll), str(fn.get("name") or fn.get("ordinal") or ""))
                    else:
                        _add_imp(str(dll), str(fn))
        for dll, funcs in (findings.get("delay_imports") or {}).items():
            for fn in funcs or []:
                _add_imp(str(dll), str(fn), "delay_load")
        for idx, s in enumerate(findings.get("strings") or []):
            _add_text("pe_string", f"str:{idx}", s)
        if findings.get("pdb_path"):
            _add_text("pe_pdb", "pdb_path", findings["pdb_path"])
        dn = findings.get("dotnet") if isinstance(findings.get("dotnet"), dict) else {}
        for pv in dn.get("pinvoke_imports") or []:
            if isinstance(pv, dict):
                _add_imp(str(pv.get("dll") or ""), str(pv.get("import_name") or ""), "pinvoke")
        for idx, us in enumerate(dn.get("user_strings") or []):
            _add_text("dotnet_user_string", f"us:{idx}", us)
        for cat in (findings.get("suspicious_imports") or {}):
            if (findings["suspicious_imports"] or {}).get(cat):
                _add_tag(str(cat))
        if findings.get("has_syscall_stub"):
            _add_tag("direct_syscall")
        rsrc = findings.get("resources") if isinstance(findings.get("resources"), dict) else {}
        if rsrc.get("masquerade_suspected"):
            _add_tag("masquerading")
        if rsrc.get("suspicious_resources"):
            _add_tag("embedded_resource_payload")
        auth = findings.get("authenticode") if isinstance(findings.get("authenticode"), dict) else {}
        if auth.get("anomalies"):
            _add_tag("authenticode_anomaly")

    elif adapter_name == "minidump":
        fmt = "minidump"
        for idx, s in enumerate(findings.get("high_signal_strings") or []):
            _add_text("minidump_string", f"mstr:{idx}", s)
        for idx, mod in enumerate(findings.get("suspicious_modules") or []):
            if isinstance(mod, dict) and mod.get("path"):
                _add_text("minidump_suspicious_module", f"mod:{idx}", mod["path"])
        if findings.get("rwx_regions") or findings.get("unbacked_exec_regions"):
            _add_tag("rwx_unbacked_memory")
        if findings.get("carved_payloads"):
            _add_tag("injected_payload")

    elif adapter_name == "script_stager":
        for cat in findings.get("behavior_categories") or []:
            _add_tag(str(cat))
        for idx, layer in enumerate(findings.get("decoded_layers") or []):
            if isinstance(layer, dict) and layer.get("preview"):
                _add_text("script_layer", f"layer:{idx + 1}", layer["preview"])
        if findings.get("deobfuscated_preview"):
            _add_text("script_deobf", "deobfuscated_preview", findings["deobfuscated_preview"])

    elif adapter_name == "maldoc":
        if findings.get("arguments"):
            _add_text("maldoc_args", "arguments", findings["arguments"])
        if findings.get("target_path"):
            _add_text("maldoc_target", "target_path", findings["target_path"])
        for idx, rel in enumerate(findings.get("external_relations") or []):
            if isinstance(rel, dict) and rel.get("target"):
                _add_text("maldoc_external_rel", f"rel:{idx}", rel["target"])
        for idx, uri in enumerate(findings.get("pdf_uris") or []):
            _add_text("pdf_uri", f"uri:{idx}", uri)
        if findings.get("has_macros"):
            _add_tag("macro_execution")
        if findings.get("external_relations"):
            _add_tag("external_template")
        if lolbins:
            _add_tag("process")

    elif adapter_name == "pcap":
        for idx, req in enumerate(findings.get("http_requests") or []):
            if isinstance(req, dict):
                raw_host = str(req.get("http.host") or "").strip()
                uri = str(req.get("http.request.uri") or "").strip()
                # Strip :port (preserving IPv6 [::1]:port) before IP/domain validation
                host_only = raw_host
                if raw_host.startswith("["):
                    host_only = raw_host.split("]", 1)[0].lstrip("[")
                elif ":" in raw_host and raw_host.count(":") == 1:
                    host_only = raw_host.split(":", 1)[0].strip()
                if host_only:
                    if _valid_ipv4(host_only):
                        if not _is_local_network_indicator(host_only):
                            _push_match(found, "ipv4s", host_only, "pcap_http", f"http_req:{idx}")
                    elif _is_valid_domain(host_only) and not _is_benign_schema_host(host_only):
                        _push_match(found, "domains", host_only, "pcap_http", f"http_req:{idx}")
                    if uri:
                        full_url = (
                            _normalize_url(uri)
                            if re.match(r"^https?://", uri, re.IGNORECASE)
                            else _normalize_url(f"http://{raw_host}{uri if uri.startswith('/') else '/' + uri}")
                        )
                        if not _is_template_url(full_url):
                            u_host = _url_host(full_url)
                            if not (u_host and _is_benign_schema_host(u_host)):
                                _push_match(found, "urls", full_url, "pcap_http", f"http_req:{idx}")
        for idx, q in enumerate(findings.get("dns_queries") or []):
            dom = str(q).strip()
            if _is_valid_domain(dom) and not _is_ip_literal(dom) and not _is_benign_schema_host(dom):
                _push_match(found, "domains", dom, "pcap_dns", f"dns:{idx}")
        for idx, sni in enumerate(findings.get("tls_sni") or []):
            dom = str(sni).strip()
            if _is_valid_domain(dom) and not _is_ip_literal(dom) and not _is_benign_schema_host(dom):
                _push_match(found, "domains", dom, "pcap_tls", f"sni:{idx}")
        for conv in findings.get("conversations") or []:
            if isinstance(conv, dict):
                for side in ("src", "dst"):
                    ip_s = str(conv.get(side) or "").strip()
                    if _valid_ipv4(ip_s) and not _is_local_network_indicator(ip_s):
                        _push_match(found, "ipv4s", ip_s, "pcap_conv", side)
        _add_tag("network")

    elif adapter_name == "java_jar":
        for cat in findings.get("sink_categories") or []:
            _add_tag(str(cat))
        for idx, s in enumerate(findings.get("interesting_strings") or []):
            _add_text("java_string", f"jstr:{idx}", s)

    elif adapter_name == "apk":
        for d_idx, dex in enumerate(findings.get("dex_files") or []):
            if isinstance(dex, dict):
                for s_idx, s in enumerate(dex.get("interesting_strings") or []):
                    _add_text("apk_dex_string", f"dex{d_idx}:{s_idx}", s)
        il2 = findings.get("il2cpp_metadata") if isinstance(findings.get("il2cpp_metadata"), dict) else {}
        for idx, lit in enumerate(il2.get("high_signal_literals") or []):
            _add_text("il2cpp_literal", f"il2cpp:{idx}", lit)
        fsnap = findings.get("flutter_snapshot") if isinstance(findings.get("flutter_snapshot"), dict) else {}
        for idx, u in enumerate(fsnap.get("urls") or []):
            _add_text("flutter_url", f"flutter:{idx}", u)

    elif adapter_name == "il2cpp":
        for idx, lit in enumerate(findings.get("high_signal_literals") or []):
            _add_text("il2cpp_literal", f"lit:{idx}", lit)
        for idx, m in enumerate(findings.get("suspicious_methods") or []):
            _add_text("il2cpp_method", f"method:{idx}", m)
        if findings.get("encrypted_or_obfuscated"):
            _add_tag("il2cpp_encrypted_metadata")
        if findings.get("is_flutter_snapshot"):
            _add_tag("flutter_dart_aot")

    elif adapter_name == "win_dfir":
        for rk in findings.get("registry_paths") or []:
            rk_s = str(rk).strip()
            if rk_s:
                _push_match(found, "registry_paths", rk_s, "adapter:win_dfir", "registry_paths")
        for idx, p_ent in enumerate(findings.get("persistence_entries") or []):
            if isinstance(p_ent, dict):
                _add_text("win_dfir_persistence", f"pers:{idx}", p_ent.get("value_data") or "")
                _add_tag("persistence")
        for idx, ex in enumerate(findings.get("execution_artifacts") or []):
            if isinstance(ex, dict):
                _add_text("win_dfir_exec", f"exec:{idx}", ex.get("decoded_target") or ex.get("executable") or "")
                _add_tag("execution")
        for idx, ev in enumerate(findings.get("suspicious_events") or []):
            if isinstance(ev, dict):
                ev_data = ev.get("event_data") if isinstance(ev.get("event_data"), dict) else {}
                for k, v in ev_data.items():
                    _add_text("win_dfir_evtx", f"ev{ev.get('event_id')}:{idx}:{k}", v)
                if ev.get("event_id") in (7045, 4697, 4698):
                    _add_tag("persistence")
                elif ev.get("event_id") in (1102, 104):
                    _add_tag("defense_evasion")
                elif ev.get("event_id") in (4104, 4688, 1):
                    _add_tag("execution")
        pf = findings.get("prefetch") if isinstance(findings.get("prefetch"), dict) else {}
        for idx, sp in enumerate(pf.get("suspicious_paths") or []):
            _add_text("win_dfir_prefetch", f"pf:{idx}", sp)
        if lolbins:
            _add_tag("process")

    elif adapter_name == "elf":
        for imp in findings.get("dangerous_imports") or []:
            _add_imp("libc", str(imp))
        for imp in findings.get("imports") or []:
            if isinstance(imp, str):
                _add_imp("", imp)

    elif adapter_name == "python_bundle":
        pyc = findings.get("pyc") if isinstance(findings.get("pyc"), dict) else {}
        for idx, s in enumerate(pyc.get("const_strings") or []):
            _add_text("pyc_const", f"const:{idx}", s)

    elif adapter_name == "electron":
        for idx, f_item in enumerate(findings.get("security_findings") or []):
            if isinstance(f_item, dict):
                _add_text("electron_finding", f"sec:{idx}", f_item.get("detail") or f_item.get("issue") or "")

    elif adapter_name == "shellcode":
        fmt = "shellcode"
        for api_hit in findings.get("resolved_apis") or []:
            if isinstance(api_hit, dict) and api_hit.get("api"):
                _add_imp(str(api_hit.get("dll") or ""), str(api_hit["api"]), str(api_hit.get("algorithm") or "hash"))
        for idx, s in enumerate(findings.get("stack_strings") or []):
            _add_text("shellcode_stack", f"stack:{idx}", s)
        for idx, item in enumerate(findings.get("obfuscated_strings") or []):
            if isinstance(item, dict) and item.get("value"):
                _add_text("shellcode_obf", f"obf:{idx}", item["value"])
        if findings.get("techniques"):
            _add_tag("shellcode_pic")
        if findings.get("resolved_apis"):
            _add_tag("api_hashing")
        if findings.get("decoder_stubs"):
            _add_tag("self_decrypting")

    elif adapter_name in {"rust", "go", "macho", "firmware", "wasm"}:
        for key in ("local_sources", "interesting_strings", "strings"):
            vals = findings.get(key)
            if isinstance(vals, list):
                for idx, val in enumerate(vals[:200]):
                    _add_text(f"{adapter_name}_{key}", f"{key}:{idx}", val)

    _scan_text_sources(text_sources, found=found)

    api_behavior_tags = [
        tag for tag, markers in BEHAVIOR_API_MARKERS.items() if api_names.intersection(markers)
    ]
    merged_tags = list(dict.fromkeys([*api_behavior_tags, *extra_tags]))
    extra_fields: dict[str, Any] = {"adapter": adapter_name}
    if lolbins:
        extra_fields["lolbins"] = sorted(lolbins)
    if adapter_name == "pe" and findings.get("imphash"):
        extra_fields["imphash"] = str(findings["imphash"])
    return _finalize_ioc_payload(
        sample_name=resolved_name,
        program_sha256=sha256,
        source_schema=f"reverselab.adapter.{adapter_name}.v1",
        artifact_format=fmt,
        found=found,
        import_entries=import_entries,
        behavior_tags=merged_tags,
        text_source_count=len(text_sources),
        extra_fields=extra_fields,
    )


def extract_iocs_from_artifact(
    path: Path | str,
    *,
    adapter_name: str = "",
    sample_name: str = "",
    include_entry_points: bool = True,
    include_obfuscated: bool = False,
) -> dict[str, Any]:
    """Extract `reverselab-ioc-v1` IOCs from an IDA/Ghidra JSON summary, adapter JSON, strings JSON, or raw artifact."""
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"input file not found: {resolved}")

    if not adapter_name.strip() and resolved.suffix.lower() == ".json":
        size = resolved.stat().st_size
        if size > MAX_SUMMARY_JSON_BYTES:
            raise ValueError(f"JSON file too large ({size} bytes > {MAX_SUMMARY_JSON_BYTES} bytes): {resolved}")
        data = json.loads(resolved.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            raise ValueError("JSON root must be an object")
        if data.get("schema") == "reverselab-obfuscated-strings-v1":
            from .strings_extract import build_ioc_payload_from_strings_result

            payload = build_ioc_payload_from_strings_result(
                data,
                sample_name=sample_name or str(data.get("filename") or resolved.name),
            )
            payload["artifact_path"] = str(resolved)
            return payload
        if data.get("schema") == "reverselab.adapter_result.v1" and isinstance(data.get("findings"), dict):
            payload = extract_iocs_from_adapter_findings(
                str(data.get("adapter") or "unknown"),
                data["findings"],
                sample_name=sample_name or Path(str(data.get("path") or resolved.name)).name,
            )
            payload["artifact_path"] = str(resolved)
            return payload
        payload = extract_iocs_from_summary_dict(data, sample_name=sample_name)
        payload["summary_path"] = str(resolved)
        return payload

    from .plugins import inspect_with_adapter

    inspected = inspect_with_adapter(
        resolved,
        adapter_name=adapter_name,
        include_entry_points=include_entry_points,
    )
    payload = extract_iocs_from_adapter_findings(
        str(inspected["adapter"]),
        inspected["findings"],
        sample_name=sample_name or resolved.name,
    )
    if include_obfuscated:
        from .strings_extract import build_ioc_payload_from_strings_result, extract_obfuscated_strings

        str_res = extract_obfuscated_strings(resolved)
        str_ioc = build_ioc_payload_from_strings_result(
            str_res,
            sample_name=sample_name or resolved.name,
        )
        # Merge directly into single-sample payload preserving source_schema & granular provenance
        found_merged: dict[str, dict[str, Any]] = {}
        for src_pl in (payload, str_ioc):
            cats = src_pl.get("categories") if isinstance(src_pl.get("categories"), dict) else {}
            for cat, entries in cats.items():
                for entry in entries if isinstance(entries, list) else ():
                    if not isinstance(entry, dict) or not entry.get("value"):
                        continue
                    val = str(entry["value"])
                    srcs = entry.get("sources") if isinstance(entry.get("sources"), list) else []
                    if srcs:
                        for s in srcs:
                            if isinstance(s, dict):
                                _push_match(
                                    found_merged,
                                    cat,
                                    val,
                                    str(s.get("source_type") or "obfuscated_string"),
                                    str(s.get("source_ref") or resolved.name),
                                )
                    else:
                        _push_match(found_merged, cat, val, "obfuscated_string", resolved.name)

        merged_tags = list(
            dict.fromkeys([*(payload.get("behavior_tags") or []), *(str_ioc.get("behavior_tags") or [])])
        )
        extra_meta: dict[str, Any] = {
            "adapter": payload.get("adapter", ""),
            "obfuscated_strings_included": True,
            "obfuscated_counts": str_res.get("counts", {}),
        }
        if payload.get("lolbins"):
            extra_meta["lolbins"] = payload["lolbins"]
        if payload.get("imphash"):
            extra_meta["imphash"] = payload["imphash"]
        orig_imp_count = int((payload.get("counts") or {}).get("imports") or len(payload.get("top_imports") or []))
        payload = _finalize_ioc_payload(
            sample_name=str(payload.get("sample_name") or sample_name or resolved.name),
            program_sha256=str(payload.get("program_sha256") or ""),
            source_schema=str(payload.get("source_schema") or ""),
            artifact_format=str(payload.get("artifact_format") or "unknown"),
            found=found_merged,
            import_entries=list(payload.get("top_imports") or []),
            behavior_tags=merged_tags,
            text_source_count=(
                int((payload.get("counts") or {}).get("text_sources") or 0)
                + int((str_ioc.get("counts") or {}).get("text_sources") or 0)
            ),
            extra_fields=extra_meta,
        )
        payload["counts"]["imports"] = max(orig_imp_count, int(payload["counts"].get("imports") or 0))
    payload["artifact_path"] = str(resolved)
    return payload


def merge_ioc_payloads(
    payloads: list[dict[str, Any]],
    *,
    campaign_name: str = "campaign",
) -> dict[str, Any]:
    """Merge multiple `reverselab-ioc-v1` payloads into one unified campaign IOC payload."""
    found: dict[str, dict[str, Any]] = {}
    import_entries: list[dict[str, Any]] = []
    seen_imp: set[tuple[str, str]] = set()
    behavior_tags: list[str] = []
    lolbins: list[str] = []
    text_sources_total = 0

    valid_payload_count = 0
    for pl in payloads:
        if not isinstance(pl, dict):
            continue
        valid_payload_count += 1
        sname = str(pl.get("sample_name") or "sample")
        text_sources_total += int((pl.get("counts") or {}).get("text_sources") or 0)
        for tag in pl.get("behavior_tags") or []:
            t = str(tag).strip()
            if t and t not in behavior_tags:
                behavior_tags.append(t)
        for lb in pl.get("lolbins") or []:
            l_s = str(lb).strip().lower()
            if l_s and l_s not in lolbins:
                lolbins.append(l_s)
        for imp in pl.get("top_imports") or []:
            if isinstance(imp, dict):
                lib = str(imp.get("library") or "").strip()
                name = str(imp.get("name") or "").strip()
                if name and (lib.lower(), name.lower()) not in seen_imp:
                    seen_imp.add((lib.lower(), name.lower()))
                    import_entries.append({"library": lib, "name": name, "address": imp.get("address", "")})
        cat_map = pl.get("refined_categories")
        if not isinstance(cat_map, dict):
            cat_map = pl.get("categories")
        for cat, items in (cat_map or {}).items():
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict) and item.get("value") and not _is_note_only_item(item):
                    _push_match(found, str(cat), str(item["value"]), f"sample:{sname}", sname)

    extra: dict[str, Any] = {"merged_sample_count": valid_payload_count}
    if lolbins:
        extra["lolbins"] = sorted(lolbins)
    return _finalize_ioc_payload(
        sample_name=campaign_name,
        program_sha256="",
        source_schema="reverselab.campaign.v1",
        artifact_format="campaign",
        found=found,
        import_entries=import_entries,
        behavior_tags=behavior_tags,
        text_source_count=text_sources_total,
        extra_fields=extra,
    )


def extract_iocs_from_summary_file(
    summary_path: Path | str,
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Load an IDA/Ghidra static summary JSON file and extract IOCs."""
    resolved = Path(summary_path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"summary file not found: {resolved}")
    size = resolved.stat().st_size
    if size > MAX_SUMMARY_JSON_BYTES:
        raise ValueError(f"summary JSON too large ({size} bytes > {MAX_SUMMARY_JSON_BYTES} bytes): {resolved}")
    data = json.loads(resolved.read_text(encoding="utf-8", errors="replace"))
    payload = extract_iocs_from_summary_dict(data, sample_name=sample_name)
    payload["summary_path"] = str(resolved)
    return payload


def _escape_yara_string(value: str) -> str:
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _is_note_only_item(item: dict[str, Any]) -> bool:
    """Return True when an IOC item came solely from unverified analyst notes."""
    if str(item.get("source_class") or "").strip().lower() == "note_only":
        return True
    sources = item.get("sources")
    if isinstance(sources, list) and sources:
        stypes = {
            str(src.get("source_type") or "").strip().lower()
            for src in sources
            if isinstance(src, dict)
        }
        if stypes and stypes <= {"note", "analysis_note", "notes"}:
            return True
    return False


def _yara_rule_name(sample_name: str, explicit_name: str = "") -> str:
    raw = explicit_name.strip() or Path(sample_name).stem or "sample"
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = f"sample_{cleaned}" if cleaned else "sample_rule"
    full = f"reverselab_{cleaned.lower()}"
    # libyara MAX_IDENTIFIER_LENGTH is 128 bytes
    if len(full) > 128:
        digest = hashlib.sha256(full.encode("utf-8")).hexdigest()[:8]
        full = f"{full[:119]}_{digest}"
    return full


def render_yara_stub(
    ioc_payload: dict[str, Any],
    *,
    rule_name: str = "",
    max_strings: int = 12,
    max_imports: int = 6,
) -> str:
    """Render a syntactically valid YARA detection stub from an IOC payload."""
    sample_name = str(ioc_payload.get("sample_name") or "sample")
    rname = _yara_rule_name(sample_name, rule_name)
    raw_cats = ioc_payload.get("refined_categories")
    if not isinstance(raw_cats, dict):
        raw_cats = ioc_payload.get("categories")
    categories = raw_cats if isinstance(raw_cats, dict) else {}

    priority_order = (
        ("urls", 95),
        ("registry_paths", 92),
        ("file_paths", 88),
        ("emails", 85),
        ("domains", 78),
        ("ipv4s", 74),
        ("file_artifacts", 45),
    )
    candidates: list[tuple[int, str]] = []
    seen: set[str] = set()
    for cat, base_score in priority_order:
        items = categories.get(cat)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict) or _is_note_only_item(item):
                continue
            val = str(item.get("value") or "").replace("\r", " ").replace("\n", " ").strip()
            if len(val) < 4:
                continue
            if cat == "file_artifacts" and PureWindowsPath(val.replace("/", "\\")).name.lower() in _COMMON_DLLS:
                continue
            clipped = val[:120]
            key = clipped.lower()
            if key in seen:
                continue
            seen.add(key)
            candidates.append((base_score + min(len(clipped), 40), clipped))
    raw_imports = ioc_payload.get("top_imports")
    selected_imports: list[tuple[int, str, str]] = []
    if isinstance(raw_imports, list):
        seen_imp: set[tuple[str, str]] = set()
        for item in raw_imports:
            if not isinstance(item, dict):
                continue
            lib = str(item.get("library") or "").strip()
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            # YARA's pe.imports() only inspects the standard PE IAT, never .NET P/Invoke or delay-load tables;
            # emit high-signal P/Invoke & delay-load API names as matchable YARA strings instead.
            addr_tag = str(item.get("address") or "").strip().lower()
            if addr_tag in {"pinvoke", "delay_load"}:
                if len(name) >= 4 and any(name.lower() in markers for markers in BEHAVIOR_API_MARKERS.values()):
                    clipped_api = name[:120]
                    if clipped_api.lower() not in seen:
                        seen.add(clipped_api.lower())
                        candidates.append((72 + min(len(clipped_api), 40), clipped_api))
                continue
            if not lib:
                continue
            ikey = (lib.lower(), name.lower())
            if ikey in seen_imp:
                continue
            seen_imp.add(ikey)
            score = 30 if lib.lower() in _HIGH_SIGNAL_LIBS else 10
            if any(name.lower() in markers for markers in BEHAVIOR_API_MARKERS.values()):
                score += 40
            selected_imports.append((score, lib, name))
    candidates.sort(key=lambda pair: (-pair[0], pair[1].lower()))
    selected_strings = [val for _score, val in candidates[: max(0, max_strings)]]
    selected_imports.sort(key=lambda row: (-row[0], row[1].lower(), row[2].lower()))
    picked_imports = selected_imports[: max(0, max_imports)]

    artifact_format = str(ioc_payload.get("artifact_format") or "pe").strip().lower()
    use_pe_module = artifact_format == "pe"
    magic_clauses: dict[str, str] = {
        "pe": "uint16(0) == 0x5A4D",
        "elf": "uint32(0) == 0x464C457F",
        "apk": "uint32(0) == 0x04034B50",
        "xapk": "uint32(0) == 0x04034B50",
        "jar": "uint32(0) == 0x04034B50",
        "spring_boot_jar": "uint32(0) == 0x04034B50",
        "war": "uint32(0) == 0x04034B50",
        "ooxml": "uint32(0) == 0x04034B50",
        "lnk": "uint32(0) == 0x0000004C",
        "ole2": "uint32(0) == 0xE011CFD0",
        "msi": "uint32(0) == 0xE011CFD0",
        "pdf": "uint32(0) == 0x46445025",
        "wasm": "uint32(0) == 0x6D736100",
        "minidump": "uint32(0) == 0x504D444D",
        "il2cpp_metadata": "uint32(0) == 0xFAB11BAF",
        "regf": "uint32(0) == 0x66676572",
        "evtx": "uint32(0) == 0x46666C45",
    }

    lines: list[str] = []
    if use_pe_module and picked_imports:
        lines.extend(['import "pe"', ""])
    lines.extend(
        [
            f"rule {rname}",
            "{",
            "  meta:",
            '    author = "Open-ReverseLab"',
            f'    generated = "{datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}"',
            f'    sample_name = "{_escape_yara_string(sample_name)}"',
        ]
    )
    if ioc_payload.get("program_sha256"):
        lines.append(f'    sha256 = "{_escape_yara_string(str(ioc_payload["program_sha256"]))}"')
    if ioc_payload.get("evidence_id"):
        lines.append(f'    evidence_id = "{_escape_yara_string(str(ioc_payload["evidence_id"]))}"')
    tags = ioc_payload.get("behavior_tags")
    if isinstance(tags, list) and tags:
        lines.append(f'    behavior_tags = "{_escape_yara_string(", ".join(str(t) for t in tags))}"')

    if selected_strings:
        lines.extend(["", "  strings:"])
        for idx, val in enumerate(selected_strings, start=1):
            lines.append(f'    $s{idx} = "{_escape_yara_string(val)}" ascii wide nocase')

    clauses: list[str] = []
    if not selected_strings and not (use_pe_module and picked_imports):
        # Never emit a match-everything rule (e.g. bare uint16(0) == 0x5A4D) when no discriminators exist
        clauses.append("false /* no discriminating IOC strings or PE IAT imports */")
    else:
        if artifact_format in magic_clauses:
            clauses.append(magic_clauses[artifact_format])
        else:
            clauses.append("filesize < 16MB")
        if selected_strings:
            threshold = 2 if len(selected_strings) >= 4 else 1
            clauses.append(f"{threshold} of ($s*)")
        if use_pe_module and picked_imports:
            checks = [
                f'pe.imports("{_escape_yara_string(lib)}", "{_escape_yara_string(name)}")'
                for _score, lib, name in picked_imports
            ]
            if len(checks) == 1:
                clauses.append(checks[0])
            else:
                clauses.append("(\n      " + " or\n      ".join(checks) + "\n    )")

    lines.extend(["", "  condition:"])
    for idx, clause in enumerate(clauses):
        suffix = " and" if idx < len(clauses) - 1 else ""
        if "\n" in clause:
            block = clause.splitlines()
            lines.append(f"    {block[0]}")
            lines.extend(block[1:-1])
            lines.append(f"{block[-1]}{suffix}")
        else:
            lines.append(f"    {clause}{suffix}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _has_yaml_unsafe_codepoint(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or code in (0x2028, 0x2029, 0xFFFE, 0xFFFF):
            return True
    return False


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    text = str(value)
    if _has_yaml_unsafe_codepoint(text):
        # JSON double-quoted string with ASCII escapes neutralizes C0/C1 controls & Unicode line breaks (U+0085/U+2028/U+2029)
        return json.dumps(text, ensure_ascii=True)
    if (
        text == ""
        or text.strip() != text
        or text.lower() in _YAML_RESERVED
        or (isinstance(value, str) and (bool(_YAML_NUM_RE.match(text)) or bool(_YAML_DATE_RE.match(text))))
        or text[0] in {"'", "-", "?", ":", "@", "`", "|", ">", "!", "%", "&", "*", "{", "}", "[", "]", "#", ",", "="}
        or any(ch in text for ch in "\\:#{}[]&,*>!%@`\"'\n\r\t\x00")
    ):
        return json.dumps(text, ensure_ascii=False)
    return text


def _dump_yaml(value: Any, indent: int = 0) -> list[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return [f"{prefix}{{}}"]
        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{prefix}{key}: {{}}")
                else:
                    lines.append(f"{prefix}{key}:")
                    lines.extend(_dump_yaml(item, indent + 2))
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{prefix}{key}: []")
                else:
                    lines.append(f"{prefix}{key}:")
                    lines.extend(_dump_yaml(item, indent + 2))
            else:
                lines.append(f"{prefix}{key}: {_yaml_scalar(item)}")
        return lines
    if isinstance(value, list):
        if not value:
            return [f"{prefix}[]"]
        lines = []
        for item in value:
            if isinstance(item, (dict, list)):
                nested = _dump_yaml(item, indent + 2)
                lines.append(f"{prefix}- {nested[0].lstrip()}")
                lines.extend(nested[1:])
            else:
                lines.append(f"{prefix}- {_yaml_scalar(item)}")
        return lines
    return [f"{prefix}{_yaml_scalar(value)}"]


def _sigma_rule_id(sample_name: str, kind: str, values: list[str]) -> str:
    material = "|".join([sample_name.lower(), kind.lower(), *sorted(v.lower() for v in values)])
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"reverselab:{material}"))


def _cat_values(ioc_payload: dict[str, Any], category: str) -> list[str]:
    raw_cats = ioc_payload.get("refined_categories")
    if not isinstance(raw_cats, dict):
        raw_cats = ioc_payload.get("categories")
    if not isinstance(raw_cats, dict):
        return []
    items = raw_cats.get(category)
    if not isinstance(items, list):
        return []
    out: list[str] = []
    for item in items:
        if isinstance(item, dict) and not _is_note_only_item(item):
            val = str(item.get("value") or "").strip()
            if val:
                out.append(val)
    return out


def render_sigma_stub(
    ioc_payload: dict[str, Any],
    *,
    title_prefix: str = "ReverseLab Auto Stub",
) -> str:
    """Render deterministic multi-document Sigma YAML stubs from an IOC payload."""
    sample_name = str(ioc_payload.get("sample_name") or "sample")
    artifact_format = str(ioc_payload.get("artifact_format") or "").strip().lower()
    today = datetime.now(UTC).strftime("%Y/%m/%d")
    sample_exec_rule: dict[str, Any] = {
        "title": f"{title_prefix} - Sample Execution - {sample_name}",
        "id": _sigma_rule_id(sample_name, "sample_exec", [sample_name]),
        "status": "experimental",
        "description": "Auto-generated execution anchor rule from Open-ReverseLab CLI.",
        "author": "Open-ReverseLab",
        "date": today,
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {
            "selection_image": {"Image|endswith": f"\\{sample_name}"},
            "condition": "selection_image",
        },
        "falsepositives": ["Benign execution of the same filename."],
        "level": "low",
        "tags": ["reverselab.auto_stub", "reverselab.behavior.execution"],
    }
    rules: list[dict[str, Any]] = [] if artifact_format == "campaign" else [sample_exec_rule]

    domains = [d for d in _cat_values(ioc_payload, "domains") if not _is_local_network_indicator(d)][:6]
    ips = [ip for ip in _cat_values(ioc_payload, "ipv4s") if not _is_local_network_indicator(ip)][:6]
    if domains or ips:
        detection: dict[str, Any] = {}
        if domains:
            detection["selection_host"] = {
                "DestinationHostname|contains": domains if len(domains) > 1 else domains[0]
            }
        if ips:
            detection["selection_ip"] = {"DestinationIp": ips if len(ips) > 1 else ips[0]}
        detection["condition"] = "1 of selection_*"
        rules.append(
            {
                "title": f"{title_prefix} - Network Activity - {sample_name}",
                "id": _sigma_rule_id(sample_name, "network", domains + ips),
                "status": "experimental",
                "description": "Auto-generated network rule from extracted domains/IPs.",
                "author": "Open-ReverseLab",
                "date": today,
                "logsource": {"product": "windows", "category": "network_connection"},
                "detection": detection,
                "falsepositives": ["Legitimate software contacting shared infrastructure."],
                "level": "medium",
                "tags": ["reverselab.auto_stub", "reverselab.behavior.network"],
            }
        )

    reg_paths = _cat_values(ioc_payload, "registry_paths")[:8]
    if reg_paths:
        rules.append(
            {
                "title": f"{title_prefix} - Registry Activity - {sample_name}",
                "id": _sigma_rule_id(sample_name, "registry", reg_paths),
                "status": "experimental",
                "description": "Auto-generated registry persistence/modification rule from IOC evidence.",
                "author": "Open-ReverseLab",
                "date": today,
                "logsource": {"product": "windows", "category": "registry_event"},
                "detection": {
                    "selection_registry": {
                        "TargetObject|contains": reg_paths if len(reg_paths) > 1 else reg_paths[0]
                    },
                    "condition": "selection_registry",
                },
                "falsepositives": ["Administrative policy or software installer updates."],
                "level": "medium",
                "tags": ["reverselab.auto_stub", "reverselab.behavior.registry"],
            }
        )

    file_paths = [
        fp for fp in _cat_values(ioc_payload, "file_paths") if not fp.lower().endswith(sample_name.lower())
    ][:6]
    if file_paths:
        rules.append(
            {
                "title": f"{title_prefix} - File Activity - {sample_name}",
                "id": _sigma_rule_id(sample_name, "file", file_paths),
                "status": "experimental",
                "description": "Auto-generated file artifact rule from extracted file paths.",
                "author": "Open-ReverseLab",
                "date": today,
                "logsource": {"product": "windows", "category": "file_event"},
                "detection": {
                    "selection_path": {
                        "TargetFilename|contains": file_paths if len(file_paths) > 1 else file_paths[0]
                    },
                    "condition": "selection_path",
                },
                "falsepositives": ["Installers or updaters writing to similar paths."],
                "level": "medium",
                "tags": ["reverselab.auto_stub", "reverselab.behavior.file"],
            }
        )

    dlls = [
        PureWindowsPath(v.replace("/", "\\")).name
        for v in _cat_values(ioc_payload, "file_artifacts")
        if v.lower().endswith(".dll")
        and PureWindowsPath(v.replace("/", "\\")).name.lower() not in _COMMON_DLLS
    ][:6]
    if dlls:
        rules.append(
            {
                "title": f"{title_prefix} - Image Load - {sample_name}",
                "id": _sigma_rule_id(sample_name, "image", dlls),
                "status": "experimental",
                "description": "Auto-generated non-standard DLL load rule.",
                "author": "Open-ReverseLab",
                "date": today,
                "logsource": {"product": "windows", "category": "image_load"},
                "detection": {
                    "selection_image_load": {
                        "ImageLoaded|endswith": [f"\\{d}" for d in dlls] if len(dlls) > 1 else f"\\{dlls[0]}"
                    },
                    "condition": "selection_image_load",
                },
                "falsepositives": ["Legitimate software loading the same modules."],
                "level": "medium",
                "tags": ["reverselab.auto_stub", "reverselab.behavior.image"],
            }
        )

    lolbins = [str(lb).strip().lower() for lb in (ioc_payload.get("lolbins") or []) if str(lb).strip()][:8]
    urls = _cat_values(ioc_payload, "urls")[:6]
    if lolbins and (urls or domains or reg_paths):
        cmd_terms = [*urls[:3], *domains[:3], *reg_paths[:2]]
        win_lolbins = list(
            dict.fromkeys(lb[:-4] if lb.endswith(".exe") else lb for lb in lolbins if lb not in _LINUX_LOLBINS)
        )
        lin_lolbins = list(dict.fromkeys(lb for lb in lolbins if lb in _LINUX_LOLBINS))
        if win_lolbins:
            win_imgs = [f"\\{lb}.exe" for lb in win_lolbins]
            rules.append(
                {
                    "title": f"{title_prefix} - Script/LOLBin CommandLine - {sample_name}",
                    "id": _sigma_rule_id(sample_name, "lolbin_cmdline", win_lolbins + cmd_terms),
                    "status": "experimental",
                    "description": "Auto-generated LOLBin/script staging command-line rule from static deobfuscation/delivery evidence.",
                    "author": "Open-ReverseLab",
                    "date": today,
                    "logsource": {"product": "windows", "category": "process_creation"},
                    "detection": {
                        "selection_lolbin": {
                            "Image|endswith": win_imgs if len(win_imgs) > 1 else win_imgs[0]
                        },
                        "selection_cmd": {
                            "CommandLine|contains": cmd_terms if len(cmd_terms) > 1 else cmd_terms[0]
                        },
                        "condition": "selection_lolbin and selection_cmd",
                    },
                    "falsepositives": ["Legitimate administrative automation referencing similar endpoints."],
                    "level": "high",
                    "tags": ["reverselab.auto_stub", "reverselab.behavior.lolbin"],
                }
            )
        if lin_lolbins:
            lin_imgs = [f"/{lb}" for lb in lin_lolbins]
            rules.append(
                {
                    "title": f"{title_prefix} - Linux Shell/Tool CommandLine - {sample_name}",
                    "id": _sigma_rule_id(sample_name, "linux_lolbin_cmdline", lin_lolbins + cmd_terms),
                    "status": "experimental",
                    "description": "Auto-generated Linux shell/tool staging command-line rule from static deobfuscation evidence.",
                    "author": "Open-ReverseLab",
                    "date": today,
                    "logsource": {"product": "linux", "category": "process_creation"},
                    "detection": {
                        "selection_lolbin": {
                            "Image|endswith": lin_imgs if len(lin_imgs) > 1 else lin_imgs[0]
                        },
                        "selection_cmd": {
                            "CommandLine|contains": cmd_terms if len(cmd_terms) > 1 else cmd_terms[0]
                        },
                        "condition": "selection_lolbin and selection_cmd",
                    },
                    "falsepositives": ["Legitimate administrative automation referencing similar endpoints."],
                    "level": "high",
                    "tags": ["reverselab.auto_stub", "reverselab.behavior.lolbin"],
                }
            )

    if not rules:
        rules.append(sample_exec_rule)
    docs = ["\n".join(_dump_yaml(rule)) for rule in rules]
    return "\n---\n".join(docs) + "\n"


__all__ = [
    "IOC_EXPORT_SCHEMA",
    "SUMMARY_ACCEPTED_SCHEMAS",
    "extract_iocs_from_adapter_findings",
    "extract_iocs_from_artifact",
    "extract_iocs_from_summary_dict",
    "extract_iocs_from_summary_file",
    "merge_ioc_payloads",
    "render_sigma_stub",
    "render_yara_stub",
]
