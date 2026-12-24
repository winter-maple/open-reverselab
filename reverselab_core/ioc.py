"""Zero-dependency IOC extraction plus YARA & Sigma detection stub renderers.

Operates directly on isomorphic IDA/Ghidra static summary JSON files
(`reverselab-ida-summary-v1`, `reverselab-ghidra-summary-v1/v2`, or legacy)
and emits `reverselab-ioc-v1` payloads compatible with MCP `refine_ioc_sources`,
`make_yara_stub`, and `make_sigma_stub`.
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
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n\"']+",
    re.IGNORECASE,
)
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\r\n\"'<>|?*]+")
ENV_PATH_RE = re.compile(
    r"%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA|TEMP|TMP|USERPROFILE|PUBLIC)%\\[^\r\n\"']*",
    re.IGNORECASE,
)
DLL_RE = re.compile(r"\b[a-zA-Z0-9._-]+\.(?:dll|drv|exe|sys)\b", re.IGNORECASE)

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
            "virtualallocex",
            "virtualprotectex",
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
_YAML_RESERVED = frozenset({"true", "false", "null", "yes", "no", "on", "off", "~"})
_YAML_NUM_RE = re.compile(r"^[+-]?(?:0[xXoObB][0-9A-Fa-f_]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)$")
_COMMON_DLLS = frozenset(
    {
        "advapi32.dll",
        "comdlg32.dll",
        "gdi32.dll",
        "kernel32.dll",
        "ntdll.dll",
        "shell32.dll",
        "user32.dll",
    }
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
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_local_network_indicator(value: str) -> bool:
    lowered = value.lower()
    if lowered in {"localhost", "::1", "127.0.0.1"}:
        return True
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in _LOCAL_NETS)
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified


def _normalize_url(url: str) -> str:
    return url.rstrip(").,;]")


def _url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").strip()
    except ValueError:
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
    if key not in bucket:
        bucket[key] = {"value": normalized, "sources": []}
    ref = {"source_type": source_type, "source_ref": source_ref}
    if ref not in bucket[key]["sources"]:
        bucket[key]["sources"].append(ref)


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


def extract_iocs_from_summary_dict(
    summary: dict[str, Any],
    *,
    sample_name: str = "",
) -> dict[str, Any]:
    """Extract IOCs, behavior tags, and deterministic evidence_id from a static summary dict."""
    if not isinstance(summary, dict):
        raise ValueError("static summary root must be a JSON object")
    raw_schema = summary.get("export_schema")
    schema = raw_schema.strip() if isinstance(raw_schema, str) and raw_schema.strip() else "legacy"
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

    text_sources = _collect_text_sources(summary)
    found: dict[str, dict[str, Any]] = {}
    for src in text_sources:
        text = src["text"]
        stype = src["source_type"]
        sref = src["source_ref"]

        for raw in URL_RE.findall(text):
            url = _normalize_url(raw)
            _push_match(found, "urls", url, stype, sref)
            host = _url_host(url)
            if host and not _is_ip_literal(host):
                _push_match(found, "domains", host, stype, sref)

        for raw in EMAIL_RE.findall(text):
            _push_match(found, "emails", raw, stype, sref)
            domain = raw.split("@", 1)[-1].strip()
            if domain:
                _push_match(found, "domains", domain, stype, sref)

        for raw in IPV4_RE.findall(text):
            if _valid_ipv4(raw):
                _push_match(found, "ipv4s", raw, stype, sref)

        for raw in REGISTRY_RE.findall(text):
            _push_match(found, "registry_paths", raw, stype, sref)

        for raw in WIN_PATH_RE.findall(text):
            _push_match(found, "file_paths", raw.rstrip(").,;]`"), stype, sref)

        for raw in ENV_PATH_RE.findall(text):
            _push_match(found, "file_paths", raw.rstrip(").,;]`"), stype, sref)

        for raw in DLL_RE.findall(text):
            _push_match(found, "file_artifacts", raw, stype, sref)

    categories: dict[str, list[dict[str, Any]]] = {
        cat: sorted(values.values(), key=lambda item: str(item["value"]).lower())
        for cat, values in sorted(found.items())
    }
    import_entries, behavior_tags = _collect_imports_and_behaviors(summary)

    counts: dict[str, int] = {cat: len(items) for cat, items in categories.items()}
    counts["total_iocs"] = sum(len(items) for items in categories.values())
    counts["imports"] = len(import_entries)
    counts["text_sources"] = len(text_sources)

    fp_blob = json.dumps(
        {
            "sample_name": resolved_name,
            "categories": {cat: [it["value"] for it in items] for cat, items in categories.items()},
            "behavior_tags": behavior_tags,
            "imports": [f"{it['library']}!{it['name']}" for it in import_entries[:30]],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    evidence_id = f"ev_ioc_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "export_schema": IOC_EXPORT_SCHEMA,
        "evidence_id": evidence_id,
        "sample_name": resolved_name,
        "program_sha256": program_sha256,
        "source_schema": schema,
        "behavior_tags": behavior_tags,
        "categories": categories,
        "counts": counts,
        "top_imports": import_entries[:30],
    }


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
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
        .replace("\x00", "\\x00")
    )


def _yara_rule_name(sample_name: str, explicit_name: str = "") -> str:
    raw = explicit_name.strip() or Path(sample_name).stem or "sample"
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = f"sample_{cleaned}" if cleaned else "sample_rule"
    return f"reverselab_{cleaned.lower()}"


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
            if not isinstance(item, dict):
                continue
            val = str(item.get("value") or "").replace("\r", " ").replace("\n", " ").strip()
            if len(val) < 4:
                continue
            key = val.lower()
            if key in seen:
                continue
            seen.add(key)
            candidates.append((base_score + min(len(val), 40), val[:120]))
    candidates.sort(key=lambda pair: (-pair[0], pair[1].lower()))
    selected_strings = [val for _score, val in candidates[: max(0, max_strings)]]

    raw_imports = ioc_payload.get("top_imports")
    selected_imports: list[tuple[int, str, str]] = []
    if isinstance(raw_imports, list):
        seen_imp: set[tuple[str, str]] = set()
        for item in raw_imports:
            if not isinstance(item, dict):
                continue
            lib = str(item.get("library") or "").strip()
            name = str(item.get("name") or "").strip()
            if not lib or not name:
                continue
            ikey = (lib.lower(), name.lower())
            if ikey in seen_imp:
                continue
            seen_imp.add(ikey)
            score = 30 if lib.lower() in _HIGH_SIGNAL_LIBS else 10
            if any(name.lower() in markers for markers in BEHAVIOR_API_MARKERS.values()):
                score += 40
            selected_imports.append((score, lib, name))
    selected_imports.sort(key=lambda row: (-row[0], row[1].lower(), row[2].lower()))
    picked_imports = selected_imports[: max(0, max_imports)]

    lines = [
        'import "pe"',
        "",
        f"rule {rname}",
        "{",
        "  meta:",
        '    author = "Open-ReverseLab"',
        f'    generated = "{datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}"',
        f'    sample_name = "{_escape_yara_string(sample_name)}"',
    ]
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

    clauses: list[str] = ["uint16(0) == 0x5A4D"]
    if selected_strings:
        threshold = 2 if len(selected_strings) >= 4 else 1
        clauses.append(f"{threshold} of ($s*)")
    if picked_imports:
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


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    text = str(value)
    if (
        text == ""
        or text.strip() != text
        or text.lower() in _YAML_RESERVED
        or (isinstance(value, str) and bool(_YAML_NUM_RE.match(text)))
        or text[0] in {"'", "-", "?", ":", "@", "`", "|", ">", "!", "%", "&", "*", "{", "}", "[", "]", "#", ","}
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
        if isinstance(item, dict):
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
    today = datetime.now(UTC).strftime("%Y/%m/%d")
    rules: list[dict[str, Any]] = [
        {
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
    ]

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

    docs = ["\n".join(_dump_yaml(rule)) for rule in rules]
    return "\n---\n".join(docs) + "\n"


__all__ = [
    "IOC_EXPORT_SCHEMA",
    "SUMMARY_ACCEPTED_SCHEMAS",
    "extract_iocs_from_summary_dict",
    "extract_iocs_from_summary_file",
    "render_sigma_stub",
    "render_yara_stub",
]
