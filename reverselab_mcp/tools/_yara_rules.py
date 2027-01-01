"""Pure stateless YARA selection, scoring, and rule rendering helpers for `yara_stub`."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reverselab_core.ioc import BEHAVIOR_API_MARKERS, _is_local_network_indicator

from ..utils import slug
from ._api_presets import PRESET_APIS

DEFAULT_NOISY_STRINGS = {
    "mz",
    "this program cannot be run in dos mode",
    ".text",
    "text",
    ".data",
    "data",
    ".rdata",
    "rdata",
    ".pdata",
    "pdata",
    ".didat",
    "didat",
    ".rsrc",
    "rsrc",
    ".reloc",
    "reloc",
    "fothk",
    "richt",
}
TRIAGE_STRING_RE = re.compile(
    r"^\s*\d+\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+\d+\s+\d+\s+\([^)]+\)\s+\S+\s+(.*)$"
)
LOW_SIGNAL_LIBRARIES = {
    "gdi32.dll",
    "user32.dll",
    "comdlg32.dll",
}
HIGH_SIGNAL_LIBRARIES = {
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


def _safe_text(value: Any) -> str:
    return str(value or "").strip()


def _is_non_iat_import(item: dict[str, Any]) -> bool:
    addr = _safe_text(item.get("address")).lower()
    src = _safe_text(item.get("source")).lower()
    return addr in {"pinvoke", "delay_load"} or src in {"pinvoke", "delay_load"} or bool(
        item.get("is_pinvoke") or item.get("is_delay_load")
    )


def _collect_imports(
    summary_data: dict[str, Any],
    triage_result: dict[str, Any],
    ioc_data: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    combined: list[dict[str, str]] = []
    raw_items: list[dict[str, Any]] = []
    if isinstance(summary_data.get("imports"), list):
        raw_items.extend(item for item in summary_data.get("imports", []) if isinstance(item, dict))
    triage_imports = ((triage_result.get("imports", {}) or {}).get("stdout", {}) or {}).get("imports", []) or []
    raw_items.extend(item for item in triage_imports if isinstance(item, dict))
    if isinstance(ioc_data, dict) and isinstance(ioc_data.get("top_imports"), list):
        raw_items.extend(item for item in ioc_data.get("top_imports", []) if isinstance(item, dict))

    seen: set[tuple[str, str]] = set()
    for item in raw_items:
        if _is_non_iat_import(item):
            continue
        library = _safe_text(item.get("libname") or item.get("namespace") or item.get("library"))
        name = _safe_text(item.get("name"))
        if not library or not name:
            continue
        key = (library.lower(), name.lower())
        if key in seen:
            continue
        seen.add(key)
        combined.append({"library": library, "name": name})
    return combined


def _string_score(value: str, source: str) -> int:
    lower = value.lower()
    score = 0
    if source in {"url", "registry_path", "file_path", "email"}:
        score += 90
    elif source in {"domain", "ipv4"}:
        score += 75
    elif source == "api_symbol":
        score += 70
    elif source == "file_artifact":
        score += 45
    elif source == "summary_string":
        score += 35
    elif source == "triage_string":
        score += 25

    if "\\" in value or "/" in value:
        score += 15
    if any(ch.isdigit() for ch in value):
        score += 8
    if len(value) >= 12:
        score += 8
    if lower.endswith((".dll", ".exe", ".sys", ".drv")):
        score -= 10
    if lower in DEFAULT_NOISY_STRINGS:
        score -= 100
    return score


def _clean_string_candidate(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").strip().strip("`")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:120]


def _is_good_string(value: str) -> bool:
    if not value or len(value) < 4:
        return False
    lower = value.lower()
    lower_clean = lower.strip("!@#$%^&*()[]{};:'\"`~.,<>/?\\|+-=_ ")
    if lower in DEFAULT_NOISY_STRINGS or lower_clean in DEFAULT_NOISY_STRINGS:
        return False
    if "this program cannot be run in dos mode" in lower:
        return False
    if re.match(r"^\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+", lower):
        return False
    if value.count(" ") > 10:
        return False
    if any(ord(ch) < 32 for ch in value):
        return False
    if "\\x" in value:
        return False
    alnum_count = sum(ch.isalnum() for ch in value)
    if alnum_count < max(4, len(value) // 5):
        return False
    return True


def _parse_triage_string(text: str) -> str:
    match = TRIAGE_STRING_RE.match(text)
    if match:
        return match.group(1).strip()
    marker_match = re.search(r"\s(?:ascii|utf8|wide|utf16le|utf16be)\s+(.+)$", text, re.IGNORECASE)
    if marker_match:
        return marker_match.group(1).strip()
    if re.search(r"\s(?:ascii|utf8|wide|utf16le|utf16be)\s*$", text, re.IGNORECASE):
        return ""
    for marker in (" ascii ", " utf8 ", " wide ", " utf16le ", " utf16be "):
        if marker in text:
            return text.split(marker, 1)[1].strip()
    return text.strip()


def _collect_ioc_strings(ioc_data: dict[str, Any]) -> list[dict[str, str]]:
    category_map = {
        "urls": "url",
        "domains": "domain",
        "ipv4s": "ipv4",
        "emails": "email",
        "registry_paths": "registry_path",
        "file_paths": "file_path",
        "file_artifacts": "file_artifact",
    }
    candidates: list[dict[str, str]] = []
    raw_cats = ioc_data.get("refined_categories")
    if not isinstance(raw_cats, dict):
        raw_cats = ioc_data.get("categories")
    categories = raw_cats if isinstance(raw_cats, dict) else {}
    for category, source in category_map.items():
        items = categories.get(category, [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            if _safe_text(item.get("source_class")).lower() == "note_only":
                continue
            sources = item.get("sources", [])
            source_types = {
                str(src.get("source_type", "")).strip().lower()
                for src in sources
                if isinstance(src, dict)
            }
            if source_types and source_types == {"note"}:
                continue
            value = _clean_string_candidate(_safe_text(item.get("value")))
            if category == "ipv4s" and _is_local_network_indicator(value):
                continue
            if _is_good_string(value):
                candidates.append({"value": value, "source": source})
    # Promote high-signal .NET P/Invoke & delay-load API names to matchable YARA strings
    if isinstance(ioc_data.get("top_imports"), list):
        for imp in ioc_data["top_imports"]:
            if not isinstance(imp, dict) or not _is_non_iat_import(imp):
                continue
            api_name = _clean_string_candidate(_safe_text(imp.get("name")))
            if api_name and _is_good_string(api_name) and any(
                api_name.lower() in markers for markers in BEHAVIOR_API_MARKERS.values()
            ):
                candidates.append({"value": api_name, "source": "api_symbol"})
    return candidates


def _collect_summary_strings(summary_data: dict[str, Any], triage_result: dict[str, Any]) -> list[dict[str, str]]:
    candidates: list[dict[str, str]] = []
    summary_strings = summary_data.get("strings", []) if isinstance(summary_data.get("strings"), list) else []
    for item in summary_strings:
        if not isinstance(item, dict):
            continue
        value = _clean_string_candidate(_safe_text(item.get("value")))
        if len(value) >= 6 and _is_good_string(value):
            candidates.append({"value": value, "source": "summary_string"})

    triage_strings = ((triage_result.get("strings", {}) or {}).get("stdout", {}) or {}).get("strings", []) or []
    for item in triage_strings:
        value = _clean_string_candidate(_parse_triage_string(_safe_text(item)))
        if not re.search(r"[a-z]{3,}", value):
            continue
        if len(value) >= 6 and _is_good_string(value):
            candidates.append({"value": value, "source": "triage_string"})
    return candidates


def _pick_strings(ioc_data: dict[str, Any], summary_data: dict[str, Any], triage_result: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in _collect_ioc_strings(ioc_data) + _collect_summary_strings(summary_data, triage_result):
        value = item["value"]
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        ranked.append(
            {
                "value": value,
                "source": item["source"],
                "score": _string_score(value, item["source"]),
            }
        )
    ranked.sort(key=lambda item: (-item["score"], -len(item["value"]), item["value"].lower()))
    return ranked[: max(0, limit)]


def _import_score(item: dict[str, str]) -> int:
    library = item["library"].lower()
    name = item["name"]
    score = 10
    if library in HIGH_SIGNAL_LIBRARIES:
        score += 20
    if library in LOW_SIGNAL_LIBRARIES:
        score -= 10
    for preset_name, apis in PRESET_APIS.items():
        if name in apis:
            score += 40
            if preset_name in {"network", "crypto", "registry", "process", "antidebug"}:
                score += 10
            break
    if name.startswith(("Nt", "Zw", "Crypt", "BCrypt", "WinHttp", "Internet", "CreateProcess", "Reg")):
        score += 12
    return score


def _pick_imports(
    summary_data: dict[str, Any],
    triage_result: dict[str, Any],
    limit: int,
    ioc_data: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    items = _collect_imports(summary_data, triage_result, ioc_data=ioc_data)
    ranked = [
        {
            "library": item["library"],
            "name": item["name"],
            "score": _import_score(item),
        }
        for item in items
    ]
    ranked.sort(key=lambda item: (-item["score"], item["library"].lower(), item["name"].lower()))
    return ranked[: max(0, limit)]


def _escape_yara_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
        .replace("\x00", "\\x00")
    )


def _rule_name(sample_name: str, explicit_rule_name: str) -> str:
    raw = slug(explicit_rule_name or Path(sample_name).stem)
    base = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    if not base or not (base[0].isalpha() or base[0] == "_"):
        base = f"sample_{base}" if base else "sample_rule"
    full = f"reverselab_{base}"
    # libyara enforces a 128-byte identifier ceiling
    return full[:128].rstrip("_") or "reverselab_sample_rule"


_YARA_MAGIC_BY_FORMAT: dict[str, str] = {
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
}


def _build_condition_clauses(
    strings: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    artifact_format: str = "pe",
) -> list[str]:
    fmt = (artifact_format or "pe").strip().lower()
    use_pe_imports = fmt == "pe" and bool(imports)
    if not strings and not use_pe_imports:
        return ["false /* no discriminating IOC strings or PE IAT imports */"]
    clauses: list[str] = [_YARA_MAGIC_BY_FORMAT[fmt] if fmt in _YARA_MAGIC_BY_FORMAT else "filesize < 16MB"]
    if strings:
        threshold = 2 if len(strings) >= 4 else 1
        clauses.append(f"{threshold} of ($s*)")
    if use_pe_imports:
        import_checks = [
            f'pe.imports("{_escape_yara_string(item["library"])}", "{_escape_yara_string(item["name"])}")'
            for item in imports[:6]
        ]
        if len(import_checks) == 1:
            clauses.append(import_checks[0])
        else:
            clauses.append("(\n      " + " or\n      ".join(import_checks) + "\n    )")
    return clauses


def _render_rule(payload: dict[str, Any]) -> str:
    strings = payload["selected_strings"]
    imports = payload["selected_imports"]
    hashes = payload.get("hashes", {})
    behavior_tags = payload.get("behavior_tags", [])
    artifact_format = _safe_text(payload.get("artifact_format")) or "pe"
    use_pe_imports = artifact_format.lower() == "pe" and bool(imports)
    condition_clauses = _build_condition_clauses(strings, imports, artifact_format=artifact_format)

    lines: list[str] = []
    if use_pe_imports:
        lines.extend(['import "pe"', ""])
    lines.extend(
        [
            f"rule {payload['rule_name']}",
            "{",
            "  meta:",
            '    author = "ReverseLabToolsMCP"',
            f'    generated = "{payload["generated_at"]}"',
            f'    sample_name = "{_escape_yara_string(payload["sample_name"])}"',
        ]
    )
    if hashes.get("sha256"):
        lines.append(f'    sha256 = "{hashes["sha256"]}"')
    if hashes.get("md5"):
        lines.append(f'    md5 = "{hashes["md5"]}"')
    if payload.get("summary_path"):
        lines.append(f'    summary_path = "{_escape_yara_string(payload["summary_path"])}"')
    if payload.get("ioc_json_path"):
        lines.append(f'    ioc_json_path = "{_escape_yara_string(payload["ioc_json_path"])}"')
    if behavior_tags:
        lines.append(f'    behavior_tags = "{_escape_yara_string(", ".join(behavior_tags))}"')

    if strings:
        lines.extend(["", "  strings:"])
        for index, item in enumerate(strings, start=1):
            lines.append(f'    $s{index} = "{_escape_yara_string(item["value"])}" ascii wide nocase')

    lines.extend(["", "  condition:"])
    if len(condition_clauses) == 1:
        lines.append(f"    {condition_clauses[0]}")
    else:
        for index, clause in enumerate(condition_clauses):
            suffix = " and" if index < len(condition_clauses) - 1 else ""
            if "\n" in clause:
                block_lines = clause.splitlines()
                lines.append(f"    {block_lines[0]}")
                for inner in block_lines[1:-1]:
                    lines.append(inner)
                lines.append(f"{block_lines[-1]}{suffix}")
            else:
                lines.append(f"    {clause}{suffix}")
    lines.append("}")
    return "\n".join(lines) + "\n"
