"""Pure stateless IOC extraction, source classification, and Markdown rendering helpers."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from ._procmon_presets import PRESET_FILTERS

URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>`]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n\"']+",
    re.IGNORECASE,
)
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\r\n\"'<>|?*]+")
ENV_PATH_RE = re.compile(r"%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA|TEMP|TMP|USERPROFILE|PUBLIC)%\\[^\r\n\"']*", re.IGNORECASE)
DLL_RE = re.compile(r"\b[a-zA-Z0-9._-]+\.(?:dll|drv|exe|sys)\b", re.IGNORECASE)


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


def _normalize_url(url: str) -> str:
    return url.rstrip(").,;]")


def _url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").strip()
    except ValueError:
        return ""


def _collect_text_sources(
    summary_data: dict[str, Any],
    triage_result: dict[str, Any],
    note_text: str,
) -> list[dict[str, str]]:
    sources: list[dict[str, str]] = []

    for item in summary_data.get("strings", []) if isinstance(summary_data.get("strings"), list) else []:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value", "")).strip()
        if value:
            sources.append(
                {
                    "source_type": "summary_string",
                    "source_ref": str(item.get("address", "")),
                    "text": value,
                }
            )

    triage_strings = ((triage_result.get("strings", {}) or {}).get("stdout", {}) or {}).get("strings", []) or []
    for index, item in enumerate(triage_strings[:500]):
        text = str(item).strip()
        if text:
            sources.append(
                {
                    "source_type": "triage_string",
                    "source_ref": str(index),
                    "text": text,
                }
            )

    if note_text.strip():
        sources.append(
            {
                "source_type": "note",
                "source_ref": "note",
                "text": note_text,
            }
        )

    return sources


def _push_match(store: dict[str, dict[str, Any]], category: str, value: str, source: dict[str, str]) -> None:
    bucket = store.setdefault(category, {})
    normalized = value.strip()
    if not normalized:
        return
    key = normalized.lower()
    if key not in bucket:
        bucket[key] = {
            "value": normalized,
            "sources": [],
        }
    source_entry = {
        "source_type": source["source_type"],
        "source_ref": source["source_ref"],
    }
    if source_entry not in bucket[key]["sources"]:
        bucket[key]["sources"].append(source_entry)


def _extract_from_texts(text_sources: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for source in text_sources:
        text = source["text"]

        for raw in URL_RE.findall(text):
            normalized_url = _normalize_url(raw)
            _push_match(found, "urls", normalized_url, source)
            host = _url_host(normalized_url)
            if host and not _is_ip_literal(host):
                _push_match(found, "domains", host, source)

        for raw in EMAIL_RE.findall(text):
            _push_match(found, "emails", raw, source)
            domain = raw.split("@", 1)[-1].strip()
            if domain:
                _push_match(found, "domains", domain, source)

        for raw in IPV4_RE.findall(text):
            if _valid_ipv4(raw):
                _push_match(found, "ipv4s", raw, source)

        for raw in REGISTRY_RE.findall(text):
            _push_match(found, "registry_paths", raw, source)

        for raw in WIN_PATH_RE.findall(text):
            _push_match(found, "file_paths", raw.rstrip(").,;]`"), source)

        for raw in ENV_PATH_RE.findall(text):
            _push_match(found, "file_paths", raw.rstrip(").,;]`"), source)

        for raw in DLL_RE.findall(text):
            _push_match(found, "file_artifacts", raw, source)

    return found


def _extract_import_artifacts(summary_data: dict[str, Any], triage_result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    imports: list[dict[str, Any]] = []
    if isinstance(summary_data.get("imports"), list):
        imports.extend(item for item in summary_data.get("imports", []) if isinstance(item, dict))
    triage_imports = ((triage_result.get("imports", {}) or {}).get("stdout", {}) or {}).get("imports", []) or []
    imports.extend(item for item in triage_imports if isinstance(item, dict))
    pe_inspect = triage_result.get("pe_inspect") if isinstance(triage_result.get("pe_inspect"), dict) else {}
    delay_imports = pe_inspect.get("delay_imports") if isinstance(pe_inspect.get("delay_imports"), dict) else {}
    for dll_name, funcs in delay_imports.items():
        if not isinstance(funcs, list):
            continue
        for fn_name in funcs:
            if isinstance(fn_name, str) and fn_name.strip():
                imports.append({"library": str(dll_name), "name": fn_name.strip(), "address": ""})

    import_entries: list[dict[str, Any]] = []
    import_names: set[str] = set()
    seen_entries: set[tuple[str, str, str]] = set()
    for item in imports:
        lib = str(item.get("libname") or item.get("namespace") or item.get("library") or item.get("dll") or "").strip()
        name = str(item.get("name") or "").strip()
        addr = item.get("plt", item.get("address", ""))
        key = (lib.lower(), name.lower(), str(addr).lower())
        if key in seen_entries:
            continue
        seen_entries.add(key)
        import_entries.append({"library": lib, "name": name, "address": addr})
        if name:
            import_names.add(name.lower())
    behavior_tags: list[str] = []
    for preset, spec in PRESET_FILTERS.items():
        markers = {str(item).lower() for item in spec.get("api_markers", [])}
        if import_names.intersection(markers):
            behavior_tags.append(preset)
    return import_entries, behavior_tags


def _serialize_categories(found: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    for category, values in found.items():
        ordered = sorted(values.values(), key=lambda item: item["value"].lower())
        result[category] = ordered
    return result


def _source_class(item: dict[str, Any]) -> tuple[str, list[str]]:
    source_types = sorted(
        {
            str(src.get("source_type", "")).strip()
            for src in item.get("sources", [])
            if isinstance(src, dict) and str(src.get("source_type", "")).strip()
        }
    )
    static_types = {"summary_string", "triage_string"}
    has_static = any(source in static_types for source in source_types)
    has_note = "note" in source_types
    if has_static and has_note:
        return "mixed", source_types
    if has_static:
        return "static_confirmed", source_types
    if has_note:
        return "note_only", source_types
    return "other", source_types


def _render_ioc_markdown(payload: dict[str, Any]) -> str:
    lines = [
        f"# IOC Extraction: {payload['sample_name']}",
        "",
        f"生成时间：{datetime.now().isoformat(timespec='seconds')}",
        "",
        "## 1. Inputs",
        "",
        f"- Sample Path: `{payload.get('sample_path', '')}`",
        f"- Summary Path: `{payload.get('summary_path', '')}`",
        f"- Note Path: `{payload.get('note_path', '')}`",
        f"- Behavior Tags: `{', '.join(payload.get('behavior_tags', []))}`" if payload.get("behavior_tags") else "- Behavior Tags: ``",
        "",
        "## 2. Categories",
        "",
    ]

    for category, items in payload.get("categories", {}).items():
        lines.extend([f"### {category}", ""])
        if not items:
            lines.append("- 无匹配。")
            lines.append("")
            continue
        for item in items:
            refs = ", ".join(f"{src['source_type']}:{src['source_ref']}" for src in item.get("sources", [])[:5])
            lines.append(f"- `{item['value']}`")
            lines.append(f"  来源：`{refs}`")
        lines.append("")

    lines.extend(["## 3. Import Artifacts", ""])
    imports = payload.get("top_imports", [])
    if imports:
        for item in imports:
            addr = item.get("address", "")
            addr_text = f" @ {addr}" if str(addr).strip() else ""
            lines.append(f"- `{item.get('library', '')}!{item.get('name', '')}`{addr_text}")
    else:
        lines.append("- 无导入快照。")

    lines.extend(["", "## 4. Summary", ""])
    counts = payload.get("counts", {})
    for key, value in counts.items():
        lines.append(f"- `{key}`: `{value}`")

    return "\n".join(lines) + "\n"


def _render_refined_markdown(payload: dict[str, Any]) -> str:
    lines = [
        f"# IOC Source Refinement: {payload['sample_name']}",
        "",
        f"生成时间：{datetime.now().isoformat(timespec='seconds')}",
        "",
        f"- Input IOC JSON: `{payload.get('ioc_json_path', '')}`",
        f"- Static Confirmed: `{payload.get('counts', {}).get('static_confirmed', 0)}`",
        f"- Mixed: `{payload.get('counts', {}).get('mixed', 0)}`",
        f"- Note Only: `{payload.get('counts', {}).get('note_only', 0)}`",
        "",
    ]

    for category, items in payload.get("refined_categories", {}).items():
        lines.extend([f"## {category}", ""])
        if not items:
            lines.append("- 无条目。")
            lines.append("")
            continue
        for item in items:
            lines.append(f"- `{item.get('value', '')}`")
            lines.append(f"  分类：`{item.get('source_class', '')}`")
            lines.append(f"  来源类型：`{', '.join(item.get('source_types', []))}`")
        lines.append("")

    return "\n".join(lines) + "\n"
