"""Pure stateless IOC extraction, source classification, and Markdown rendering helpers."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from reverselab_core.ioc import (
    BEHAVIOR_API_MARKERS,
    DLL_RE,
    EMAIL_RE,
    ENV_PATH_RE,
    IPV4_RE,
    REGISTRY_RE,
    URL_RE,
    WIN_PATH_RE,
    _MAX_SOURCES_PER_IOC,
    _VERSION_QUAD_PREFIX_RE,
    _is_benign_schema_host,
    _is_ip_literal,
    _is_template_url,
    _is_valid_domain,
    _normalize_url,
    _url_host,
    _valid_ipv4,
)

from ._procmon_presets import PRESET_FILTERS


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

    for fn in summary_data.get("functions", []) if isinstance(summary_data.get("functions"), list) else []:
        if not isinstance(fn, dict):
            continue
        fn_ref = str(fn.get("name") or fn.get("entry") or fn.get("address") or "")
        for sref in (fn.get("string_refs") or fn.get("strings") or []):
            sval = str(sref.get("value") or sref.get("text") or "") if isinstance(sref, dict) else str(sref or "")
            sval = sval.strip()
            if sval:
                sources.append(
                    {
                        "source_type": "summary_string",
                        "source_ref": fn_ref,
                        "text": sval,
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
    if len(bucket[key]["sources"]) < _MAX_SOURCES_PER_IOC and source_entry not in bucket[key]["sources"]:
        bucket[key]["sources"].append(source_entry)


def _extract_from_texts(text_sources: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for source in text_sources:
        text = source["text"]

        for raw in URL_RE.findall(text):
            normalized_url = _normalize_url(raw)
            if _is_template_url(normalized_url):
                continue
            host = _url_host(normalized_url)
            if host and _is_benign_schema_host(host):
                continue
            _push_match(found, "urls", normalized_url, source)
            if host and not _is_ip_literal(host):
                _push_match(found, "domains", host, source)

        for raw in EMAIL_RE.findall(text):
            domain = raw.split("@", 1)[-1].strip()
            if not _is_valid_domain(domain) or _is_benign_schema_host(domain):
                continue
            _push_match(found, "emails", raw, source)
            _push_match(found, "domains", domain, source)

        for m in IPV4_RE.finditer(text):
            raw = m.group(0)
            if not _valid_ipv4(raw):
                continue
            prefix = text[max(0, m.start() - 32) : m.start()]
            if _VERSION_QUAD_PREFIX_RE.search(prefix):
                continue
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
    for fn in summary_data.get("functions", []) if isinstance(summary_data.get("functions"), list) else []:
        if not isinstance(fn, dict):
            continue
        for iref in fn.get("import_refs") or []:
            if isinstance(iref, dict):
                imports.append(iref)
            elif isinstance(iref, str) and iref.strip():
                imports.append({"library": "", "name": iref.strip(), "address": ""})
        for callee in fn.get("callees") or []:
            cname = str(callee.get("name") or "") if isinstance(callee, dict) else str(callee or "")
            cname = cname.strip()
            if cname and any(cname.lower() in m for m in BEHAVIOR_API_MARKERS.values()):
                imports.append({"library": "", "name": cname, "address": ""})
    triage_imports = ((triage_result.get("imports", {}) or {}).get("stdout", {}) or {}).get("imports", []) or []
    imports.extend(item for item in triage_imports if isinstance(item, dict))
    pe_inspect = triage_result.get("pe_inspect") if isinstance(triage_result.get("pe_inspect"), dict) else {}
    delay_imports = pe_inspect.get("delay_imports") if isinstance(pe_inspect.get("delay_imports"), dict) else {}
    for dll_name, funcs in delay_imports.items():
        if not isinstance(funcs, list):
            continue
        for fn_name in funcs:
            if isinstance(fn_name, str) and fn_name.strip():
                imports.append({"library": str(dll_name), "name": fn_name.strip(), "address": "delay_load"})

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
    for tag, markers in BEHAVIOR_API_MARKERS.items():
        if tag not in behavior_tags and import_names.intersection(markers):
            behavior_tags.append(tag)
    return import_entries, behavior_tags


def _serialize_categories(found: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    for category, values in found.items():
        ordered = sorted(values.values(), key=lambda item: item["value"].lower())
        result[category] = ordered
    return result


_STATIC_SOURCE_PREFIXES = (
    "sample:",
    "adapter:",
    "summary:",
    "function:",
    "pe_",
    "dotnet_",
    "elf_",
    "macho_",
    "apk_",
    "dex_",
    "java_",
    "maldoc_",
    "script_",
    "pcap_",
    "pyc_",
    "python_",
    "electron_",
    "rust_",
    "go_",
    "firmware_",
    "wasm_",
    "minidump_",
)


def _is_static_source_type(source_type: str) -> bool:
    low = source_type.strip().lower()
    if not low or low == "note":
        return False
    if low in {"summary_string", "triage_string", "static_summary", "adapter_finding"}:
        return True
    if low.endswith("_string") or low.endswith("_strings"):
        return True
    return low.startswith(_STATIC_SOURCE_PREFIXES)


def _source_class(item: dict[str, Any]) -> tuple[str, list[str]]:
    source_types = sorted(
        {
            str(src.get("source_type", "")).strip()
            for src in item.get("sources", [])
            if isinstance(src, dict) and str(src.get("source_type", "")).strip()
        }
    )
    has_static = any(_is_static_source_type(source) for source in source_types)
    has_note = any(source.lower() == "note" for source in source_types)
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
        *(
            [f"- Other: `{payload.get('counts', {}).get('other', 0)}`"]
            if payload.get("counts", {}).get("other", 0)
            else []
        ),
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
