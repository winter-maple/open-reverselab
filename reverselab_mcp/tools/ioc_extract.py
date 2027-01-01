from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..artifact_edges import (
    IOC_ACCEPTED_FORMATS,
    IOC_REFINED_SCHEMA_V1,
    IOC_SCHEMA_V1,
)
from ..config import IOC_EXPORTS_DIR, NOTES_DIR
from ..effects import WRITES_ARTIFACT, WRITES_ARTIFACT_WITH_PROCESS
from ..errors import ToolError
from ..paths import (
    anchor_path,
    ensure_under,
    is_root_itself,
    resolve_existing_under,
    resolve_file,
    resolve_summary,
    validate_export_schema,
)
from ..profiles import PE_ONLY
from ..registry import _tool
from ..utils import slug
from . import ghidra_summary, triage
from ._ioc_engine import (
    DLL_RE as DLL_RE,
    EMAIL_RE as EMAIL_RE,
    ENV_PATH_RE as ENV_PATH_RE,
    IPV4_RE as IPV4_RE,
    REGISTRY_RE as REGISTRY_RE,
    URL_RE as URL_RE,
    WIN_PATH_RE as WIN_PATH_RE,
    _collect_text_sources as _collect_text_sources,
    _extract_from_texts as _extract_from_texts,
    _extract_import_artifacts as _extract_import_artifacts,
    _is_ip_literal as _is_ip_literal,
    _normalize_url as _normalize_url,
    _push_match as _push_match,
    _render_ioc_markdown as _render_ioc_markdown,
    _render_refined_markdown as _render_refined_markdown,
    _serialize_categories as _serialize_categories,
    _source_class as _source_class,
    _url_host as _url_host,
    _valid_ipv4 as _valid_ipv4,
)


def _default_base_path(sample_name: str) -> Path:
    IOC_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = Path(sample_name).stem if sample_name else "sample"
    return IOC_EXPORTS_DIR / f"{slug(stem)}-iocs-{stamp}"


_IOC_KNOWN_OUTPUT_SUFFIXES = frozenset({".json", ".md"})


def _strip_known_suffix(path: Path, known: frozenset[str]) -> Path:
    if path.suffix.lower() in known:
        return path.with_name(path.name[: -len(path.suffix)])
    return path


def _resolve_output_pair(
    output_path: str,
    sample_name: str,
    default_base: Path | None = None,
) -> tuple[Path, Path]:
    if output_path:
        resolved_input = ensure_under(anchor_path(output_path), [IOC_EXPORTS_DIR], "ioc output path")
        if is_root_itself(resolved_input, [IOC_EXPORTS_DIR]):
            raise ToolError(f"refusing to write ioc output to root directory itself: {resolved_input}")
        stem = _strip_known_suffix(resolved_input, _IOC_KNOWN_OUTPUT_SUFFIXES)
    else:
        stem = default_base if default_base is not None else _default_base_path(sample_name)

    json_path = ensure_under(stem.with_name(f"{stem.name}.json"), [IOC_EXPORTS_DIR], "ioc output path")
    md_path = ensure_under(stem.with_name(f"{stem.name}.md"), [IOC_EXPORTS_DIR], "ioc output path")
    if is_root_itself(json_path, [IOC_EXPORTS_DIR]) or is_root_itself(md_path, [IOC_EXPORTS_DIR]):
        raise ToolError(f"refusing to write ioc output to root directory itself: {IOC_EXPORTS_DIR}")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    return json_path, md_path


def _resolve_output_base(output_path: str, sample_name: str) -> Path:
    json_path, _md_path = _resolve_output_pair(output_path, sample_name)
    return _strip_known_suffix(json_path, _IOC_KNOWN_OUTPUT_SUFFIXES)


def _resolve_text_path(path: str) -> Path:
    return resolve_existing_under(path, [NOTES_DIR], "note path")


def _sample_name(sample_path: str, summary_data: dict[str, Any]) -> str:
    if sample_path:
        return resolve_file(sample_path).name
    program = summary_data.get("program", {}) if isinstance(summary_data.get("program"), dict) else {}
    return str(program.get("name", "")).strip() or "sample"


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _write_markdown(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(_render_ioc_markdown(payload), encoding="utf-8")


def _resolve_ioc_json_path(path: str) -> Path:
    resolved = resolve_existing_under(path, [IOC_EXPORTS_DIR], "ioc json path")
    if resolved.suffix.lower() != ".json":
        raise ToolError(f"ioc path is not json: {resolved}")
    return resolved


def _default_refined_base(ioc_json_path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = ioc_json_path.stem
    if stem.endswith(".json"):
        stem = Path(stem).stem
    return IOC_EXPORTS_DIR / f"{stem}-refined-{stamp}"


def _write_refined_markdown(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(_render_refined_markdown(payload), encoding="utf-8")


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def extract_iocs_from_summary(
    summary_path: str = "",
    sample_path: str = "",
    note_path: str = "",
    output_path: str = "",
) -> dict[str, Any]:
    """从 Ghidra summary、triage 字符串和分析笔记中提取 IOC 与行为线索，写入 exports\\iocs。"""
    summary_data: dict[str, Any] = {}
    resolved_summary = ""
    if summary_path:
        resolved_summary = str(resolve_summary(summary_path))
        _summary_path_obj, summary_data = ghidra_summary.load_summary(resolved_summary)

    triage_result: dict[str, Any] = {}
    resolved_sample = ""
    if sample_path:
        resolved_sample = str(resolve_file(sample_path))
        triage_result = triage.triage_pe(resolved_sample, write_markdown=False)

    resolved_note = ""
    note_text = ""
    if note_path:
        resolved_note = str(_resolve_text_path(note_path))
        note_text = Path(resolved_note).read_text(encoding="utf-8", errors="replace")

    if not resolved_summary and not resolved_sample and not resolved_note:
        raise ToolError("at least one of summary_path, sample_path, note_path is required")

    sample_name = _sample_name(resolved_sample, summary_data)
    json_path, md_path = _resolve_output_pair(output_path, sample_name)

    text_sources = _collect_text_sources(summary_data, triage_result, note_text)
    found = _extract_from_texts(text_sources)
    categories = _serialize_categories(found)
    import_entries, behavior_tags = _extract_import_artifacts(summary_data, triage_result)

    counts = {
        category: len(items)
        for category, items in categories.items()
    }
    counts["imports"] = len(import_entries)
    counts["text_sources"] = len(text_sources)

    payload = {
        "export_schema": IOC_SCHEMA_V1,
        "sample_name": sample_name,
        "sample_path": resolved_sample,
        "summary_path": resolved_summary,
        "note_path": resolved_note,
        "behavior_tags": behavior_tags,
        "categories": categories,
        "counts": counts,
        "top_imports": import_entries[:30],
    }

    _write_json(json_path, payload)
    _write_markdown(md_path, payload)

    return {
        "json_path": str(json_path),
        "markdown_path": str(md_path),
        "sample_name": sample_name,
        "summary_path": resolved_summary,
        "sample_path": resolved_sample,
        "note_path": resolved_note,
        "behavior_tags": behavior_tags,
        "counts": counts,
    }


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_ONLY)
def refine_ioc_sources(ioc_json_path: str, output_path: str = "") -> dict[str, Any]:
    """将 IOC 条目按 static_confirmed / mixed / note_only 分层，便于后续 YARA / Sigma 精修。"""
    source_path = _resolve_ioc_json_path(ioc_json_path)
    try:
        data = json.loads(source_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"invalid IOC JSON in {source_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ToolError(f"ioc json root is not an object: {source_path}")
    validate_export_schema(data, IOC_ACCEPTED_FORMATS, "IOC", source_path)

    json_path, md_path = _resolve_output_pair(
        output_path,
        str(data.get("sample_name", "sample")),
        default_base=_default_refined_base(source_path),
    )

    refined_categories: dict[str, list[dict[str, Any]]] = {}
    counts = {
        "static_confirmed": 0,
        "mixed": 0,
        "note_only": 0,
        "other": 0,
    }

    categories = data.get("categories", {}) if isinstance(data.get("categories"), dict) else {}
    for category, items in categories.items():
        refined_items: list[dict[str, Any]] = []
        if not isinstance(items, list):
            refined_categories[category] = refined_items
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            source_class, source_types = _source_class(item)
            counts[source_class] = counts.get(source_class, 0) + 1
            refined_items.append(
                {
                    "value": item.get("value", ""),
                    "source_class": source_class,
                    "source_types": source_types,
                    "sources": item.get("sources", []),
                }
            )
        refined_categories[category] = refined_items

    payload: dict[str, Any] = {
        "export_schema": IOC_REFINED_SCHEMA_V1,
        "sample_name": data.get("sample_name", "sample"),
        "ioc_json_path": str(source_path),
        "summary_path": data.get("summary_path", ""),
        "sample_path": data.get("sample_path", ""),
        "note_path": data.get("note_path", ""),
        "behavior_tags": data.get("behavior_tags", []),
        "counts": counts,
        "refined_categories": refined_categories,
    }
    for carry_key in ("top_imports", "lolbins", "artifact_format", "program_sha256", "evidence_id"):
        if carry_key in data and data.get(carry_key) not in (None, "", []):
            payload[carry_key] = data[carry_key]

    _write_json(json_path, payload)
    _write_refined_markdown(md_path, payload)

    return {
        "json_path": str(json_path),
        "markdown_path": str(md_path),
        "sample_name": str(payload.get("sample_name", "")),
        "ioc_json_path": str(source_path),
        "counts": counts,
    }
