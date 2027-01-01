from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..artifact_edges import IOC_ACCEPTED_FORMATS
from ..config import IOC_EXPORTS_DIR, YARA_EXPORTS_DIR
from ..effects import WRITES_ARTIFACT_WITH_PROCESS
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
from ._yara_rules import (
    DEFAULT_NOISY_STRINGS as DEFAULT_NOISY_STRINGS,
    HIGH_SIGNAL_LIBRARIES as HIGH_SIGNAL_LIBRARIES,
    LOW_SIGNAL_LIBRARIES as LOW_SIGNAL_LIBRARIES,
    TRIAGE_STRING_RE as TRIAGE_STRING_RE,
    _build_condition_clauses as _build_condition_clauses,
    _clean_string_candidate as _clean_string_candidate,
    _collect_imports as _collect_imports,
    _collect_ioc_strings as _collect_ioc_strings,
    _collect_summary_strings as _collect_summary_strings,
    _escape_yara_string as _escape_yara_string,
    _import_score as _import_score,
    _is_good_string as _is_good_string,
    _parse_triage_string as _parse_triage_string,
    _pick_imports as _pick_imports,
    _pick_strings as _pick_strings,
    _render_rule as _render_rule,
    _rule_name as _rule_name,
    _safe_text as _safe_text,
    _string_score as _string_score,
)


def _default_output_base(sample_name: str, rule_name: str) -> Path:
    YARA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base_name = slug(rule_name or Path(sample_name or "sample").stem)
    return YARA_EXPORTS_DIR / f"{base_name}-yara-{stamp}"


_YARA_KNOWN_OUTPUT_SUFFIXES = frozenset({".yar", ".yara", ".json"})


def _strip_known_suffix(path: Path, known: frozenset[str]) -> Path:
    if path.suffix.lower() in known:
        return path.with_name(path.name[: -len(path.suffix)])
    return path


def _resolve_output_pair(output_path: str, sample_name: str, rule_name: str) -> tuple[Path, Path]:
    if output_path:
        resolved_input = ensure_under(anchor_path(output_path), [YARA_EXPORTS_DIR], "yara output path")
        if is_root_itself(resolved_input, [YARA_EXPORTS_DIR]):
            raise ToolError(f"refusing to write yara output to root directory itself: {resolved_input}")
        stem = _strip_known_suffix(resolved_input, _YARA_KNOWN_OUTPUT_SUFFIXES)
    else:
        stem = _default_output_base(sample_name, rule_name)

    rule_path = ensure_under(stem.with_name(f"{stem.name}.yar"), [YARA_EXPORTS_DIR], "yara output path")
    manifest_path = ensure_under(stem.with_name(f"{stem.name}.json"), [YARA_EXPORTS_DIR], "yara output path")
    if is_root_itself(rule_path, [YARA_EXPORTS_DIR]) or is_root_itself(manifest_path, [YARA_EXPORTS_DIR]):
        raise ToolError(f"refusing to write yara output to root directory itself: {YARA_EXPORTS_DIR}")
    rule_path.parent.mkdir(parents=True, exist_ok=True)
    return rule_path, manifest_path


def _resolve_output_base(output_path: str, sample_name: str, rule_name: str) -> Path:
    rule_path, _manifest_path = _resolve_output_pair(output_path, sample_name, rule_name)
    return _strip_known_suffix(rule_path, _YARA_KNOWN_OUTPUT_SUFFIXES)


def _resolve_ioc_path(ioc_json_path: str) -> Path:
    resolved = resolve_existing_under(ioc_json_path, [IOC_EXPORTS_DIR], "ioc json path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".json":
        raise ToolError(f"IOC path is not JSON: {resolved}")
    return resolved


def _sample_name(sample_path: str, summary_data: dict[str, Any], ioc_data: dict[str, Any]) -> str:
    if sample_path:
        return resolve_file(sample_path).name
    program = summary_data.get("program", {}) if isinstance(summary_data.get("program"), dict) else {}
    name = _safe_text(program.get("name"))
    if name:
        return name
    return _safe_text(ioc_data.get("sample_name")) or "sample"


def _load_summary_data(summary_path: str) -> tuple[str, dict[str, Any]]:
    resolved = str(resolve_summary(summary_path))
    _path, data = ghidra_summary.load_summary(resolved)
    return resolved, data


def _load_ioc_data(ioc_json_path: str) -> tuple[str, dict[str, Any]]:
    resolved = str(_resolve_ioc_path(ioc_json_path))
    try:
        data = json.loads(Path(resolved).read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"invalid IOC JSON in {resolved}: {exc}") from exc
    if not isinstance(data, dict):
        raise ToolError(f"IOC JSON root is not an object: {resolved}")
    validate_export_schema(data, IOC_ACCEPTED_FORMATS, "IOC", resolved)
    return resolved, data


def _hashes_from_sample(sample_path: str) -> dict[str, Any]:
    if not sample_path:
        return {}
    return triage.hash_file(sample_path)


def _write_rule(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(_render_rule(payload), encoding="utf-8")


def _write_manifest(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def make_yara_stub(
    sample_path: str = "",
    summary_path: str = "",
    ioc_json_path: str = "",
    rule_name: str = "",
    output_path: str = "",
    max_strings: int = 10,
    max_imports: int = 6,
) -> dict[str, Any]:
    """根据样本、Ghidra summary 和 IOC 产物生成可继续精修的 YARA 草案，写入 exports\\yara。"""
    if isinstance(max_strings, bool) or isinstance(max_imports, bool):
        raise ToolError("max_strings and max_imports must be integers")
    if not any([sample_path, summary_path, ioc_json_path]):
        raise ToolError("at least one of sample_path, summary_path, ioc_json_path is required")

    resolved_sample = str(resolve_file(sample_path)) if sample_path else ""
    resolved_summary = ""
    summary_data: dict[str, Any] = {}
    if summary_path:
        resolved_summary, summary_data = _load_summary_data(summary_path)

    resolved_ioc = ""
    ioc_data: dict[str, Any] = {}
    if ioc_json_path:
        resolved_ioc, ioc_data = _load_ioc_data(ioc_json_path)

    triage_result: dict[str, Any] = {}
    hashes: dict[str, Any] = {}
    if resolved_sample:
        triage_result = triage.triage_pe(resolved_sample, write_markdown=False)
        hashes = triage_result.get("hashes", {})

    sample_name = _sample_name(resolved_sample, summary_data, ioc_data)
    rule_path, manifest_path = _resolve_output_pair(output_path, sample_name, rule_name)
    selected_strings = _pick_strings(ioc_data, summary_data, triage_result, max_strings)
    selected_imports = _pick_imports(summary_data, triage_result, max_imports, ioc_data=ioc_data)
    behavior_tags = ioc_data.get("behavior_tags", []) if isinstance(ioc_data.get("behavior_tags"), list) else []
    artifact_format = _safe_text(ioc_data.get("artifact_format"))
    if not artifact_format:
        prog = summary_data.get("program", {}) if isinstance(summary_data.get("program"), dict) else {}
        exe_fmt = _safe_text(prog.get("executable_format")).lower()
        if "elf" in exe_fmt:
            artifact_format = "elf"
        elif "mach" in exe_fmt:
            artifact_format = "macho"
        elif "wasm" in exe_fmt:
            artifact_format = "wasm"
        else:
            artifact_format = "pe"

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "sample_name": sample_name,
        "sample_path": resolved_sample,
        "summary_path": resolved_summary,
        "ioc_json_path": resolved_ioc,
        "artifact_format": artifact_format,
        "rule_name": _rule_name(sample_name, rule_name),
        "hashes": hashes,
        "behavior_tags": behavior_tags,
        "selected_strings": selected_strings,
        "selected_imports": selected_imports,
        "string_count": len(selected_strings),
        "import_count": len(selected_imports),
    }

    _write_rule(rule_path, payload)
    _write_manifest(manifest_path, payload)

    return {
        "rule_path": str(rule_path),
        "manifest_path": str(manifest_path),
        "sample_name": sample_name,
        "summary_path": resolved_summary,
        "ioc_json_path": resolved_ioc,
        "selected_strings": selected_strings,
        "selected_imports": selected_imports,
        "behavior_tags": behavior_tags,
    }
