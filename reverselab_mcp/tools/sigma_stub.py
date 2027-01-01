from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..artifact_edges import IOC_ACCEPTED_FORMATS
from ..config import IOC_EXPORTS_DIR, SIGMA_EXPORTS_DIR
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
from ._sigma_rules import (
    COMMON_IMAGE_NAMES as COMMON_IMAGE_NAMES,
    RULE_TAGS as RULE_TAGS,
    _append_condition_block as _append_condition_block,
    _dump_yaml as _dump_yaml,
    _ioc_items as _ioc_items,
    _is_local_network_indicator as _is_local_network_indicator,
    _note_only as _note_only,
    _rule_for_file as _rule_for_file,
    _rule_for_image as _rule_for_image,
    _rule_for_lolbins as _rule_for_lolbins,
    _rule_for_network as _rule_for_network,
    _rule_for_process as _rule_for_process,
    _rule_for_registry as _rule_for_registry,
    _rule_id as _rule_id,
    _safe_text as _safe_text,
    _sample_exec_rule as _sample_exec_rule,
    _source_types as _source_types,
    _win_basename as _win_basename,
    _yaml_scalar as _yaml_scalar,
)
from ._ioc_engine import _extract_import_artifacts


def _default_output_base(sample_name: str, rule_name: str) -> Path:
    SIGMA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = slug(rule_name or Path(sample_name or "sample").stem)
    return SIGMA_EXPORTS_DIR / f"{stem}-sigma-{stamp}"


_SIGMA_KNOWN_OUTPUT_SUFFIXES = frozenset({".yml", ".yaml", ".json"})


def _strip_known_suffix(path: Path, known: frozenset[str]) -> Path:
    if path.suffix.lower() in known:
        return path.with_name(path.name[: -len(path.suffix)])
    return path


def _resolve_output_pair(output_path: str, sample_name: str, rule_name: str) -> tuple[Path, Path]:
    if output_path:
        resolved_input = ensure_under(anchor_path(output_path), [SIGMA_EXPORTS_DIR], "sigma output path")
        if is_root_itself(resolved_input, [SIGMA_EXPORTS_DIR]):
            raise ToolError(f"refusing to write sigma output to root directory itself: {resolved_input}")
        stem = _strip_known_suffix(resolved_input, _SIGMA_KNOWN_OUTPUT_SUFFIXES)
    else:
        stem = _default_output_base(sample_name, rule_name)

    yaml_path = ensure_under(stem.with_name(f"{stem.name}.yml"), [SIGMA_EXPORTS_DIR], "sigma output path")
    manifest_path = ensure_under(stem.with_name(f"{stem.name}.json"), [SIGMA_EXPORTS_DIR], "sigma output path")
    if is_root_itself(yaml_path, [SIGMA_EXPORTS_DIR]) or is_root_itself(manifest_path, [SIGMA_EXPORTS_DIR]):
        raise ToolError(f"refusing to write sigma output to root directory itself: {SIGMA_EXPORTS_DIR}")
    yaml_path.parent.mkdir(parents=True, exist_ok=True)
    return yaml_path, manifest_path


def _resolve_output_base(output_path: str, sample_name: str, rule_name: str) -> Path:
    yaml_path, _manifest_path = _resolve_output_pair(output_path, sample_name, rule_name)
    return _strip_known_suffix(yaml_path, _SIGMA_KNOWN_OUTPUT_SUFFIXES)


def _resolve_ioc_path(ioc_json_path: str) -> Path:
    resolved = resolve_existing_under(ioc_json_path, [IOC_EXPORTS_DIR], "ioc json path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".json":
        raise ToolError(f"IOC path is not JSON: {resolved}")
    return resolved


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


def _sample_name(sample_path: str, summary_data: dict[str, Any], ioc_data: dict[str, Any]) -> str:
    if sample_path:
        return resolve_file(sample_path).name
    program = summary_data.get("program", {}) if isinstance(summary_data.get("program"), dict) else {}
    name = _safe_text(program.get("name"))
    if name:
        return name
    return _safe_text(ioc_data.get("sample_name")) or "sample"


def _hashes_from_sample(sample_path: str) -> dict[str, Any]:
    if not sample_path:
        return {}
    return triage.hash_file(sample_path)


def _write_yaml(path: Path, rules: list[dict[str, Any]]) -> None:
    documents: list[str] = []
    for rule in rules:
        documents.append("\n".join(_dump_yaml(rule)))
    path.write_text("\n---\n".join(documents) + "\n", encoding="utf-8")


def _write_manifest(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def make_sigma_stub(
    sample_path: str = "",
    summary_path: str = "",
    ioc_json_path: str = "",
    rule_name: str = "",
    output_path: str = "",
) -> dict[str, Any]:
    """根据样本、IOC 结果和可选 summary 生成可继续精修的 Sigma 草案，写入 exports\\sigma。"""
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

    behavior_tags = ioc_data.get("behavior_tags", []) if isinstance(ioc_data.get("behavior_tags"), list) else []
    if not behavior_tags:
        _imports, behavior_tags = _extract_import_artifacts(summary_data, triage_result)

    sample_name = _sample_name(resolved_sample, summary_data, ioc_data)
    yaml_path, manifest_path = _resolve_output_pair(output_path, sample_name, rule_name)

    rules: list[dict[str, Any]] = [_sample_exec_rule(sample_name)]
    skipped: list[dict[str, str]] = []

    builders = {
        "file": _rule_for_file,
        "registry": _rule_for_registry,
        "process": _rule_for_process,
        "network": _rule_for_network,
        "image": _rule_for_image,
    }
    evaluated_tags: set[str] = set()
    for tag in behavior_tags:
        low_tag = str(tag).lower()
        builder = builders.get(low_tag)
        if not builder or low_tag in evaluated_tags:
            continue
        evaluated_tags.add(low_tag)
        rule, reason = builder(sample_name, ioc_data)
        if rule:
            rules.append(rule)
        else:
            skipped.append({"tag": str(tag), "reason": reason or "no indicators"})

    # Also emit indicator-driven rules for non-PE/script/maldoc/campaign IOCs whose
    # behavior_tags do not match PE import presets.
    for extra_tag, builder in builders.items():
        if extra_tag in evaluated_tags:
            continue
        rule, _reason = builder(sample_name, ioc_data)
        if rule:
            rules.append(rule)
    for lolbin_rule in _rule_for_lolbins(sample_name, ioc_data):
        rules.append(lolbin_rule)

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "sample_name": sample_name,
        "sample_path": resolved_sample,
        "summary_path": resolved_summary,
        "ioc_json_path": resolved_ioc,
        "hashes": hashes,
        "behavior_tags": behavior_tags,
        "rule_count": len(rules),
        "generated_rule_titles": [rule.get("title", "") for rule in rules],
        "skipped": skipped,
    }

    _write_yaml(yaml_path, rules)
    _write_manifest(manifest_path, payload)

    return {
        "yaml_path": str(yaml_path),
        "manifest_path": str(manifest_path),
        "sample_name": sample_name,
        "summary_path": resolved_summary,
        "ioc_json_path": resolved_ioc,
        "behavior_tags": behavior_tags,
        "rule_count": len(rules),
        "generated_rule_titles": payload["generated_rule_titles"],
        "skipped": skipped,
    }
