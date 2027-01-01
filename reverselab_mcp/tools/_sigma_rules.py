"""Pure stateless Sigma rule builders and YAML serializer for `sigma_stub`."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import PureWindowsPath
from typing import Any

from reverselab_core.ioc import (
    _COMMON_DLLS,
    _LINUX_LOLBINS,
    _is_local_network_indicator,
    _yaml_scalar,
)

RULE_TAGS: dict[str, list[str]] = {
    "sample_exec": ["reverselab.auto_stub", "reverselab.behavior.execution"],
    "file": ["reverselab.auto_stub", "reverselab.behavior.file"],
    "registry": ["reverselab.auto_stub", "reverselab.behavior.registry"],
    "process": ["reverselab.auto_stub", "reverselab.behavior.process"],
    "network": ["reverselab.auto_stub", "reverselab.behavior.network"],
    "image": ["reverselab.auto_stub", "reverselab.behavior.image"],
    "lolbins": ["reverselab.auto_stub", "reverselab.behavior.lolbin"],
}

COMMON_IMAGE_NAMES = set(_COMMON_DLLS)


def _safe_text(value: Any) -> str:
    return str(value or "").strip()


def _ioc_items(ioc_data: dict[str, Any], category: str) -> list[dict[str, Any]]:
    raw_cats = ioc_data.get("refined_categories")
    if not isinstance(raw_cats, dict):
        raw_cats = ioc_data.get("categories")
    categories = raw_cats if isinstance(raw_cats, dict) else {}
    items = categories.get(category, [])
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def _source_types(item: dict[str, Any]) -> set[str]:
    sources = item.get("sources", [])
    if not isinstance(sources, list):
        return set()
    return {str(src.get("source_type", "")).strip().lower() for src in sources if isinstance(src, dict)}


def _note_only(item: dict[str, Any]) -> bool:
    if _safe_text(item.get("source_class")).lower() == "note_only":
        return True
    types = _source_types(item)
    return bool(types) and types == {"note"}


def _win_basename(value: str) -> str:
    return PureWindowsPath(value.replace("/", "\\")).name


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
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{prefix}- {{}}")
                else:
                    nested = _dump_yaml(item, indent + 2)
                    lines.append(f"{prefix}- {nested[0].lstrip()}")
                    lines.extend(nested[1:])
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{prefix}- []")
                else:
                    nested = _dump_yaml(item, indent + 2)
                    lines.append(f"{prefix}- {nested[0].lstrip()}")
                    lines.extend(nested[1:])
            else:
                lines.append(f"{prefix}- {_yaml_scalar(item)}")
        return lines
    return [f"{prefix}{_yaml_scalar(value)}"]


def _rule_id(sample_name: str, rule_kind: str, values: list[str]) -> str:
    material = "|".join([sample_name.lower(), rule_kind.lower(), *sorted(value.lower() for value in values)])
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"reverselab:{material}"))


def _append_condition_block(detection: dict[str, Any], name: str, field: str, values: list[str]) -> None:
    cleaned = [item for item in values if item]
    if not cleaned:
        return
    key = f"{name}_{len(detection)}"
    if len(cleaned) == 1:
        detection[key] = {field: cleaned[0]}
    else:
        detection[key] = {field: cleaned}


def _sample_exec_rule(sample_name: str, level: str = "low") -> dict[str, Any]:
    values = [sample_name]
    return {
        "title": f"ReverseLab Auto Stub - Sample Execution - {sample_name}",
        "id": _rule_id(sample_name, "sample_exec", values),
        "status": "experimental",
        "description": "Auto-generated execution anchor rule. Review and tighten before production use.",
        "author": "ReverseLabToolsMCP",
        "date": datetime.now().strftime("%Y/%m/%d"),
        "logsource": {
            "product": "windows",
            "category": "process_creation",
        },
        "detection": {
            "selection_image": {
                "Image|endswith": f"\\{sample_name}",
            },
            "condition": "selection_image",
        },
        "falsepositives": [
            "Benign execution of the same binary path or filename.",
        ],
        "level": level,
        "tags": RULE_TAGS["sample_exec"],
        "fields": [
            "Image",
            "CommandLine",
            "ParentImage",
            "ParentCommandLine",
            "User",
        ],
    }


def _rule_for_file(sample_name: str, ioc_data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    indicators: list[str] = []
    for item in _ioc_items(ioc_data, "file_paths"):
        if _note_only(item):
            continue
        value = _safe_text(item.get("value"))
        if value and value.lower().endswith(sample_name.lower()):
            continue
        indicators.append(value)
    for item in _ioc_items(ioc_data, "file_artifacts"):
        value = _safe_text(item.get("value"))
        if _note_only(item) or not value:
            continue
        lowered = value.lower()
        if lowered.endswith((".dll", ".drv")):
            continue
        indicators.append(value)
    deduped = []
    seen: set[str] = set()
    for value in indicators:
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(value)
    if not deduped:
        return None, "no non-note file indicators"

    detection: dict[str, Any] = {}
    path_values = [value for value in deduped if "\\" in value or "/" in value][:6]
    name_values = [_win_basename(value) for value in deduped if _win_basename(value)][:6]
    _append_condition_block(detection, "selection_path", "TargetFilename|contains", path_values)
    _append_condition_block(detection, "selection_name", "TargetFilename|endswith", [f"\\{value}" for value in name_values])
    detection["condition"] = "1 of selection_*"
    return (
        {
            "title": f"ReverseLab Auto Stub - File Activity - {sample_name}",
            "id": _rule_id(sample_name, "file", deduped),
            "status": "experimental",
            "description": "Auto-generated file activity stub from IOC and string evidence. Review target paths before production use.",
            "author": "ReverseLabToolsMCP",
            "date": datetime.now().strftime("%Y/%m/%d"),
            "logsource": {
                "product": "windows",
                "category": "file_event",
            },
            "detection": detection,
            "falsepositives": [
                "Installers, updaters, or admin scripts touching the same filenames.",
            ],
            "level": "medium",
            "tags": RULE_TAGS["file"],
            "fields": [
                "Image",
                "TargetFilename",
                "User",
            ],
        },
        "",
    )


def _rule_for_registry(sample_name: str, ioc_data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    indicators = []
    for item in _ioc_items(ioc_data, "registry_paths"):
        if _note_only(item):
            continue
        value = _safe_text(item.get("value"))
        if value:
            indicators.append(value)
    if not indicators:
        return None, "no registry path indicators"
    indicators = indicators[:8]
    detection = {
        "selection_registry": {
            "TargetObject|contains": indicators if len(indicators) > 1 else indicators[0],
        },
        "condition": "selection_registry",
    }
    return (
        {
            "title": f"ReverseLab Auto Stub - Registry Activity - {sample_name}",
            "id": _rule_id(sample_name, "registry", indicators),
            "status": "experimental",
            "description": "Auto-generated registry activity stub from extracted registry indicators.",
            "author": "ReverseLabToolsMCP",
            "date": datetime.now().strftime("%Y/%m/%d"),
            "logsource": {
                "product": "windows",
                "category": "registry_event",
            },
            "detection": detection,
            "falsepositives": [
                "Administrative tooling, software installers, or policy updates.",
            ],
            "level": "medium",
            "tags": RULE_TAGS["registry"],
            "fields": [
                "Image",
                "TargetObject",
                "Details",
                "User",
            ],
        },
        "",
    )


def _rule_for_network(sample_name: str, ioc_data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    domains = []
    for item in _ioc_items(ioc_data, "domains"):
        value = _safe_text(item.get("value"))
        if not value or _note_only(item) or _is_local_network_indicator(value):
            continue
        domains.append(value)
    ips = []
    for item in _ioc_items(ioc_data, "ipv4s"):
        value = _safe_text(item.get("value"))
        if not value or _note_only(item) or _is_local_network_indicator(value):
            continue
        ips.append(value)
    if not domains and not ips:
        return None, "no external network indicators"
    detection: dict[str, Any] = {}
    _append_condition_block(detection, "selection_host", "DestinationHostname|contains", domains[:6])
    _append_condition_block(detection, "selection_ip", "DestinationIp", ips[:6])
    detection["condition"] = "1 of selection_*"
    values = domains[:6] + ips[:6]
    return (
        {
            "title": f"ReverseLab Auto Stub - Network Activity - {sample_name}",
            "id": _rule_id(sample_name, "network", values),
            "status": "experimental",
            "description": "Auto-generated network activity stub from extracted domain and IP indicators.",
            "author": "ReverseLabToolsMCP",
            "date": datetime.now().strftime("%Y/%m/%d"),
            "logsource": {
                "product": "windows",
                "category": "network_connection",
            },
            "detection": detection,
            "falsepositives": [
                "Benign software contacting the same domains, CDNs, or shared infrastructure.",
            ],
            "level": "medium",
            "tags": RULE_TAGS["network"],
            "fields": [
                "Image",
                "DestinationIp",
                "DestinationHostname",
                "DestinationPort",
                "Protocol",
                "User",
            ],
        },
        "",
    )


def _rule_for_image(sample_name: str, ioc_data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    indicators: list[str] = []
    seen: set[str] = set()
    for item in _ioc_items(ioc_data, "file_artifacts"):
        value = _safe_text(item.get("value"))
        basename = _win_basename(value)
        lowered = basename.lower()
        if _note_only(item) or not lowered.endswith(".dll") or lowered in COMMON_IMAGE_NAMES:
            continue
        if lowered in seen:
            continue
        seen.add(lowered)
        indicators.append(basename)
    if not indicators:
        return None, "no non-common dll indicators"
    indicators = indicators[:6]
    detection = {
        "selection_image_load": {
            "ImageLoaded|endswith": [f"\\{value}" for value in indicators] if len(indicators) > 1 else f"\\{indicators[0]}",
        },
        "condition": "selection_image_load",
    }
    return (
        {
            "title": f"ReverseLab Auto Stub - Image Load - {sample_name}",
            "id": _rule_id(sample_name, "image", indicators),
            "status": "experimental",
            "description": "Auto-generated image load stub from extracted DLL indicators.",
            "author": "ReverseLabToolsMCP",
            "date": datetime.now().strftime("%Y/%m/%d"),
            "logsource": {
                "product": "windows",
                "category": "image_load",
            },
            "detection": detection,
            "falsepositives": [
                "Legitimate software loading the same modules.",
            ],
            "level": "medium",
            "tags": RULE_TAGS["image"],
            "fields": [
                "Image",
                "ImageLoaded",
                "User",
            ],
        },
        "",
    )


def _rule_for_process(sample_name: str, ioc_data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    sample_base = _win_basename(sample_name).lower()
    indicators: list[str] = []
    seen: set[str] = set()
    for item in _ioc_items(ioc_data, "file_artifacts"):
        value = _safe_text(item.get("value"))
        basename = _win_basename(value)
        lowered = basename.lower()
        if _note_only(item) or not lowered.endswith(".exe") or lowered == sample_base:
            continue
        if lowered in seen:
            continue
        seen.add(lowered)
        indicators.append(basename)
    if not indicators:
        return None, "no child process indicators"
    indicators = indicators[:6]
    detection = {
        "selection_parent": {
            "ParentImage|endswith": f"\\{sample_name}",
        },
        "selection_child": {
            "Image|endswith": [f"\\{value}" for value in indicators] if len(indicators) > 1 else f"\\{indicators[0]}",
        },
        "condition": "all of selection_*",
    }
    return (
        {
            "title": f"ReverseLab Auto Stub - Child Process - {sample_name}",
            "id": _rule_id(sample_name, "process", indicators),
            "status": "experimental",
            "description": "Auto-generated child process stub from executable artifact indicators.",
            "author": "ReverseLabToolsMCP",
            "date": datetime.now().strftime("%Y/%m/%d"),
            "logsource": {
                "product": "windows",
                "category": "process_creation",
            },
            "detection": detection,
            "falsepositives": [
                "Benign parent-child execution chains using the same filenames.",
            ],
            "level": "medium",
            "tags": RULE_TAGS["process"],
            "fields": [
                "Image",
                "CommandLine",
                "ParentImage",
                "ParentCommandLine",
                "User",
            ],
        },
        "",
    )


def _rule_for_lolbins(sample_name: str, ioc_data: dict[str, Any]) -> list[dict[str, Any]]:
    raw_lolbins = ioc_data.get("lolbins")
    if not isinstance(raw_lolbins, list):
        return []
    win_bins: list[str] = []
    linux_bins: list[str] = []
    seen_w: set[str] = set()
    seen_l: set[str] = set()
    for item in raw_lolbins:
        token = _safe_text(item).lower()
        if not token:
            continue
        base = _win_basename(token)
        if base in _LINUX_LOLBINS:
            if base not in seen_l:
                seen_l.add(base)
                linux_bins.append(f"/{base}")
        else:
            exe = base if base.endswith(".exe") else f"{base}.exe"
            if exe not in seen_w:
                seen_w.add(exe)
                win_bins.append(f"\\{exe}")
    out: list[dict[str, Any]] = []
    if win_bins:
        out.append(
            {
                "title": f"ReverseLab Auto Stub - Windows LOLBin Activity - {sample_name}",
                "id": _rule_id(sample_name, "lolbins_windows", win_bins),
                "status": "experimental",
                "description": "Auto-generated Windows LOLBin execution stub from static IOC evidence.",
                "author": "ReverseLabToolsMCP",
                "date": datetime.now().strftime("%Y/%m/%d"),
                "logsource": {"product": "windows", "category": "process_creation"},
                "detection": {
                    "selection_lolbin": {
                        "Image|endswith": win_bins[:8] if len(win_bins) > 1 else win_bins[0]
                    },
                    "condition": "selection_lolbin",
                },
                "falsepositives": ["Legitimate administrative script or system utility execution."],
                "level": "medium",
                "tags": RULE_TAGS["lolbins"],
                "fields": ["Image", "CommandLine", "ParentImage", "User"],
            }
        )
    if linux_bins:
        out.append(
            {
                "title": f"ReverseLab Auto Stub - Linux Shell/Utility Activity - {sample_name}",
                "id": _rule_id(sample_name, "lolbins_linux", linux_bins),
                "status": "experimental",
                "description": "Auto-generated Linux utility execution stub from static IOC evidence.",
                "author": "ReverseLabToolsMCP",
                "date": datetime.now().strftime("%Y/%m/%d"),
                "logsource": {"product": "linux", "category": "process_creation"},
                "detection": {
                    "selection_lolbin": {
                        "Image|endswith": linux_bins[:8] if len(linux_bins) > 1 else linux_bins[0]
                    },
                    "condition": "selection_lolbin",
                },
                "falsepositives": ["Legitimate system shell scripts or package management."],
                "level": "medium",
                "tags": RULE_TAGS["lolbins"],
                "fields": ["Image", "CommandLine", "ParentImage", "User"],
            }
        )
    return out
