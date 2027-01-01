from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from ...artifact_edges import WORKUP_MANIFEST_ACCEPTED_FORMATS
from ...errors import ToolError
from ...paths import resolve_existing_under, validate_export_schema
from ...registry import _tool
from ...profiles import PE_ONLY
from ...utils import slug
from .. import (
    crypto_unpack,
    debug_scripts,
    ghidra_summary,
    procmon_filters,
)
from ._steps import (
    CRYPTO_AUTOPILOT_APIS,
    UNPACK_AUTOPILOT_APIS,
    UNPACKING_APIS,
    _dict_stdout,
    _safe_step,
)

_MAX_MANIFEST_BYTES = 32 * 1024 * 1024


def _pkg() -> Any:
    return sys.modules[__package__ or ""]

def _latest_manifest() -> Path:
    def _safe_mtime(item: Path) -> float:
        try:
            return item.stat().st_mtime
        except OSError:
            return 0.0

    candidates = sorted(_pkg().REPORTS_DIR.glob("*-battleplan-*.json"), key=_safe_mtime, reverse=True)
    if not candidates:
        raise FileNotFoundError(f"no battleplan manifest found under {_pkg().REPORTS_DIR}")
    return candidates[0]


def _load_manifest(manifest_path: str = "") -> tuple[Path, dict[str, Any]]:
    if manifest_path:
        path = resolve_existing_under(manifest_path, [_pkg().REPORTS_DIR], "battleplan manifest")
        if not path.is_file():
            raise ToolError(f"battleplan manifest is not a file: {path}")
        if path.suffix.lower() != ".json":
            raise ToolError(f"battleplan manifest must be a .json file: {path.name}")
    else:
        path = _latest_manifest()
    try:
        st_size = path.stat().st_size
    except OSError as exc:
        raise ToolError(f"failed to stat battleplan manifest {path.name}: {exc}") from exc
    if st_size > _MAX_MANIFEST_BYTES:
        raise ToolError(
            f"battleplan manifest exceeds max supported size ({st_size} > {_MAX_MANIFEST_BYTES} bytes): {path.name}"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"invalid battleplan manifest JSON in {path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise ToolError(f"battleplan manifest root is not an object: {path}")
    validate_export_schema(data, WORKUP_MANIFEST_ACCEPTED_FORMATS, "battleplan manifest", path.name)
    return path, data


def _behavior_tags(manifest: dict[str, Any]) -> list[str]:
    steps = manifest.get("steps", {}) if isinstance(manifest.get("steps"), dict) else {}
    for key in ("ioc_extract", "sigma_stub", "yara_stub", "procmon_filters"):
        step = steps.get(key, {}) if isinstance(steps.get(key), dict) else {}
        tags = step.get("behavior_tags") or step.get("effective_presets") or step.get("inferred_presets")
        if isinstance(tags, list) and tags:
            return [str(item) for item in tags if str(item).strip()]
    return []


def _triage_step(manifest: dict[str, Any]) -> dict[str, Any]:
    steps = manifest.get("steps", {}) if isinstance(manifest.get("steps"), dict) else {}
    triage_step = steps.get("triage", {})
    return triage_step if isinstance(triage_step, dict) else {}


def _looks_packed(manifest: dict[str, Any]) -> tuple[bool, list[str]]:
    triage_step = _triage_step(manifest)
    reasons: list[str] = []
    entropy = _dict_stdout(triage_step, "die_entropy")
    if str(entropy.get("status", "")).lower() == "packed":
        reasons.append("DiE entropy status is packed")
    for record in entropy.get("records", []) if isinstance(entropy.get("records"), list) else []:
        if not isinstance(record, dict):
            continue
        record_name = str(record.get("name", "")).lower()
        if any(noisy in record_name for noisy in [".rsrc", "resource", ".reloc"]):
            continue
        if str(record.get("status", "")).lower() == "packed":
            reasons.append(f"packed section: {record.get('name', '')} entropy={record.get('entropy', '')}")
    imports_raw = _dict_stdout(triage_step, "imports").get("imports")
    imports = imports_raw if isinstance(imports_raw, list) else []
    names = {str(item.get("name", "")).lower() for item in imports if isinstance(item, dict)}
    if {"virtualalloc", "virtualprotect", "writeprocessmemory"}.intersection(names):
        reasons.append("memory allocation/protection APIs imported")
    return bool(reasons), reasons


def _crypto_unpack_mode(manifest: dict[str, Any]) -> tuple[str, list[str]]:
    triage_step = _triage_step(manifest)
    steps = manifest.get("steps", {}) if isinstance(manifest.get("steps"), dict) else {}
    imports_raw = _dict_stdout(triage_step, "imports").get("imports")
    imports = imports_raw if isinstance(imports_raw, list) else []
    names = {str(item.get("name", "")).lower() for item in imports if isinstance(item, dict)}

    summary_focus = steps.get("ghidra_call_focus", {}) if isinstance(steps.get("ghidra_call_focus"), dict) else {}
    for item in summary_focus.get("suggested_functions", []) if isinstance(summary_focus.get("suggested_functions"), list) else []:
        if not isinstance(item, dict):
            continue
        for ref in item.get("import_refs", []) if isinstance(item.get("import_refs"), list) else []:
            if isinstance(ref, dict):
                names.add(str(ref.get("name", "")).lower())

    crypto_hits = sorted(api for api in CRYPTO_AUTOPILOT_APIS if api.lower() in names)
    unpack_hits = sorted(api for api in UNPACK_AUTOPILOT_APIS if api.lower() in names)
    reasons: list[str] = []
    if crypto_hits:
        reasons.append("crypto APIs imported/referenced: " + ", ".join(crypto_hits[:8]))
    if unpack_hits:
        reasons.append("unpack/loader APIs imported/referenced: " + ", ".join(unpack_hits[:8]))
    packed, packed_reasons = _looks_packed(manifest)
    if packed:
        reasons.extend(packed_reasons)

    if crypto_hits and (unpack_hits or packed):
        return "both", reasons
    if crypto_hits:
        return "crypto", reasons
    if unpack_hits or packed:
        return "unpack", reasons
    return "both", ["default ReverseLab priority: prepare decrypt/unpack probes"]


def _focus_functions_from_summary(summary_path: str, behaviors: list[str], limit: int) -> list[dict[str, Any]]:
    combined: list[dict[str, Any]] = []
    seen: set[str] = set()
    query_behaviors = behaviors or [""]
    for behavior in query_behaviors:
        result = ghidra_summary.ghidra_summary_call_focus(summary_path, "", behavior if behavior in {"file", "registry", "process", "network", "image"} else "", 32, limit)
        for item in result.get("suggested_functions", []) if isinstance(result.get("suggested_functions"), list) else []:
            if not isinstance(item, dict):
                continue
            entry = str(item.get("entry", "")).strip()
            if not entry or entry in seen:
                continue
            seen.add(entry)
            combined.append(item)
            if len(combined) >= limit:
                return combined
    return combined


def _autopilot_report_path(sample_path: str) -> Path:
    _pkg().REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    return _pkg().REPORTS_DIR / f"{slug(Path(sample_path).stem)}-autopilot-{stamp}.json"


def _action(action_id: str, kind: str, priority: int, reason: str, params: dict[str, Any], executable: bool = True) -> dict[str, Any]:
    return {
        "id": action_id,
        "kind": kind,
        "priority": priority,
        "reason": reason,
        "params": params,
        "executable": executable,
    }


def _build_action_queue(manifest: dict[str, Any], max_actions: int) -> list[dict[str, Any]]:
    sample_path = str(manifest.get("sample_path", "")).strip()
    summary_path = str(manifest.get("summary_path", "")).strip()
    behaviors = _behavior_tags(manifest)
    packed, packed_reasons = _looks_packed(manifest)
    crypto_unpack_mode, crypto_unpack_reasons = _crypto_unpack_mode(manifest)
    actions: list[dict[str, Any]] = []

    if sample_path:
        actions.append(
            _action(
                f"make_pe_{crypto_unpack_mode}_plan",
                "make_pe_crypto_unpack_plan",
                98 if crypto_unpack_reasons and "default ReverseLab priority" not in crypto_unpack_reasons[0] else 75,
                "; ".join(crypto_unpack_reasons),
                {
                    "sample_path": sample_path,
                    "summary_path": summary_path,
                    "mode": crypto_unpack_mode,
                    "include_frida": True,
                    "focus_limit": 12,
                },
            )
        )

    if not summary_path:
        actions.append(
            _action(
                "run_ghidra_full_workup",
                "sample_full_workup",
                100,
                "No Ghidra summary is attached; function-level automation needs one.",
                {
                    "sample_path": sample_path,
                    "summary_path": "",
                    "run_ghidra": True,
                    "generate_rules": True,
                    "overwrite_note": True,
                },
            )
        )
    else:
        focus_functions = _focus_functions_from_summary(summary_path, behaviors, 12)
        addresses = ",".join(str(item.get("entry", "")) for item in focus_functions[:8] if item.get("entry"))
        if addresses:
            actions.append(
                _action(
                    "make_focus_function_breakpoints",
                    "make_x64dbg_breakpoint_script",
                    95,
                    "Ghidra summary has focus functions; generate module-relative function breakpoints.",
                    {
                        "sample_path": sample_path,
                        "summary_path": summary_path,
                        "presets": "",
                        "api_names": "",
                        "function_addresses": addresses,
                        "function_limit": 8,
                    },
                )
            )
        for behavior in behaviors[:4]:
            if behavior in {"file", "registry", "process", "network", "image"}:
                actions.append(
                    _action(
                        f"make_{behavior}_breakpoints",
                        "make_x64dbg_breakpoint_script",
                        70,
                        f"Behavior tag `{behavior}` is present; generate targeted API breakpoints.",
                        {
                            "sample_path": sample_path,
                            "summary_path": summary_path,
                            "presets": behavior,
                            "api_names": "",
                            "function_addresses": "",
                            "function_limit": 0,
                        },
                    )
                )

    if packed:
        actions.append(
            _action(
                "make_unpacking_breakpoints",
                "make_x64dbg_breakpoint_script",
                90,
                "; ".join(packed_reasons),
                {
                    "sample_path": sample_path,
                    "summary_path": summary_path,
                    "presets": "",
                    "api_names": UNPACKING_APIS,
                    "function_addresses": "",
                    "function_limit": 0,
                },
            )
        )

    actions.append(
        _action(
            "refresh_procmon_views",
            "make_procmon_filters",
            45,
            "Refresh behavior-specific Procmon views from current import/string evidence.",
            {
                "sample_path": sample_path,
                "summary_path": summary_path,
                "presets": ",".join(behaviors),
            },
        )
    )

    completed_raw = manifest.get("completed_actions", [])
    completed = {str(item) for item in completed_raw if str(item).strip()} if isinstance(completed_raw, list) else set()
    actions = [item for item in actions if item["id"] not in completed]
    actions.sort(key=lambda item: item["priority"], reverse=True)
    return actions[: max(1, max_actions)]


def _is_valid_summary_file(raw_path: str) -> bool:
    cleaned = raw_path.strip()
    if not cleaned:
        return False
    try:
        return Path(cleaned).is_file()
    except OSError:
        return False


def _execute_action(action: dict[str, Any]) -> dict[str, Any]:
    kind = action.get("kind")
    params = action.get("params", {}) if isinstance(action.get("params"), dict) else {}
    if kind == "sample_full_workup":
        result = _safe_step("sample_full_workup", _pkg().sample_full_workup, **params)
        if result.get("status") in {"ok", "partial"}:
            new_summary = str(result.get("summary_path") or "").strip()
            has_valid_summary = _is_valid_summary_file(new_summary)
            error_count = int(result.get("error_count", 0) or 0)
            if params.get("run_ghidra") and not has_valid_summary:
                result = {
                    **result,
                    "status": "error",
                    "error": str(
                        result.get("error") or "sample_full_workup did not produce a valid static summary"
                    ),
                }
            elif not params.get("run_ghidra") and error_count > 0 and not has_valid_summary:
                result = {
                    **result,
                    "status": "error",
                    "error": str(
                        result.get("error") or f"sample_full_workup failed with error_count={error_count}"
                    ),
                }
        return result
    if kind == "make_x64dbg_breakpoint_script":
        sample_name = Path(params.get("sample_path", "sample")).name or "sample"
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        output_path = _pkg().DEBUG_SCRIPTS_DIR / f"{slug(sample_name)}-{slug(str(action.get('id', 'breakpoints')))}-{stamp}.txt"
        return _safe_step(
            "make_x64dbg_breakpoint_script",
            debug_scripts.make_x64dbg_breakpoint_script,
            params.get("sample_path", ""),
            params.get("summary_path", ""),
            str(output_path),
            params.get("presets", ""),
            params.get("api_names", ""),
            "",
            params.get("function_addresses", ""),
            int(params.get("function_limit", 10) or 0),
        )
    if kind == "make_procmon_filters":
        return _safe_step(
            "make_procmon_filters",
            procmon_filters.make_procmon_filters,
            params.get("sample_path", ""),
            params.get("summary_path", ""),
            "",
            params.get("presets", ""),
            "",
            True,
            10,
        )
    if kind == "make_pe_crypto_unpack_plan":
        return _safe_step(
            "make_pe_crypto_unpack_plan",
            crypto_unpack.make_pe_crypto_unpack_plan,
            params.get("sample_path", ""),
            params.get("summary_path", ""),
            params.get("mode", "both"),
            "",
            bool(params.get("include_frida", True)),
            int(params.get("focus_limit", 12) or 12),
        )
    return {"status": "skipped", "reason": f"unsupported action kind: {kind}"}


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'may_discard_data': True, 'idempotent': False},
    profiles=PE_ONLY,
)
def sample_autopilot_round(
    manifest_path: str = "",
    max_actions: int = 4,
    execute: bool = False,
) -> dict[str, Any]:
    """从 battleplan manifest 自动规划/执行下一轮逆向动作：补 Ghidra、生成函数断点、行为断点、unpacking 断点和 Procmon 视图。

读取已有 battleplan manifest 并推进**一轮**，把新状态写回 manifest 与 exports/。
execute=False（默认）只规划、列出将要执行的动作，不产生副作用；execute=True 才真的执行
（含拉起 Ghidra、写脚本文件）。需要 manifest 已存在 —— 先用 sample_full_workup 生成第一份。
循环调用本工具即可多轮推进，每轮的动作数由 max_actions 限制。"""
    if isinstance(max_actions, bool):
        raise ToolError("max_actions must be an integer")
    resolved_manifest, manifest = _load_manifest(manifest_path)
    action_queue = _build_action_queue(manifest, max_actions)
    executed: list[dict[str, Any]] = []
    if execute:
        completed_list = (
            [str(item) for item in manifest.get("completed_actions", []) if str(item).strip()]
            if isinstance(manifest.get("completed_actions"), list)
            else []
        )
        completed_set = set(completed_list)
        manifest_updated = False
        current_summary = str(manifest.get("summary_path", "")).strip()
        for action in action_queue:
            if action.get("executable", True):
                params = action.get("params")
                if (
                    current_summary
                    and isinstance(params, dict)
                    and "summary_path" in params
                    and not str(params.get("summary_path") or "").strip()
                ):
                    params["summary_path"] = current_summary
                result = _pkg()._execute_action(action)
                executed.append({"action": action, "result": result})
                if result.get("status") in {"ok", "partial"}:
                    new_summary = str(result.get("summary_path", "")).strip()
                    error_count = int(result.get("error_count", 0) or 0)
                    if not (error_count > 0 and not new_summary):
                        aid = str(action.get("id", "")).strip()
                        if aid and aid not in completed_set:
                            completed_list.append(aid)
                            completed_set.add(aid)
                            manifest_updated = True
                    if new_summary and not manifest.get("summary_path"):
                        manifest["summary_path"] = new_summary
                        current_summary = new_summary
                        manifest_updated = True
                    # Merge refreshed workup steps/artifacts into the active manifest so subsequent rounds
                    # observe up-to-date behavior tags and call-focus data instead of stale initial steps.
                    if action.get("kind") == "sample_full_workup":
                        refreshed_steps = result.get("steps")
                        child_manifest_raw = str(result.get("manifest_path") or "").strip()
                        if not isinstance(refreshed_steps, dict) and child_manifest_raw:
                            try:
                                child_p = Path(child_manifest_raw)
                                if child_p.is_file():
                                    child_doc = json.loads(child_p.read_text(encoding="utf-8", errors="replace"))
                                    if isinstance(child_doc, dict) and isinstance(child_doc.get("steps"), dict):
                                        refreshed_steps = child_doc["steps"]
                            except (OSError, json.JSONDecodeError):
                                refreshed_steps = None
                        if isinstance(refreshed_steps, dict) and refreshed_steps:
                            existing_steps = manifest.get("steps") if isinstance(manifest.get("steps"), dict) else {}
                            manifest["steps"] = {**existing_steps, **refreshed_steps}
                            manifest_updated = True
                        if child_manifest_raw and child_manifest_raw != str(resolved_manifest):
                            manifest["refreshed_from_manifest"] = child_manifest_raw
                            manifest_updated = True
        if manifest_updated:
            manifest["completed_actions"] = completed_list
            tmp = resolved_manifest.with_name(
                f".{resolved_manifest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
            )
            try:
                tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(resolved_manifest)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise

    payload: dict[str, Any] = {
        "manifest_path": str(resolved_manifest),
        "sample_path": manifest.get("sample_path", ""),
        "summary_path": manifest.get("summary_path", ""),
        "behaviors": _behavior_tags(manifest),
        "execute": execute,
        "action_queue": action_queue,
        "executed": executed,
        "completed_actions": manifest.get("completed_actions", []),
    }
    if execute:
        output_path = _autopilot_report_path(str(manifest.get("sample_path", "sample")))
        tmp_report = output_path.with_name(
            f".{output_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        )
        try:
            tmp_report.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_report, output_path)
        except BaseException:
            tmp_report.unlink(missing_ok=True)
            raise
        payload["output_path"] = str(output_path)
    else:
        payload["output_path"] = ""
    return payload
