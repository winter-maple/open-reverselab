from __future__ import annotations

import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any
from collections.abc import Callable

from ..config import DEBUG_SCRIPTS_DIR, REPORTS_DIR
from ..errors import ToolError
from ..paths import anchor_path, ensure_under, is_root_itself, resolve_file
from ..utils import slug
from . import (
    analysis_notes,
    crypto_unpack,
    debug_scripts,
    ghidra_summary,
    ioc_extract,
    procmon_filters,
    sigma_stub,
    static_analysis,
    triage,
    yara_stub,
)
from ..registry import _tool


DEFAULT_DEBUG_PRESETS = "loader,file,registry,network,process,crypto,antidebug,ui"
UNPACKING_APIS = (
    "VirtualAlloc,VirtualAllocEx,VirtualProtect,VirtualProtectEx,"
    "WriteProcessMemory,ReadProcessMemory,CreateRemoteThread,NtCreateThreadEx,"
    "LoadLibraryA,LoadLibraryW,GetProcAddress,CreateFileW,MapViewOfFile"
)
CRYPTO_AUTOPILOT_APIS = tuple(api.lower() for api in crypto_unpack.CRYPTO_APIS + crypto_unpack.CRT_CRYPTO_HINTS)
UNPACK_AUTOPILOT_APIS = tuple(api.lower() for api in crypto_unpack.UNPACK_APIS)


def _extract_step_error(result: dict[str, Any]) -> str:
    raw_err = result.get("error")
    if isinstance(raw_err, dict):
        message = str(raw_err.get("message") or "").strip()
        if message:
            return message
        return json.dumps(raw_err, ensure_ascii=False)
    if raw_err:
        return str(raw_err).strip()
    stderr = str(result.get("stderr") or "").strip()
    if stderr:
        return stderr
    if "returncode" in result and result.get("returncode") not in (None, 0):
        return f"step exited with returncode={result.get('returncode')}"
    raw_status = str(result.get("status") or "").strip()
    if raw_status and raw_status != "ok":
        return f"step failed with status={raw_status}"
    return "step failed"


def _safe_step(name: str, func: Callable[..., dict[str, Any]], *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        result = func(*args, **kwargs)
        if not isinstance(result, dict):
            return {"status": "ok", "result": result}
        raw_status = str(result.get("status") or "").strip().lower()
        has_error = bool(result.get("error"))
        envelope_failed = "ok" in result and result.get("ok") is not True
        nonzero_rc = "returncode" in result and result.get("returncode") not in (None, 0)
        explicit_failure = raw_status in {"error", "failed", "timeout"}
        if has_error or envelope_failed or explicit_failure or (nonzero_rc and raw_status != "partial"):
            merged = {**result, "status": "error"}
            if not merged.get("error"):
                merged["error"] = _extract_step_error(result)
            return merged
        return {"status": "ok", **result}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def _artifact_paths(result: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    generated_keys = {
        "output_path",
        "csv_path",
        "json_path",
        "markdown_path",
        "rule_path",
        "yaml_path",
        "manifest_path",
        "battleplan_path",
        "summary_path",
        "headless_log_path",
        "script_log_path",
    }
    for key, value in result.items():
        if not isinstance(value, str):
            continue
        lowered = key.lower()
        if value and lowered in generated_keys:
            paths.append(value)
    return paths


def _dict_stdout(step: dict[str, Any], key: str) -> dict[str, Any]:
    sub = step.get(key)
    if not isinstance(sub, dict):
        return {}
    stdout = sub.get("stdout")
    return stdout if isinstance(stdout, dict) else {}


def _triage_highlights(triage_result: dict[str, Any]) -> dict[str, Any]:
    hashes = triage_result.get("hashes", {}) if isinstance(triage_result.get("hashes"), dict) else {}
    info_raw = _dict_stdout(triage_result, "rizin_info").get("info")
    info = info_raw if isinstance(info_raw, dict) else {}
    sections_raw = _dict_stdout(triage_result, "sections").get("sections")
    sections = sections_raw if isinstance(sections_raw, list) else []
    imports_raw = _dict_stdout(triage_result, "imports").get("imports")
    imports = imports_raw if isinstance(imports_raw, list) else []
    strings_raw = _dict_stdout(triage_result, "strings").get("strings")
    strings = strings_raw if isinstance(strings_raw, list) else []
    return {
        "name": hashes.get("name", ""),
        "size": hashes.get("size", ""),
        "md5": hashes.get("md5", ""),
        "sha1": hashes.get("sha1", ""),
        "sha256": hashes.get("sha256", ""),
        "file_type": f"{info.get('bintype', '')}/{info.get('class', '')}".strip("/"),
        "arch": f"{info.get('arch', '')} {info.get('bits', '')}".strip(),
        "entry": info.get("entry", ""),
        "subsystem": info.get("subsys", ""),
        "section_count": len(sections),
        "import_count": len(imports),
        "string_count": len(strings),
    }


def _summary_path_from_step(step: dict[str, Any], fallback: str) -> str:
    if not isinstance(step, dict):
        return fallback
    status = str(step.get("status") or "").strip().lower()
    if status not in {"ok", "partial"}:
        return fallback
    if step.get("error"):
        return fallback
    if "ok" in step and step.get("ok") is not True:
        return fallback
    if "returncode" in step and step.get("returncode") not in (None, 0) and status != "partial":
        return fallback
    summary = step.get("summary")
    if not isinstance(summary, dict) or not summary:
        return fallback
    value = str(step.get("summary_path", "")).strip()
    if not value:
        return fallback
    try:
        if not Path(value).is_file():
            return fallback
    except OSError:
        return fallback
    return value


def _write_battleplan_report(
    sample_path: str,
    steps: dict[str, dict[str, Any]],
    output_path: str = "",
) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    sample_name = Path(sample_path).name
    if output_path:
        path = ensure_under(anchor_path(output_path), [REPORTS_DIR], "battleplan report")
        if is_root_itself(path, [REPORTS_DIR]):
            raise ToolError(f"refusing to write battleplan report to reports root itself: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = REPORTS_DIR / f"{slug(Path(sample_name).stem)}-battleplan-{stamp}.md"

    triage_result = steps.get("triage", {})
    highlights = _triage_highlights(triage_result) if triage_result.get("status") == "ok" else {}
    focus = steps.get("ghidra_call_focus", {})
    focus_items = focus.get("items", []) if isinstance(focus.get("items"), list) else []
    if not focus_items and isinstance(focus.get("suggested_functions"), list):
        focus_items = focus["suggested_functions"]

    lines = [
        f"# ReverseLab Battleplan: {sample_name}",
        "",
        f"生成时间：{datetime.now().isoformat(timespec='seconds')}",
        "",
        "## 1. Triage Highlights",
        "",
    ]
    if highlights:
        for key, value in highlights.items():
            lines.append(f"- `{key}`: `{value}`")
    else:
        lines.append("- triage 阶段失败，见 Steps。")

    lines.extend(["", "## 2. Generated Artifacts", ""])
    artifacts: list[str] = []
    for step_name, result in steps.items():
        if result.get("status") not in {"ok", "partial"}:
            continue
        for artifact in _artifact_paths(result):
            if artifact and artifact not in artifacts:
                artifacts.append(artifact)
                lines.append(f"- `{step_name}`: `{artifact}`")
    if not artifacts:
        lines.append("- 暂无产物。")

    lines.extend(["", "## 3. Static Focus Queue", ""])
    if focus_items:
        lines.append("| Rank | Address | Name | Reason | Score |")
        lines.append("|---:|---|---|---|---:|")
        for index, item in enumerate(focus_items[:20], start=1):
            if not isinstance(item, dict):
                continue
            reasons = ", ".join(str(reason) for reason in item.get("reasons", [])[:4]) if isinstance(item.get("reasons"), list) else ""
            lines.append(
                f"| {index} | `{item.get('entry', '')}` | `{item.get('name', '')}` | `{reasons}` | `{item.get('score', '')}` |"
            )
    else:
        lines.append("- 没有静态分析 focus queue。可运行 `static_headless_analyze` 或 `ghidra_headless_analyze` 后重跑此工作流。")

    lines.extend(["", "## 4. Dynamic Plan", ""])
    debug_step = steps.get("x64dbg_breakpoints", {})
    procmon_step = steps.get("procmon_filters", {})
    if debug_step.get("status") == "ok":
        lines.append(f"- x64dbg 脚本：`{debug_step.get('output_path', '')}`")
        lines.append(f"- API breakpoints: `{len(debug_step.get('api_breakpoints', []))}`")
        lines.append(f"- Function breakpoints: `{len(debug_step.get('function_breakpoints', []))}`")
    else:
        lines.append(f"- x64dbg 脚本生成失败：`{debug_step.get('error', '')}`")
    if procmon_step.get("status") == "ok":
        lines.append(f"- Procmon 过滤计划：`{procmon_step.get('output_path', '')}`")
        lines.append(f"- Effective presets: `{', '.join(procmon_step.get('effective_presets', []))}`")
    else:
        lines.append(f"- Procmon 过滤计划生成失败：`{procmon_step.get('error', '')}`")

    lines.extend(["", "## 5. Detection Drafts", ""])
    for step_name in ["ioc_extract", "ioc_refine", "yara_stub", "sigma_stub"]:
        step = steps.get(step_name, {})
        if step.get("status") == "ok":
            lines.append(f"- `{step_name}`: ok")
            for artifact in _artifact_paths(step):
                lines.append(f"  - `{artifact}`")
        else:
            lines.append(f"- `{step_name}`: error `{step.get('error', '')}`")

    lines.extend(["", "## 6. Steps", ""])
    for step_name, result in steps.items():
        status = result.get("status", "unknown")
        lines.append(f"- `{step_name}`: `{status}`")
        if status == "partial":
            note = result.get("reason") or (
                "analysis timed out (partial summary exported)"
                if result.get("analysis_timed_out")
                else "partial result"
            )
            lines.append(f"  - note: `{note}`")
        elif status == "skipped":
            if result.get("reason"):
                lines.append(f"  - reason: `{result.get('reason', '')}`")
        elif status != "ok":
            lines.append(f"  - error: `{result.get('error', '')}`")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@_tool(audit=True)
def sample_full_workup(
    sample_path: str,
    summary_path: str = "",
    run_ghidra: bool = False,
    generate_rules: bool = True,
    overwrite_note: bool = True,
    report_path: str = "",
    ghidra_timeout_seconds: int = 1800,
    backend: str = "",
) -> dict[str, Any]:
    """一键自动逆向工作流：triage、可选 IDA-first/Ghidra 静态分析、重点函数队列、x64dbg/Procmon 计划、IOC、YARA/Sigma 草案和总控 manifest。

一次调用串起多个阶段，**在 exports/ 和 notes/ 下写出多份产物**，并在总控 manifest 里
记录各阶段结果与路径。run_ghidra=True 会通过 static_headless_analyze（默认 backend='' 走 auto：
IDA Pro 优先、不可用时回落 Ghidra）执行无头静态分析（耗时以分钟计，大样本可能超过默认超时）。
overwrite_note=True（默认）会**覆盖同名的既有分析笔记** —— 对已有手工补充的笔记，先改成 False
或换样本名。任一步失败不中止整体，失败原因记进 manifest。"""
    sample = str(resolve_file(sample_path))
    steps: dict[str, dict[str, Any]] = {}

    steps["triage"] = _safe_step("triage", triage.triage_pe, sample, True)

    effective_summary = summary_path
    if run_ghidra:
        steps["ghidra_headless"] = _safe_step(
            "ghidra_headless",
            static_analysis.static_headless_analyze,
            sample,
            backend=backend,
            project_name="",
            overwrite=True,
            analysis_timeout_seconds=600,
            process_timeout_seconds=ghidra_timeout_seconds,
            function_limit=500,
            string_limit=600,
            import_limit=500,
        )
        effective_summary = _summary_path_from_step(steps["ghidra_headless"], effective_summary)

    if effective_summary:
        steps["ghidra_overview"] = _safe_step("ghidra_overview", ghidra_summary.ghidra_summary_overview, effective_summary)
        steps["ghidra_call_focus"] = _safe_step("ghidra_call_focus", ghidra_summary.ghidra_summary_call_focus, effective_summary, "", "", 32, 40)
    else:
        reason = (
            "static_headless_analyze did not produce a valid summary"
            if run_ghidra
            else "no summary_path and run_ghidra=False"
        )
        steps["ghidra_call_focus"] = {"status": "skipped", "reason": reason}

    steps["analysis_note"] = _safe_step(
        "analysis_note",
        analysis_notes.triage_to_notes,
        sample,
        effective_summary,
        "",
        overwrite_note,
        25,
        30,
        30,
    )
    note_path = str(steps["analysis_note"].get("output_path", "")) if steps["analysis_note"].get("status") == "ok" else ""

    steps["x64dbg_breakpoints"] = _safe_step(
        "x64dbg_breakpoints",
        debug_scripts.make_x64dbg_breakpoint_script,
        sample,
        effective_summary,
        "",
        DEFAULT_DEBUG_PRESETS,
        "",
        "",
        "",
        12,
    )
    steps["procmon_filters"] = _safe_step(
        "procmon_filters",
        procmon_filters.make_procmon_filters,
        sample,
        effective_summary,
        "",
        "",
        "",
        True,
        10,
    )
    steps["ioc_extract"] = _safe_step(
        "ioc_extract",
        ioc_extract.extract_iocs_from_summary,
        effective_summary,
        sample,
        note_path,
        "",
    )
    ioc_json = str(steps["ioc_extract"].get("json_path", "")) if steps["ioc_extract"].get("status") == "ok" else ""
    if ioc_json:
        steps["ioc_refine"] = _safe_step("ioc_refine", ioc_extract.refine_ioc_sources, ioc_json, "")
    else:
        steps["ioc_refine"] = {"status": "skipped", "reason": "ioc_extract did not produce json_path"}
    refined_ioc_json = (
        str(steps["ioc_refine"].get("json_path", "")) if steps["ioc_refine"].get("status") == "ok" else ""
    )
    effective_ioc_json = refined_ioc_json or ioc_json

    if generate_rules:
        steps["yara_stub"] = _safe_step("yara_stub", yara_stub.make_yara_stub, sample, effective_summary, effective_ioc_json, "", "", 14, 8)
        steps["sigma_stub"] = _safe_step("sigma_stub", sigma_stub.make_sigma_stub, sample, effective_summary, effective_ioc_json, "", "")
    else:
        steps["yara_stub"] = {"status": "skipped", "reason": "generate_rules=False"}
        steps["sigma_stub"] = {"status": "skipped", "reason": "generate_rules=False"}

    battleplan = _write_battleplan_report(sample, steps, report_path)
    ok_count = sum(1 for result in steps.values() if result.get("status") == "ok")
    partial_count = sum(1 for result in steps.values() if result.get("status") == "partial")
    error_count = sum(1 for result in steps.values() if result.get("status") == "error")
    skipped_count = sum(1 for result in steps.values() if result.get("status") == "skipped")
    artifact_paths: list[str] = [str(battleplan)]
    for result in steps.values():
        if result.get("status") in {"ok", "partial"}:
            artifact_paths.extend(path for path in _artifact_paths(result) if path not in artifact_paths)

    manifest_path = (
        battleplan.with_name(f"{battleplan.stem}.manifest.json")
        if battleplan.suffix.lower() == ".json"
        else battleplan.with_suffix(".json")
    )
    manifest = {
        "sample_path": sample,
        "summary_path": effective_summary,
        "battleplan_path": str(battleplan),
        "ok_count": ok_count,
        "partial_count": partial_count,
        "error_count": error_count,
        "skipped_count": skipped_count,
        "artifact_paths": artifact_paths,
        "steps": steps,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "sample_path": sample,
        "summary_path": effective_summary,
        "battleplan_path": str(battleplan),
        "manifest_path": str(manifest_path),
        "ok_count": ok_count,
        "partial_count": partial_count,
        "error_count": error_count,
        "skipped_count": skipped_count,
        "artifact_paths": artifact_paths,
        "steps": steps,
    }


def _latest_manifest() -> Path:
    def _safe_mtime(item: Path) -> float:
        try:
            return item.stat().st_mtime
        except OSError:
            return 0.0

    candidates = sorted(REPORTS_DIR.glob("*-battleplan-*.json"), key=_safe_mtime, reverse=True)
    if not candidates:
        raise FileNotFoundError(f"no battleplan manifest found under {REPORTS_DIR}")
    return candidates[0]


def _load_manifest(manifest_path: str = "") -> tuple[Path, dict[str, Any]]:
    if manifest_path:
        path = ensure_under(anchor_path(manifest_path), [REPORTS_DIR], "battleplan manifest")
        if not path.is_file():
            raise FileNotFoundError(f"manifest not found: {path}")
    else:
        path = _latest_manifest()
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ValueError(f"manifest root is not an object: {path}")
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
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return REPORTS_DIR / f"{slug(Path(sample_path).stem)}-autopilot-{stamp}.json"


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
        result = _safe_step("sample_full_workup", sample_full_workup, **params)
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
        output_path = DEBUG_SCRIPTS_DIR / f"{slug(sample_name)}-{slug(str(action.get('id', 'breakpoints')))}-{stamp}.txt"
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


@_tool(audit=True)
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
                result = _execute_action(action)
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
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        payload["output_path"] = str(output_path)
    else:
        payload["output_path"] = ""
    return payload
