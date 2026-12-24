from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from ...artifact_edges import WORKUP_MANIFEST_SCHEMA_V1
from ...errors import ToolError
from ...paths import anchor_path, ensure_under, is_root_itself, resolve_file
from ...registry import _tool
from ...profiles import PE_ONLY
from ...utils import slug
from .. import (
    analysis_notes,
    debug_scripts,
    ghidra_summary,
    ioc_extract,
    procmon_filters,
    sigma_stub,
    static_analysis,
    triage,
    yara_stub,
)
from ._steps import (
    DEFAULT_DEBUG_PRESETS,
    _artifact_paths,
    _safe_step,
    _summary_path_from_step,
    _triage_highlights,
)


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)

def _write_battleplan_report(
    sample_path: str,
    steps: dict[str, dict[str, Any]],
    output_path: str = "",
) -> Path:
    _pkg().REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    sample_name = Path(sample_path).name
    if output_path:
        path = ensure_under(anchor_path(output_path), [_pkg().REPORTS_DIR], "battleplan report")
        if is_root_itself(path, [_pkg().REPORTS_DIR]):
            raise ToolError(f"refusing to write battleplan report to reports root itself: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = _pkg().REPORTS_DIR / f"{slug(Path(sample_name).stem)}-battleplan-{stamp}.md"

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
        status = step.get("status")
        if status == "ok":
            lines.append(f"- `{step_name}`: ok")
            for artifact in _artifact_paths(step):
                lines.append(f"  - `{artifact}`")
        elif status == "skipped":
            lines.append(f"- `{step_name}`: skipped (`{step.get('reason', '')}`)")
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

    _atomic_write_text(path, "\n".join(lines) + "\n")
    return path


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'may_discard_data': True, 'idempotent': False},
    profiles=PE_ONLY,
)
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
        "export_schema": WORKUP_MANIFEST_SCHEMA_V1,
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
    _atomic_write_text(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2))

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

