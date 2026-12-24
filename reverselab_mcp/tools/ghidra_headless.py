from __future__ import annotations

import hashlib
import json
import os
import subprocess
import uuid
from pathlib import Path
from typing import Any

from .. import config as _config
from ..config import GHIDRA_EXPORTS_DIR, GHIDRA_PROJECTS_DIR, GHIDRA_SCRIPT_DIR
from ..errors import ToolError
from ..paths import check_tool, ensure_child_path, resolve_file
from ..runner import reject_cmd_metachars, run
from ..utils import read_text, slug
from ..registry import _tool
from ..effects import WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import SHARED_BINARY_ANALYSIS

# Optional module-level override (monkeypatch target); resolved lazily from config when None.
GHIDRA_HEADLESS_BAT: Path | None = None


def _ghidra_headless_bat() -> Path:
    return GHIDRA_HEADLESS_BAT if GHIDRA_HEADLESS_BAT is not None else _config.get_ghidra_headless()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def _cleanup_temp_files(*paths: Path) -> None:
    for item in paths:
        try:
            item.unlink(missing_ok=True)
        except OSError:
            pass


def _read_ghidra_java_min(headless_bat: Path) -> str:
    props = headless_bat.parent.parent / "Ghidra" / "application.properties"
    try:
        if not props.is_file():
            return ""
        text = props.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("application.java.min="):
            return line.split("=", 1)[1].strip()
    return ""


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_headless_analyze(
    path: str,
    project_name: str = "",
    overwrite: bool = True,
    analysis_timeout_seconds: int = 600,
    process_timeout_seconds: int = 1800,
    function_limit: int = 300,
    string_limit: int = 300,
    import_limit: int = 300,
) -> dict[str, Any]:
    """调用 Ghidra analyzeHeadless 导入并自动分析样本，导出 JSON 摘要；不执行样本。"""
    for _name, _val in (
        ("analysis_timeout_seconds", analysis_timeout_seconds),
        ("process_timeout_seconds", process_timeout_seconds),
        ("function_limit", function_limit),
        ("string_limit", string_limit),
        ("import_limit", import_limit),
    ):
        if isinstance(_val, bool):
            raise ToolError(f"{_name} must be an integer")
    target = resolve_file(path)
    target_sha256 = _sha256_file(target)
    run_id = uuid.uuid4().hex
    run_tag = run_id[:12]
    headless_bat = _ghidra_headless_bat()
    check_tool(headless_bat, headless_bat.name)

    script_path = GHIDRA_SCRIPT_DIR / "ReverseLabExportSummary.java"
    check_tool(script_path, "ReverseLabExportSummary.java")

    sample_slug = slug(target.stem) or "sample"
    project = slug(project_name) if project_name else f"mcp_{sample_slug}"
    if headless_bat.suffix.lower() in {".bat", ".cmd"}:
        rejection = reject_cmd_metachars([str(target), project])
        if rejection:
            raise ToolError(
                f"refusing to invoke {headless_bat.name} with unsafe path/project: {rejection}"
            )
    GHIDRA_PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    GHIDRA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)

    output_json = ensure_child_path(
        GHIDRA_EXPORTS_DIR,
        f"{sample_slug}-{run_tag}-ghidra-summary.json",
        label="ghidra summary",
    )
    tmp_output_json = ensure_child_path(
        GHIDRA_EXPORTS_DIR,
        f".{sample_slug}-{run_tag}-ghidra-summary.tmp.{os.getpid()}.json",
        label="ghidra summary temp",
    )
    java_tmp_output_json = tmp_output_json.with_name(tmp_output_json.name + ".tmp")
    headless_log = ensure_child_path(
        GHIDRA_EXPORTS_DIR,
        f"{sample_slug}-{run_tag}-headless.log",
        label="ghidra headless log",
    )
    script_log = ensure_child_path(
        GHIDRA_EXPORTS_DIR,
        f"{sample_slug}-{run_tag}-script.log",
        label="ghidra script log",
    )

    args = [
        str(headless_bat),
        str(GHIDRA_PROJECTS_DIR),
        project,
        "-import",
        str(target),
        "-scriptPath",
        str(GHIDRA_SCRIPT_DIR),
        "-log",
        str(headless_log),
        "-scriptlog",
        str(script_log),
        "-analysisTimeoutPerFile",
        str(max(1, analysis_timeout_seconds)),
    ]
    if overwrite:
        args.append("-overwrite")
    args.extend(
        [
            "-postScript",
            "ReverseLabExportSummary.java",
            str(tmp_output_json),
            str(max(0, function_limit)),
            str(max(0, string_limit)),
            str(max(0, import_limit)),
            run_id,
            target_sha256,
        ]
    )

    process_timed_out = False
    try:
        try:
            code, stdout, stderr = run(args, timeout=max(1, process_timeout_seconds))
        except subprocess.TimeoutExpired:
            code, stdout, stderr = -1, "", "Ghidra analysis exceeded the configured timeout"
            process_timed_out = True

        headless_log_text = read_text(headless_log)
        script_log_text = read_text(script_log)
        analysis_timed_out = (
            process_timed_out
            or "Analysis timed out" in headless_log_text
            or "analysis timed out" in stdout.lower()
        )

        summary: dict[str, Any] | None = None
        published_summary_path = ""
        if code == 0 and not process_timed_out and tmp_output_json.is_file():
            raw_text = tmp_output_json.read_text(encoding="utf-8", errors="replace")
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise ToolError(
                    f"ghidra headless failed to produce valid JSON summary (returncode={code}): {exc}; "
                    f"script_log_tail={script_log_text[-800:] or headless_log_text[-800:]}"
                ) from exc
            if not isinstance(parsed, dict):
                raise ToolError(
                    f"ghidra headless summary JSON root is not an object (returncode={code})"
                )
            if "run_id" in parsed and parsed.get("run_id") != run_id:
                raise ToolError(
                    f"ghidra summary run_id mismatch (expected {run_id}, got {parsed.get('run_id')})"
                )
            if "target_sha256" in parsed and str(parsed.get("target_sha256") or "").lower() != target_sha256:
                raise ToolError(
                    f"ghidra summary target_sha256 mismatch (expected {target_sha256}, got {parsed.get('target_sha256')})"
                )
            os.replace(tmp_output_json, output_json)
            summary = parsed
            published_summary_path = str(output_json)
    finally:
        java_unique_tmps = tuple(GHIDRA_EXPORTS_DIR.glob(f"{tmp_output_json.name}.*.tmp"))
        _cleanup_temp_files(tmp_output_json, java_tmp_output_json, *java_unique_tmps)

    java_min_required = ""
    if published_summary_path and summary is not None:
        status = (
            "partial"
            if (analysis_timed_out or summary.get("analysis_complete") is False)
            else "ok"
        )
        error_text = ""
    else:
        status = "timeout" if analysis_timed_out else "failed"
        raw_error = (
            stderr.strip()
            or script_log_text[-800:].strip()
            or headless_log_text[-800:].strip()
            or (
                "Ghidra analysis timed out without exporting a summary"
                if analysis_timed_out
                else f"Ghidra headless did not produce a valid summary (returncode={code})"
            )
        )
        combined_diag = f"{stderr}\n{stdout}\n{headless_log_text}"
        if "unsupported java version" in combined_diag.lower() or "LaunchSupport.askJavaHome" in combined_diag:
            java_min_required = _read_ghidra_java_min(headless_bat)
            if java_min_required:
                error_text = (
                    f"Ghidra requires JDK >= {java_min_required} (application.java.min={java_min_required}), "
                    f"but JAVA_HOME/PATH points to an unsupported Java version. Set JAVA_HOME to a JDK "
                    f"{java_min_required}+ installation and retry. Detail: {raw_error}"
                )
            else:
                error_text = (
                    "Ghidra rejected the configured JAVA_HOME/PATH Java version "
                    "(LaunchSupport prompt failed in non-interactive headless mode). "
                    f"Set JAVA_HOME to a Ghidra-supported JDK and retry. Detail: {raw_error}"
                )
        else:
            error_text = raw_error

    result: dict[str, Any] = {
        "tool": "ghidra_analyzeHeadless",
        "backend": "ghidra",
        "status": status,
        "run_id": run_id,
        "target_sha256": target_sha256,
        "returncode": code,
        "target": str(target),
        "project_location": str(GHIDRA_PROJECTS_DIR),
        "project_name": project,
        "summary_path": published_summary_path,
        "headless_log_path": str(headless_log),
        "script_log_path": str(script_log),
        "summary": summary,
        "analysis_timed_out": analysis_timed_out,
        "stdout": stdout[-12000:],
        "stderr": stderr[-12000:],
        "headless_log_tail": headless_log_text,
        "script_log_tail": script_log_text,
    }
    if java_min_required:
        result["java_min_required"] = java_min_required
    if error_text:
        result["error"] = error_text
    return result
