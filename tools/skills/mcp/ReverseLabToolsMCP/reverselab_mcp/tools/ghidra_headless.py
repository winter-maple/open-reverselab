from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from ..config import GHIDRA_EXPORTS_DIR, GHIDRA_HEADLESS_BAT, GHIDRA_PROJECTS_DIR, GHIDRA_SCRIPT_DIR
from ..errors import ToolError
from ..paths import check_tool, ensure_child_path, resolve_file
from ..runner import reject_cmd_metachars, run
from ..utils import read_text, slug
from ..registry import _tool


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


@_tool(audit=True)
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
    target = resolve_file(path)
    target_sha256 = _sha256_file(target)
    run_id = uuid.uuid4().hex
    check_tool(GHIDRA_HEADLESS_BAT, GHIDRA_HEADLESS_BAT.name)

    script_path = GHIDRA_SCRIPT_DIR / "ReverseLabExportSummary.java"
    check_tool(script_path, "ReverseLabExportSummary.java")

    sample_slug = slug(target.stem)
    project = slug(project_name) if project_name else f"mcp_{sample_slug}"
    if GHIDRA_HEADLESS_BAT.suffix.lower() in {".bat", ".cmd"}:
        rejection = reject_cmd_metachars([str(target), project])
        if rejection:
            raise ToolError(
                f"refusing to invoke {GHIDRA_HEADLESS_BAT.name} with unsafe path/project: {rejection}"
            )
    GHIDRA_PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    GHIDRA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)

    output_json = ensure_child_path(GHIDRA_EXPORTS_DIR, f"{sample_slug}-ghidra-summary.json", label="ghidra summary")
    tmp_output_json = ensure_child_path(
        GHIDRA_EXPORTS_DIR,
        f".{sample_slug}-ghidra-summary.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}.json",
        label="ghidra summary temp",
    )
    headless_log = GHIDRA_EXPORTS_DIR / f"{sample_slug}-headless.log"
    script_log = GHIDRA_EXPORTS_DIR / f"{sample_slug}-script.log"

    args = [
        str(GHIDRA_HEADLESS_BAT),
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

    try:
        code, stdout, stderr = run(args, timeout=max(1, process_timeout_seconds))
    except BaseException:
        tmp_output_json.unlink(missing_ok=True)
        raise

    headless_log_text = read_text(headless_log)
    script_log_text = read_text(script_log)

    summary = None
    if tmp_output_json.exists():
        raw_text = tmp_output_json.read_text(encoding="utf-8", errors="replace")
        try:
            summary = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            tmp_output_json.unlink(missing_ok=True)
            raise ToolError(
                f"ghidra headless failed to produce valid JSON summary (returncode={code}): {exc}; "
                f"script_log_tail={script_log_text[-800:] or headless_log_text[-800:]}"
            ) from exc
        if isinstance(summary, dict):
            exported_run_id = summary.get("run_id")
            exported_sha = summary.get("target_sha256")
            if exported_run_id and exported_run_id != run_id:
                tmp_output_json.unlink(missing_ok=True)
                raise ToolError(
                    f"ghidra summary run_id mismatch (expected {run_id}, got {exported_run_id})"
                )
            if exported_sha and str(exported_sha).lower() != target_sha256:
                tmp_output_json.unlink(missing_ok=True)
                raise ToolError(
                    f"ghidra summary target_sha256 mismatch (expected {target_sha256}, got {exported_sha})"
                )
        tmp_output_json.replace(output_json)

    return {
        "tool": "ghidra_analyzeHeadless",
        "backend": "ghidra",
        "run_id": run_id,
        "target_sha256": target_sha256,
        "returncode": code,
        "target": str(target),
        "project_location": str(GHIDRA_PROJECTS_DIR),
        "project_name": project,
        "summary_path": str(output_json),
        "headless_log_path": str(headless_log),
        "script_log_path": str(script_log),
        "summary": summary,
        "analysis_timed_out": "Analysis timed out" in headless_log_text or "analysis timed out" in stdout,
        "stdout": stdout[-12000:],
        "stderr": stderr[-12000:],
        "headless_log_tail": headless_log_text,
        "script_log_tail": script_log_text,
    }
