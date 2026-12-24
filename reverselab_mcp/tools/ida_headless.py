"""Run IDAPython headless export in an isolated per-run database, never touching the sample dir."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import uuid
from typing import Any

from ..errors import ToolError
from ..paths import ensure_child_path, resolve_file
from ..registry import _tool
from ..effects import WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import SHARED_BINARY_ANALYSIS
from ..runner import run
from ..static_config import IDA_EXPORTS_DIR, IDA_PROJECTS_DIR, IDA_SCRIPT, find_ida_executable
from ..utils import read_text, slug


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def ida_headless_analyze(
    path: str,
    project_name: str = "",
    overwrite: bool = False,
    analysis_timeout_seconds: int = 600,
    process_timeout_seconds: int = 1800,
    function_limit: int = 300,
    string_limit: int = 300,
    import_limit: int = 300,
) -> dict[str, Any]:
    """在隔离数据库内调用 IDA Pro (idat/ida) 无头分析样本并导出与 Ghidra 同构的 JSON 摘要；不执行样本。"""
    del overwrite  # Each run always gets an isolated database directory to preserve history.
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
    executable = find_ida_executable()
    if executable is None or not executable.is_file():
        raise ToolError(
            "IDA Pro not found; set REVERSELAB_IDA_EXE to idat/ida, or set IDA_HOME. "
            "Use static_headless_analyze(backend='auto') to fall back to Ghidra."
        )
    if not IDA_SCRIPT.is_file():
        raise ToolError(f"IDA summary exporter missing: {IDA_SCRIPT}")

    run_id = uuid.uuid4().hex[:12]
    name = slug(project_name or target.stem) or "sample"
    project = ensure_child_path(IDA_PROJECTS_DIR, f"{name}-{run_id}", label="ida project dir")
    project.mkdir(parents=True, exist_ok=False)
    IDA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)

    staged_input = project / "input" / target.name
    staged_input.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(target, staged_input)

    output = ensure_child_path(IDA_EXPORTS_DIR, f"{name}-{run_id}-ida-summary.json", label="ida summary")
    private_output = project / "analysis-summary.json"
    log = ensure_child_path(IDA_EXPORTS_DIR, f"{name}-{run_id}-ida.log", label="ida log")
    database = project / "analysis.i64"
    options = project / "export-options.json"

    digest = hashlib.sha256()
    with staged_input.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    target_sha256 = digest.hexdigest()

    options.write_text(
        json.dumps(
            {
                "target": str(target),
                "sha256": target_sha256,
                "run_id": run_id,
                "output": str(private_output),
                "analysis_timeout_seconds": max(1, analysis_timeout_seconds),
                "function_limit": max(0, function_limit),
                "string_limit": max(0, string_limit),
                "import_limit": max(0, import_limit),
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    args = [
        str(executable),
        "-A",
        "-c",
        f"-o{database}",
        f"-L{log}",
        f'-S"{IDA_SCRIPT}" "{options}"',
        str(staged_input),
    ]
    timed_out = False
    try:
        code, stdout, stderr = run(args, timeout=max(1, process_timeout_seconds))
    except subprocess.TimeoutExpired:
        code, stdout, stderr, timed_out = -1, "", "IDA analysis exceeded the configured timeout", True

    summary: dict[str, Any] | None = None
    if private_output.is_file():
        try:
            candidate = json.loads(private_output.read_text(encoding="utf-8"))
            actual_sha256 = (
                str(candidate.get("summary_sha256") or candidate.get("target_sha256") or "").lower()
                if isinstance(candidate, dict)
                else ""
            )
            if (
                isinstance(candidate, dict)
                and candidate.get("run_id") == run_id
                and actual_sha256 == target_sha256.lower()
            ):
                summary = candidate
        except (OSError, ValueError) as exc:
            stderr += f"\nInvalid IDA summary: {exc}"

    error_output = private_output.with_suffix(".error.json")
    if summary is None and error_output.is_file():
        try:
            err_data = json.loads(error_output.read_text(encoding="utf-8"))
            stderr += "\n" + str(err_data.get("error", "IDA export failed"))
        except (OSError, ValueError):
            stderr += "\nIDA export failed; inspect the headless log"

    summary_sha256 = (
        str(summary.get("summary_sha256") or summary.get("target_sha256") or "").lower()
        if isinstance(summary, dict)
        else ""
    )
    valid = (
        isinstance(summary, dict)
        and summary.get("run_id") == run_id
        and summary_sha256 == target_sha256.lower()
        and isinstance(summary.get("program"), dict)
        and all(isinstance(summary.get(key), list) for key in ("functions", "imports", "strings"))
        and not summary.get("error")
    )
    published = False
    if code == 0 and valid and not timed_out:
        IDA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        temporary = output.with_name(f".{output.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
        try:
            temporary.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temporary, output)
        except BaseException:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        published = True

    result: dict[str, Any] = {
        "tool": "ida_headless",
        "backend": "ida",
        "returncode": code,
        "run_id": run_id,
        "target_sha256": target_sha256,
        "target": str(target),
        "project_location": str(project),
        "project_name": project.name,
        "database_path": str(database),
        "summary_path": str(output) if published else "",
        "summary": summary,
        "headless_log_path": str(log),
        "analysis_timed_out": timed_out,
        "stdout": stdout[-12000:],
        "stderr": stderr[-12000:],
        "headless_log_tail": read_text(log),
        "status": "ok" if published else "error",
    }
    if result["status"] == "error":
        result["error"] = (
            (summary.get("error") if isinstance(summary, dict) else None)
            or stderr.strip()
            or "IDA did not produce a fresh summary"
        )
    return result
