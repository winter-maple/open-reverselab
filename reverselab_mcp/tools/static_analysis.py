"""IDA-first static analysis routing with explicit, auditable Ghidra fallback."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import safe_is_file

from .. import config as _config
from ..contracts.envelope import Coverage, fail
from ..errors import ToolError
from ..paths import resolve_file
from ..registry import _tool
from ..effects import READ_ONLY, WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import SHARED_BINARY_ANALYSIS
from ..static_config import find_ida_executable
from . import ghidra_headless, ida_headless

GHIDRA_HEADLESS_BAT: Path | None = None


def _ghidra_headless_bat() -> Path:
    return GHIDRA_HEADLESS_BAT if GHIDRA_HEADLESS_BAT is not None else _config.get_ghidra_headless()


def _resolve_requested_backend(backend: str = "") -> str:
    raw = backend.strip() or os.environ.get("REVERSELAB_STATIC_BACKEND", "").strip()
    return raw.lower() if raw else "auto"


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def static_backend_status() -> dict[str, Any]:
    """只读检查本地静态分析后端（IDA Pro / Ghidra）路径可用性与默认路由策略。"""
    ida = find_ida_executable()
    ghidra_bat = _ghidra_headless_bat()
    ghidra_available = safe_is_file(ghidra_bat)
    ghidra_info: dict[str, Any] = {
        "available": ghidra_available,
        "executable": str(ghidra_bat),
        "probe": "file_exists_only",
    }
    if ghidra_available:
        java_min = ghidra_headless._read_ghidra_java_min(ghidra_bat)
        if java_min:
            ghidra_info["java_min"] = java_min
    return {
        "default_backend": _resolve_requested_backend(),
        "auto_order": ["ida", "ghidra"],
        "ida": {
            "available": bool(ida and safe_is_file(ida)),
            "executable": str(ida) if ida else "",
            "probe": "file_exists_only",
        },
        "ghidra": ghidra_info,
        "note": "Availability checks executable existence only; run a synthetic smoke test to confirm IDAPython/Hex-Rays/Java readiness.",
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def _valid_summary(summary: Any, *, run_id: str, target_sha256: str) -> bool:
    if not isinstance(summary, dict) or summary.get("run_id") != run_id:
        return False
    program = summary.get("program")
    if not isinstance(program, dict):
        return False
    actual_sha256 = str(summary.get("target_sha256") or summary.get("summary_sha256") or program.get("sha256") or "").lower()
    if not target_sha256 or actual_sha256 != target_sha256:
        return False
    return all(isinstance(summary.get(key), list) for key in ("functions", "imports", "strings"))


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def static_headless_analyze(
    path: str,
    backend: str = "",
    project_name: str = "",
    overwrite: bool = False,
    analysis_timeout_seconds: int = 600,
    process_timeout_seconds: int = 1800,
    function_limit: int = 300,
    string_limit: int = 300,
    import_limit: int = 300,
) -> dict[str, Any]:
    """统一无头静态分析入口（默认 auto：优先 IDA Pro，不可用时显式回落 Ghidra），校验 run_id 与目标 SHA-256。"""
    for _name, _val in (
        ("analysis_timeout_seconds", analysis_timeout_seconds),
        ("process_timeout_seconds", process_timeout_seconds),
        ("function_limit", function_limit),
        ("string_limit", string_limit),
        ("import_limit", import_limit),
    ):
        if isinstance(_val, bool):
            raise ToolError(f"{_name} must be an integer")
    requested = _resolve_requested_backend(backend)
    if requested not in {"auto", "ida", "ghidra"}:
        raise ToolError("backend must be auto, ida or ghidra")

    target = resolve_file(path)
    target_sha256 = _sha256_file(target)
    order = ["ida", "ghidra"] if requested == "auto" else [requested]
    attempts: list[dict[str, Any]] = []
    partial_result: dict[str, Any] | None = None

    for selected in order:
        result: dict[str, Any] = {}
        try:
            analyzer = (
                ida_headless.ida_headless_analyze
                if selected == "ida"
                else ghidra_headless.ghidra_headless_analyze
            )
            result = analyzer(
                str(target),
                project_name,
                overwrite,
                analysis_timeout_seconds,
                process_timeout_seconds,
                function_limit,
                string_limit,
                import_limit,
            )
            if result.get("error") or result.get("status") in {"error", "failed", "timeout"}:
                raise ToolError(str(result.get("error") or result.get("stderr") or f"{selected} failed"))
            if result.get("returncode") != 0 and result.get("status") != "partial":
                raise ToolError(str(result.get("stderr") or f"{selected} exited {result.get('returncode')}"))
            if result.get("analysis_timed_out") and result.get("status") != "partial":
                raise ToolError(str(result.get("stderr") or f"{selected} timed out"))

            summary_path_raw = str(result.get("summary_path", "")).strip()
            summary = result.get("summary")
            if not summary_path_raw:
                raise ToolError(f"{selected} did not export a fresh summary")
            summary_path = Path(summary_path_raw)
            if not summary_path.is_file() or not isinstance(summary, dict):
                raise ToolError(f"{selected} did not export a fresh summary")
            if not _valid_summary(summary, run_id=str(result.get("run_id", "")), target_sha256=target_sha256):
                raise ToolError(f"{selected} returned a summary that does not match this run and target")

            on_disk = json.loads(summary_path.read_text(encoding="utf-8", errors="replace"))
            if not _valid_summary(on_disk, run_id=str(result.get("run_id", "")), target_sha256=target_sha256):
                raise ToolError(f"{selected} published a summary that does not match this run and target")
            if on_disk != summary:
                raise ToolError(f"{selected} returned a different summary than it published")

            status = "partial" if result.get("status") == "partial" or summary.get("analysis_complete") is False else "ok"
            if status == "partial":
                partial_result = {**result, "status": status, "backend": selected, "requested_backend": requested}
                reason = "analysis timed out" if result.get("analysis_timed_out") else "analysis incomplete"
                attempts.append({"backend": selected, "status": status, "error": result.get("stderr") or reason})
                if requested == "auto" and selected != order[-1]:
                    continue
                return {**partial_result, "attempts": attempts, "fallback_used": len(attempts) > 1}

            attempts.append({"backend": selected, "status": status})
            return {
                **result,
                "status": status,
                "backend": selected,
                "requested_backend": requested,
                "fallback_used": len(attempts) > 1,
                "attempts": attempts,
            }
        except Exception as exc:
            evidence = {
                k: result[k]
                for k in ("returncode", "summary_path", "headless_log_path", "analysis_timed_out")
                if k in result
            }
            attempts.append({"backend": selected, "status": "error", "error": str(exc), **evidence})

    if partial_result is not None:
        return {**partial_result, "attempts": attempts, "fallback_used": len(attempts) > 1}

    last_attempt = attempts[-1] if attempts else {}
    failure_kind = (
        "missing_engine"
        if all(
            attempt.get("status") == "error"
            and any(
                token in str(attempt.get("error", "")).lower()
                for token in ("not found", "not installed", "missing", "no such file")
            )
            for attempt in attempts
        )
        else "internal"
    )
    combined_errors = "; ".join(f"{a.get('backend')}: {a.get('error', 'failed')}" for a in attempts)
    remedy = (
        "Install a Ghidra-supported JDK and set JAVA_HOME accordingly (or configure IDA Pro via REVERSELAB_IDA_EXE / IDA_HOME)."
        if ("requires jdk >=" in combined_errors.lower() or "unsupported java version" in combined_errors.lower())
        else "Install/configure IDA Pro or Ghidra, or retry after correcting the backend error."
    )
    failure = fail(
        "static_headless_analyze",
        kind=failure_kind,
        message="All selected static-analysis backends failed: " + combined_errors,
        remedy=remedy,
        retryable=True,
        target={"path": str(target), "format": "binary"},
        findings={"attempts": attempts},
        coverage=Coverage(scope="static analysis", complete=False, reason="all backends failed"),
        metadata={
            "backend": "",
            "requested_backend": requested,
            "fallback_used": len(attempts) > 1,
            "last_attempt": last_attempt,
        },
    )
    failure.update({"status": "error", "summary_path": "", "summary": None, "attempts": attempts})
    return failure
