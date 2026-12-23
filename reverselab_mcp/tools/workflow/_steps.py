"""Shared step execution, error extraction, and artifact highlight helpers."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import crypto_unpack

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

