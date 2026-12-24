"""Pure stateless scoring helpers for `ghidra_summary_call_focus`."""

from __future__ import annotations

from typing import Any

from ..errors import ToolError
from ._procmon_presets import PRESET_FILTERS

BOILERPLATE_NAME_MARKERS = [
    "__scrt",
    "__security",
    "__gs",
    "__chkstk",
    "_onexit",
    "atexit",
    "memcpy",
    "memmove",
    "memcmp",
    "wcscmp",
    "operator_new",
    "guard_check",
]


HIGH_SIGNAL_IMPORT_TERMS = [
    "CreateFile",
    "WriteFile",
    "ReadFile",
    "DeleteFile",
    "RegSetValue",
    "RegCreateKey",
    "RegOpenKey",
    "CreateProcess",
    "ShellExecute",
    "WinHttp",
    "Internet",
    "connect",
    "send",
    "recv",
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "LoadLibrary",
    "GetProcAddress",
    "Crypt",
    "BCrypt",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
]


HIGH_SIGNAL_STRING_TERMS = [
    "http://",
    "https://",
    "runonce",
    "currentversion\\run",
    "powershell",
    "cmd.exe",
    "appdata",
    "programdata",
    "\\temp\\",
    ".dll",
    ".exe",
    "user-agent",
]


def _parse_terms(text: str) -> list[str]:
    terms: list[str] = []
    for raw in text.replace(",", "\n").replace("\r", "\n").split("\n"):
        value = raw.strip()
        if value:
            terms.append(value)
    return terms


def _behavior_terms(behavior: str) -> tuple[list[str], list[str]]:
    normalized = behavior.strip().lower()
    if not normalized:
        return [], []
    if normalized not in PRESET_FILTERS:
        known = ", ".join(sorted(PRESET_FILTERS))
        raise ToolError(f"unknown behavior preset: {behavior}; known presets: {known}")
    spec = PRESET_FILTERS[normalized]
    markers = [str(item).strip() for item in spec.get("api_markers", []) if str(item).strip()]
    hint_map = {
        "file": ["appdata", "programdata", "temp", "startup", "tasks"],
        "registry": ["hklm", "hkcu", "currentversion\\run", "runonce", "services", "image file execution options"],
        "process": ["cmd.exe", "powershell", "rundll32", "createprocess", "shell execute"],
        "network": ["http://", "https://", "winhttp", "internetopen", "connect", "user-agent"],
        "image": [".dll", "loadlibrary", "getprocaddress"],
    }
    return markers, hint_map.get(normalized, [])


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _ref_text(refs: list[Any], keys: list[str]) -> str:
    parts: list[str] = []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        for key in keys:
            value = str(ref.get(key, "")).strip()
            if value:
                parts.append(value)
    return " ".join(parts)


def _score_function(item: dict[str, Any], terms: list[str]) -> tuple[int, list[str]]:
    name = str(item.get("name", "")).strip()
    signature = str(item.get("signature", "")).strip()
    raw_body_size = item.get("body_size") if item.get("body_size") is not None else item.get("size", 0)
    body_size = int(raw_body_size or 0)
    import_refs = _as_list(item.get("import_refs"))
    string_refs = _as_list(item.get("string_refs"))
    callers = _as_list(item.get("callers"))
    callees = _as_list(item.get("callees"))
    decompile = item.get("decompile") if isinstance(item.get("decompile"), dict) else {}
    decompile_preview = str(decompile.get("preview", ""))
    score = 0
    reasons: list[str] = []

    if item.get("thunk"):
        score -= 60
        reasons.append("thunk")
    if item.get("external"):
        score -= 80
        reasons.append("external")
    if any(token in name.lower() for token in BOILERPLATE_NAME_MARKERS):
        score -= 55
        reasons.append("compiler/runtime boilerplate")
    if any(token in name.lower() for token in ["entry", "winmain", "main", "dllmain", "init", "start"]):
        score += 70
        reasons.append("entry/init naming")
    if body_size >= 256:
        score += 35
        reasons.append("large body")
    elif body_size >= 96:
        score += 18
        reasons.append("medium body")

    haystack = f"{name} {signature}".lower()
    for term in terms:
        normalized = term.lower()
        if normalized and normalized in haystack:
            score += 45
            reasons.append(f"matched term:{term}")

    import_text = _ref_text(import_refs, ["name", "namespace", "libname"]).lower()
    if import_refs:
        score += min(140, 25 * len(import_refs))
        reasons.append(f"import refs:{len(import_refs)}")
    for marker in HIGH_SIGNAL_IMPORT_TERMS:
        if marker.lower() in import_text:
            score += 45
            reasons.append(f"high-signal import:{marker}")
    for term in terms:
        normalized = term.lower()
        if normalized and normalized in import_text:
            score += 65
            reasons.append(f"behavior import match:{term}")

    string_text = _ref_text(string_refs, ["value"]).lower()
    if string_refs:
        score += min(110, 18 * len(string_refs))
        reasons.append(f"string refs:{len(string_refs)}")
    for marker in HIGH_SIGNAL_STRING_TERMS:
        if marker.lower() in string_text:
            score += 35
            reasons.append(f"high-signal string:{marker}")
    for term in terms:
        normalized = term.lower()
        if normalized and normalized in string_text:
            score += 55
            reasons.append(f"behavior string match:{term}")

    if callers:
        score += min(40, 4 * len(callers))
        reasons.append(f"callers:{len(callers)}")
    if callees:
        score += min(50, 5 * len(callees))
        reasons.append(f"callees:{len(callees)}")

    decompile_haystack = decompile_preview.lower()
    if decompile.get("status") == "ok" and decompile_preview:
        score += 12
        reasons.append("decompile available")
    for term in terms:
        normalized = term.lower()
        if normalized and normalized in decompile_haystack:
            score += 35
            reasons.append(f"decompile term:{term}")

    if name.startswith("FUN_") and body_size >= 128:
        score += 10
        reasons.append("generic name but sizable")

    return score, reasons
