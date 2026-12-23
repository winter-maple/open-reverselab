from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from ..config import DEBUG_SCRIPTS_DIR
from ..errors import ToolError
from ..paths import anchor_path, ensure_under, is_root_itself, resolve_file, resolve_summary
from ..utils import match_any, slug
from . import ghidra_summary, triage
from ..registry import _tool
from ..effects import WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import PE_ONLY


PRESET_APIS: dict[str, list[str]] = {
    "loader": [
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "GetProcAddress",
        "FreeLibrary",
    ],
    "file": [
        "CreateFileA",
        "CreateFileW",
        "ReadFile",
        "WriteFile",
        "DeleteFileA",
        "DeleteFileW",
        "MoveFileExA",
        "MoveFileExW",
        "CopyFileA",
        "CopyFileW",
        "SetFilePointer",
        "SetFilePointerEx",
        "GetFileSize",
        "GetFileSizeEx",
        "FindFirstFileA",
        "FindFirstFileW",
    ],
    "registry": [
        "RegOpenKeyA",
        "RegOpenKeyW",
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegCreateKeyA",
        "RegCreateKeyW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
        "RegSetValueA",
        "RegSetValueW",
        "RegSetValueExA",
        "RegSetValueExW",
        "RegQueryValueExA",
        "RegQueryValueExW",
        "RegDeleteKeyA",
        "RegDeleteKeyW",
        "RegDeleteValueA",
        "RegDeleteValueW",
    ],
    "network": [
        "InternetOpenA",
        "InternetOpenW",
        "InternetOpenUrlA",
        "InternetOpenUrlW",
        "InternetConnectA",
        "InternetConnectW",
        "HttpOpenRequestA",
        "HttpOpenRequestW",
        "HttpSendRequestA",
        "HttpSendRequestW",
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
        "WinHttpReceiveResponse",
        "WinHttpReadData",
        "connect",
        "send",
        "recv",
        "WSAConnect",
        "WSASend",
        "WSARecv",
    ],
    "process": [
        "CreateProcessA",
        "CreateProcessW",
        "ShellExecuteA",
        "ShellExecuteW",
        "WinExec",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "OpenProcess",
        "WriteProcessMemory",
        "ReadProcessMemory",
        "VirtualAllocEx",
        "VirtualProtectEx",
        "NtCreateThreadEx",
    ],
    "crypto": [
        "CryptAcquireContextA",
        "CryptAcquireContextW",
        "CryptCreateHash",
        "CryptHashData",
        "CryptDeriveKey",
        "CryptEncrypt",
        "CryptDecrypt",
        "BCryptOpenAlgorithmProvider",
        "BCryptGenerateSymmetricKey",
        "BCryptEncrypt",
        "BCryptDecrypt",
        "BCryptHashData",
    ],
    "antidebug": [
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "OutputDebugStringA",
        "OutputDebugStringW",
        "GetTickCount",
        "GetTickCount64",
        "QueryPerformanceCounter",
    ],
    "ui": [
        "MessageBoxA",
        "MessageBoxW",
        "DialogBoxParamA",
        "DialogBoxParamW",
        "GetDlgItemTextA",
        "GetDlgItemTextW",
    ],
}


def _parse_csv(text: str) -> list[str]:
    items: list[str] = []
    for raw in text.replace("\r", "\n").replace(",", "\n").split("\n"):
        value = raw.strip()
        if value:
            items.append(value)
    return items


def _normalize_api(value: str) -> str:
    return value.strip()


def _import_name_set(sample_path: str, summary_path: str) -> tuple[set[str], str]:
    names: set[str] = set()
    sources: list[str] = []

    if summary_path:
        path, data = ghidra_summary.load_summary(summary_path)
        items = data.get("imports", [])
        names.update(str(item.get("name", "")).strip().lower() for item in items if isinstance(item, dict) and item.get("name"))
        sources.append(str(path))

    if sample_path:
        result = triage.rizin_imports(sample_path, limit=5000)
        stdout = result.get("stdout", {})
        items = stdout.get("imports", []) if isinstance(stdout, dict) else []
        names.update(str(item.get("name", "")).strip().lower() for item in items if isinstance(item, dict) and item.get("name"))
        sources.append("rizin_imports")

    return names, ", ".join(sources)


def _load_summary_data(summary_path: str) -> tuple[Path, dict[str, Any]]:
    path = resolve_summary(summary_path)
    actual_path, data = ghidra_summary.load_summary(str(path))
    return Path(actual_path), data


def _default_output_path(sample_name: str, variant: str = "") -> Path:
    DEBUG_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    suffix = f"-{slug(variant)}" if variant else ""
    return DEBUG_SCRIPTS_DIR / f"{slug(sample_name)}-x64dbg-breakpoints{suffix}-{stamp}.txt"


def _resolve_output_path(output_path: str, sample_name: str, variant: str = "") -> Path:
    if not output_path:
        return _default_output_path(sample_name, variant)
    resolved = ensure_under(anchor_path(output_path), [DEBUG_SCRIPTS_DIR], "debug script output")
    if is_root_itself(resolved, [DEBUG_SCRIPTS_DIR]):
        raise ToolError(f"refusing to write debug script to directory root itself: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def _script_variant(requested_presets: list[str], api_names: str, function_query: str, function_addresses: str) -> str:
    if requested_presets:
        return "preset-" + "-".join(requested_presets[:4])
    if api_names.strip():
        return "apis-" + "-".join(name.strip() for name in api_names.split(",")[:3] if name.strip())
    if function_addresses.strip():
        return "functions"
    if function_query.strip():
        return "query-" + function_query.strip()[:32]
    return ""


def _sample_name(sample_path: str, summary: dict[str, Any] | None) -> str:
    if sample_path:
        return resolve_file(sample_path).name
    if summary:
        program = summary.get("program", {})
        name = str(program.get("name", "")).strip()
        if name:
            return name
    return "sample"


def _build_api_breakpoints(
    presets_text: str,
    api_names_text: str,
    imported_names: set[str],
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    requested_presets = [item.lower() for item in _parse_csv(presets_text)]
    unknown_presets = [item for item in requested_presets if item not in PRESET_APIS]
    if unknown_presets:
        known = ", ".join(sorted(PRESET_APIS))
        raise ToolError(f"unknown presets: {', '.join(unknown_presets)}; known presets: {known}")

    breakpoints: list[dict[str, Any]] = []
    seen: set[str] = set()

    for preset in requested_presets:
        for api in PRESET_APIS[preset]:
            if imported_names and api.lower() not in imported_names:
                continue
            expression = f"bp {api}"
            if expression.lower() in seen:
                continue
            seen.add(expression.lower())
            breakpoints.append({"expression": expression, "api": api, "source": f"preset:{preset}"})

    for raw in _parse_csv(api_names_text):
        api = _normalize_api(raw)
        expression = f"bp {api}"
        if expression.lower() in seen:
            continue
        seen.add(expression.lower())
        breakpoints.append({"expression": expression, "api": api, "source": "explicit"})

    return breakpoints, requested_presets, sorted(imported_names)


def _parse_address_value(raw: Any) -> int | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    text = str(raw).strip().lower()
    if not text:
        return None
    if text.startswith("0x"):
        text = text[2:]
    try:
        value = int(text, 16)
    except ValueError:
        return None
    return value if value >= 0 else None


def _build_function_breakpoints(
    summary_path: str,
    function_query: str,
    function_addresses: str,
    function_limit: int,
    expected_sample_name: str = "",
) -> tuple[list[dict[str, Any]], str]:
    if not summary_path and not function_query and not function_addresses:
        return [], ""

    path, data = _load_summary_data(summary_path)
    program = data.get("program", {}) if isinstance(data.get("program"), dict) else {}
    if not summary_path and expected_sample_name:
        prog_name = str(program.get("name", "")).strip()
        if prog_name and prog_name.lower() != expected_sample_name.lower() and Path(prog_name).stem.lower() != Path(expected_sample_name).stem.lower():
            raise ToolError(
                f"newest Ghidra summary ({path.name}) belongs to '{prog_name}', not '{expected_sample_name}'; "
                "pass summary_path explicitly"
            )
    items = data.get("functions", [])
    if not isinstance(items, list):
        items = []

    image_base = _parse_address_value(program.get("image_base"))
    if image_base is None:
        raise ToolError(f"summary has no valid image_base: {path}")

    requested_addresses = {
        value.lower().removeprefix("0x").lstrip("0") or "0"
        for value in _parse_csv(function_addresses)
    }

    matches: list[tuple[dict[str, Any], int]] = []
    seen_entries: set[int] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        entry_value = _parse_address_value(item.get("entry"))
        if entry_value is None:
            continue
        entry_hex = f"{entry_value:x}"
        query_ok = match_any(item, function_query, ["name", "entry", "signature", "calling_convention"])
        address_ok = not requested_addresses or entry_hex in requested_addresses
        if requested_addresses and not address_ok and not function_query:
            continue
        if function_query and not query_ok and entry_hex not in requested_addresses:
            continue
        if entry_value in seen_entries:
            continue
        seen_entries.add(entry_value)
        matches.append((item, entry_value))

    if function_limit > 0:
        matches = matches[:function_limit]

    breakpoints: list[dict[str, Any]] = []
    for item, entry_value in matches:
        if entry_value < image_base:
            continue
        rva = entry_value - image_base
        breakpoints.append(
            {
                "expression": f"bp mod.main()+0x{rva:X}",
                "name": item.get("name", ""),
                "entry": f"0x{entry_value:X}",
                "rva": f"0x{rva:X}",
                "signature": item.get("signature", ""),
            }
        )

    return breakpoints, str(path)


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def make_x64dbg_breakpoint_script(
    sample_path: str = "",
    summary_path: str = "",
    output_path: str = "",
    presets: str = "",
    api_names: str = "",
    function_query: str = "",
    function_addresses: str = "",
    function_limit: int = 10,
) -> dict[str, Any]:
    """根据 triage/Ghidra summary 生成 x64dbg 断点脚本，写入 scripts\\debug。"""
    if not any([sample_path, summary_path, presets, api_names, function_query, function_addresses]):
        raise ToolError("at least one of sample_path, summary_path, presets, api_names, function_query, function_addresses is required")

    summary_data: dict[str, Any] | None = None
    resolved_summary_path = ""
    if summary_path:
        summary_obj_path, summary_data = _load_summary_data(summary_path)
        resolved_summary_path = str(summary_obj_path)

    sample_name = _sample_name(sample_path, summary_data)
    imported_names, import_source = _import_name_set(sample_path, resolved_summary_path)
    api_breakpoints, requested_presets, imported_name_list = _build_api_breakpoints(presets, api_names, imported_names)
    function_breakpoints, function_source = _build_function_breakpoints(
        resolved_summary_path or summary_path,
        function_query,
        function_addresses,
        function_limit,
        expected_sample_name=sample_name if sample_path else "",
    )

    if not api_breakpoints and not function_breakpoints:
        raise ToolError("no breakpoints generated; adjust presets/api_names/function_query/function_addresses")

    variant = _script_variant(requested_presets, api_names, function_query, function_addresses)
    out_path = _resolve_output_path(output_path, sample_name, variant)
    lines = [
        "// ReverseLab x64dbg breakpoint script",
        f"// Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"// Sample: {sample_name}",
        "// Usage: load the sample in x64dbg, open this script in Script tab, then run it.",
    ]
    if sample_path:
        lines.append(f"// Sample path: {resolve_file(sample_path)}")
    if resolved_summary_path:
        lines.append(f"// Summary: {resolved_summary_path}")
    if requested_presets:
        lines.append(f"// Presets: {', '.join(requested_presets)}")
    lines.append("")

    if api_breakpoints:
        lines.append("// API breakpoints")
        for item in api_breakpoints:
            lines.append(item["expression"])
        lines.append("")

    if function_breakpoints:
        lines.append("// Internal function breakpoints (module-relative RVA)")
        for item in function_breakpoints:
            lines.append(item["expression"])
        lines.append("")

    content = "\n".join(lines).rstrip() + "\n"
    out_path.write_text(content, encoding="utf-8")

    return {
        "output_path": str(out_path),
        "sample_name": sample_name,
        "sample_path": str(resolve_file(sample_path)) if sample_path else "",
        "summary_path": resolved_summary_path,
        "presets": requested_presets,
        "import_source": import_source,
        "imports_considered_total": len(imported_name_list),
        "api_breakpoints": api_breakpoints,
        "function_breakpoints": function_breakpoints,
        "function_query": function_query,
        "function_source": function_source,
        "function_limit": function_limit,
        "line_count": len(lines),
        "script_preview": lines[:20],
    }
