from __future__ import annotations

import copy
import json
import threading
from typing import Any

from reverselab_core.winlinks import safe_exists

from ..config import GHIDRA_EXPORTS_DIR
from ..errors import ToolError
from ..paths import resolve_summary
from ..utils import contains, match_any
from .procmon_filters import PRESET_FILTERS
from ..registry import _tool
from ..effects import READ_ONLY
from ..profiles import SHARED_BINARY_ANALYSIS
from ..schemas import GhidraSummaryListResult


# 已知的 summary 导出格式。Java 侧写 export_schema，缺字段的是 v1 之前的产物。
KNOWN_EXPORT_SCHEMAS = {
    "reverselab-ghidra-summary-v1",
    "reverselab-ghidra-summary-v2",
    "reverselab-ida-summary-v1",
}
LEGACY_SCHEMA = "legacy"

# 读取工具用到的键，各版本都必须提供。缺哪个就报哪个 —— 否则调用方看到的是
# 一串空列表，会把「格式不兼容」误读成「这个样本没有导入表/字符串」。
REQUIRED_SUMMARY_KEYS = ("functions", "imports", "strings")

_SUMMARY_CACHE_LOCK = threading.Lock()
_SUMMARY_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}
_SUMMARY_CACHE_MAX = 32


def _normalize_hex_address(raw: str) -> tuple[int | None, str]:
    cleaned = raw.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return None, ""
    try:
        return int(cleaned, 16), cleaned
    except ValueError:
        return None, cleaned


def load_summary(summary_path: str = "") -> tuple[Any, dict[str, Any]]:
    """加载并校验 Ghidra summary（按 (path, mtime_ns, size) 缓存，避免同次调用重复解析大 JSON）。

    所有 ghidra_summary_* 工具都从这里进，所以格式校验放在这一个点上。

    `export_schema` 是 Java 导出器写的格式标记。未知格式直接拒绝而不是尽力解析 ——
    一个 v3 的 summary 用 v2 的读法解析，最可能的结局是静默返回错数据
    （字段改名、嵌套层级变化），比报错危险得多。
    """
    path = resolve_summary(summary_path)
    cache_key: tuple[str, int, int] | None = None
    try:
        st = path.stat()
        cache_key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = None

    if cache_key is not None:
        with _SUMMARY_CACHE_LOCK:
            cached = _SUMMARY_CACHE.get(cache_key)
            if cached is not None:
                return path, copy.deepcopy(cached)

    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ToolError(f"summary JSON root is not an object: {path}")

    schema = data.get("export_schema", LEGACY_SCHEMA)
    if schema not in KNOWN_EXPORT_SCHEMAS and schema != LEGACY_SCHEMA:
        raise ToolError(
            f"unknown summary export schema {schema!r} in {path.name}; "
            f"known: {sorted(KNOWN_EXPORT_SCHEMAS | {LEGACY_SCHEMA})}. "
            f"重新导出，或升级本工具到支持该格式的版本。"
        )

    missing = [k for k in REQUIRED_SUMMARY_KEYS if not isinstance(data.get(k), list)]
    if missing:
        raise ToolError(
            f"summary {path.name} (schema={schema}) 缺少必需的数组字段: {missing}。"
            f"这个文件不是完整的 Ghidra summary，或来自不兼容的导出器。"
        )

    if cache_key is not None:
        with _SUMMARY_CACHE_LOCK:
            if len(_SUMMARY_CACHE) >= _SUMMARY_CACHE_MAX:
                _SUMMARY_CACHE.pop(next(iter(_SUMMARY_CACHE)), None)
            _SUMMARY_CACHE[cache_key] = copy.deepcopy(data)

    return path, data


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_list(limit: int = 20) -> GhidraSummaryListResult:
    """列出 exports\\windows\\ghidra 与 exports\\windows\\ida 下已导出的静态分析 summary JSON（按 mtime 降序）。"""
    from ..static_config import IDA_EXPORTS_DIR

    try:
        GHIDRA_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

    discovered: list[tuple[int, dict[str, Any]]] = []
    seen: set[str] = set()
    for backend, directory, pattern in (
        ("ghidra", GHIDRA_EXPORTS_DIR, "*-ghidra-summary.json"),
        ("ida", IDA_EXPORTS_DIR, "*-ida-summary.json"),
    ):
        if not safe_exists(directory):
            continue
        try:
            matches = list(directory.glob(pattern))
        except OSError:
            continue
        for path in matches:
            try:
                st = path.stat()
                key = str(path.resolve())
            except OSError:
                continue
            if key in seen:
                continue
            seen.add(key)
            discovered.append(
                (
                    st.st_mtime_ns,
                    {
                        "path": str(path),
                        "name": path.name,
                        "backend": backend,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    },
                )
            )
    discovered.sort(key=lambda pair: (pair[0], pair[1]["name"]), reverse=True)
    items: list[Any] = [entry for _, entry in discovered]
    return {
        "summaries": items[: max(0, limit)],
        "summaries_total": len(items),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_overview(summary_path: str = "") -> dict[str, Any]:
    """读取 Ghidra summary 的总体信息，不返回完整 functions/imports/strings。"""
    path, data = load_summary(summary_path)
    return {
        "summary_path": str(path),
        "export_schema": data.get("export_schema", "legacy"),
        "program": data.get("program", {}),
        "memory_blocks": data.get("memory_blocks", []),
        "functions_total": data.get("functions_total", 0),
        "functions_returned": len(data.get("functions", [])) if isinstance(data.get("functions"), list) else 0,
        "imports_total": data.get("imports_total", 0),
        "imports_returned": data.get("imports_returned", len(data.get("imports", [])) if isinstance(data.get("imports"), list) else 0),
        "strings_total": data.get("strings_total", 0),
        "strings_returned": data.get("strings_returned", len(data.get("strings", [])) if isinstance(data.get("strings"), list) else 0),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_function_detail(
    summary_path: str = "",
    address: str = "",
    name: str = "",
    include_decompile: bool = True,
    max_decompile_chars: int = 12000,
) -> dict[str, Any]:
    """按地址或函数名读取单个 Ghidra 函数的 callers/callees/import_refs/string_refs/decompile 证据。"""
    path, data = load_summary(summary_path)
    items = data.get("functions", [])
    if not isinstance(items, list):
        items = []

    wanted_int, normalized_address = _normalize_hex_address(address)
    normalized_name = name.lower().strip()
    if not normalized_address and not normalized_name:
        raise ToolError("at least one of address or name is required")
    for item in items:
        if not isinstance(item, dict):
            continue
        entry_int, entry_norm = _normalize_hex_address(str(item.get("entry", "")))
        item_name = str(item.get("name", "")).lower()
        if normalized_address:
            if wanted_int is not None and entry_int is not None:
                if entry_int != wanted_int:
                    continue
            elif entry_norm != normalized_address:
                continue
        if normalized_name and normalized_name not in item_name:
            continue
        result = dict(item)
        if not include_decompile:
            result.pop("decompile", None)
        else:
            decompile = result.get("decompile")
            if isinstance(decompile, dict):
                preview = str(decompile.get("preview", ""))
                if len(preview) > max(0, max_decompile_chars):
                    decompile = dict(decompile)
                    decompile["preview"] = preview[: max(0, max_decompile_chars)] + "..."
                    result["decompile"] = decompile
        return {
            "summary_path": str(path),
            "query": {"address": address, "name": name},
            "function": result,
        }

    return {
        "summary_path": str(path),
        "query": {"address": address, "name": name},
        "function": None,
        "error": "function not found",
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_functions(summary_path: str = "", query: str = "", address: str = "", limit: int = 50) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按函数名、signature 或地址过滤 functions。"""
    path, data = load_summary(summary_path)
    items = data.get("functions", [])
    if not isinstance(items, list):
        items = []

    normalized_address = address.lower().replace("0x", "").strip()
    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        entry = str(item.get("entry", "")).lower().replace("0x", "")
        if normalized_address and normalized_address not in entry:
            continue
        if not match_any(item, query, ["name", "entry", "signature", "calling_convention"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "address": address,
        "matches": matches[: max(0, limit)],
        "matches_total": len(matches),
        "exported_functions": len(items),
        "functions_total": data.get("functions_total", 0),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_imports(
    summary_path: str = "",
    query: str = "",
    library: str = "",
    min_refs: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按 API 名、namespace/library、引用数过滤 imports。"""
    path, data = load_summary(summary_path)
    items = data.get("imports", [])
    if not isinstance(items, list):
        items = []

    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if library and not contains(item.get("namespace"), library):
            continue
        if int(item.get("reference_count", 0) or 0) < max(0, min_refs):
            continue
        if not match_any(item, query, ["name", "namespace", "address"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "library": library,
        "min_refs": min_refs,
        "matches": matches[: max(0, limit)],
        "matches_total": len(matches),
        "exported_imports": len(items),
        "imports_total": data.get("imports_total", 0),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_strings(
    summary_path: str = "",
    query: str = "",
    min_length: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按字符串内容、地址、最小长度过滤 strings。"""
    path, data = load_summary(summary_path)
    items = data.get("strings", [])
    if not isinstance(items, list):
        items = []

    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if int(item.get("length", 0) or 0) < max(0, min_length):
            continue
        if not match_any(item, query, ["value", "address"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "min_length": min_length,
        "matches": matches[: max(0, limit)],
        "matches_total": len(matches),
        "exported_strings": len(items),
        "strings_total": data.get("strings_total", 0),
    }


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
    body_size = int(item.get("body_size", 0) or 0)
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

    import_text = _ref_text(import_refs, ["name", "namespace"]).lower()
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


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_call_focus(
    summary_path: str = "",
    query: str = "",
    behavior: str = "",
    min_body_size: int = 32,
    limit: int = 12,
) -> dict[str, Any]:
    """基于 Ghidra xrefs/calls/decompile/imports/strings 给出函数阅读优先级；兼容 legacy summary。"""
    path, data = load_summary(summary_path)
    functions = data.get("functions", [])
    imports = data.get("imports", [])
    strings = data.get("strings", [])
    if not isinstance(functions, list):
        functions = []
    if not isinstance(imports, list):
        imports = []
    if not isinstance(strings, list):
        strings = []

    query_terms = _parse_terms(query)
    behavior_markers, behavior_hints = _behavior_terms(behavior)
    all_terms = query_terms + behavior_markers + behavior_hints

    matched_imports: list[dict[str, Any]] = []
    for item in imports:
        if not isinstance(item, dict):
            continue
        text = " ".join(
            [
                str(item.get("name", "")),
                str(item.get("namespace", "")),
                str(item.get("address", "")),
            ]
        ).lower()
        if not all_terms or any(term.lower() in text for term in all_terms):
            matched_imports.append(item)
    matched_imports.sort(key=lambda item: int(item.get("reference_count", 0) or 0), reverse=True)

    matched_strings: list[dict[str, Any]] = []
    for item in strings:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value", "")).strip()
        if not value:
            continue
        lowered = value.lower()
        if not all_terms or any(term.lower() in lowered for term in all_terms):
            matched_strings.append(item)
    matched_strings.sort(key=lambda item: (int(item.get("length", 0) or 0), str(item.get("value", "")).lower()), reverse=True)

    ranked_functions: list[dict[str, Any]] = []
    for item in functions:
        if not isinstance(item, dict):
            continue
        body_size = int(item.get("body_size", 0) or 0)
        if body_size < max(0, min_body_size):
            continue
        score, reasons = _score_function(item, all_terms)
        if score <= 0 and all_terms:
            continue
        ranked_functions.append(
            {
                "name": item.get("name", ""),
                "entry": item.get("entry", ""),
                "body_size": body_size,
                "parameter_count": item.get("parameter_count", 0),
                "calling_convention": item.get("calling_convention", ""),
                "signature": item.get("signature", ""),
                "caller_count": len(_as_list(item.get("callers"))),
                "callee_count": len(_as_list(item.get("callees"))),
                "import_ref_count": len(_as_list(item.get("import_refs"))),
                "string_ref_count": len(_as_list(item.get("string_refs"))),
                "import_refs": _as_list(item.get("import_refs"))[:8],
                "string_refs": _as_list(item.get("string_refs"))[:8],
                "decompile_status": (item.get("decompile") or {}).get("status", "") if isinstance(item.get("decompile"), dict) else "",
                "score": score,
                "reasons": reasons,
            }
        )
    ranked_functions.sort(key=lambda item: (item["score"], item["body_size"]), reverse=True)

    return {
        "summary_path": str(path),
        "query": query,
        "behavior": behavior,
        "matched_imports": matched_imports[: max(0, limit)],
        "matched_imports_total": len(matched_imports),
        "matched_strings": matched_strings[: max(0, limit)],
        "matched_strings_total": len(matched_strings),
        "suggested_functions": ranked_functions[: max(0, limit)],
        "suggested_functions_total": len(ranked_functions),
        "evidence_mode": "semantic_xrefs" if any(isinstance(item, dict) and ("import_refs" in item or "string_refs" in item or "callees" in item) for item in functions) else "legacy_heuristic",
    }
