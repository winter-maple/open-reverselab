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
from ._ghidra_scoring import (
    BOILERPLATE_NAME_MARKERS as BOILERPLATE_NAME_MARKERS,
    HIGH_SIGNAL_IMPORT_TERMS as HIGH_SIGNAL_IMPORT_TERMS,
    HIGH_SIGNAL_STRING_TERMS as HIGH_SIGNAL_STRING_TERMS,
    _as_list as _as_list,
    _behavior_terms as _behavior_terms,
    _parse_terms as _parse_terms,
    _ref_text as _ref_text,
    _score_function as _score_function,
)
from ._procmon_presets import PRESET_FILTERS as PRESET_FILTERS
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
_MAX_SUMMARY_BYTES = 128 * 1024 * 1024


def _int_arg(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"{name} must be an integer")
    return int(value)


def _func_entry(item: dict[str, Any]) -> str:
    raw = item.get("entry") if item.get("entry") is not None else item.get("address", "")
    return str(raw)


def _func_size(item: dict[str, Any]) -> int:
    raw = item.get("body_size") if item.get("body_size") is not None else item.get("size", 0)
    return int(raw or 0)


def _import_library(item: dict[str, Any]) -> str:
    return str(item.get("namespace") or item.get("libname") or item.get("library") or "")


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
        if st.st_size > _MAX_SUMMARY_BYTES:
            raise ToolError(
                f"summary JSON exceeds max supported size ({st.st_size} > {_MAX_SUMMARY_BYTES} bytes): {path.name}"
            )
        cache_key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = None

    if cache_key is not None:
        with _SUMMARY_CACHE_LOCK:
            cached = _SUMMARY_CACHE.get(cache_key)
            if cached is not None:
                return path, copy.deepcopy(cached)

    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"invalid summary JSON in {path.name}: {exc}") from exc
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

    safe_limit = max(0, _int_arg(limit, "limit"))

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
        "summaries": items[:safe_limit],
        "summaries_total": len(items),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_overview(summary_path: str = "") -> dict[str, Any]:
    """读取 Ghidra summary 的总体信息，不返回完整 functions/imports/strings。"""
    path, data = load_summary(summary_path)
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    functions_returned = len(data.get("functions", [])) if isinstance(data.get("functions"), list) else 0
    imports_returned = data.get("imports_returned", len(data.get("imports", [])) if isinstance(data.get("imports"), list) else 0)
    strings_returned = data.get("strings_returned", len(data.get("strings", [])) if isinstance(data.get("strings"), list) else 0)

    def _resolve_total(total_key: str, count_key: str, fallback: int) -> int:
        raw = data.get(total_key)
        if raw is None or isinstance(raw, bool):
            raw = counts.get(count_key)
        if raw is None or isinstance(raw, bool):
            return fallback
        return int(raw)

    return {
        "summary_path": str(path),
        "export_schema": data.get("export_schema", "legacy"),
        "program": data.get("program", {}),
        "memory_blocks": data.get("memory_blocks", []),
        "functions_total": _resolve_total("functions_total", "functions", functions_returned),
        "functions_returned": functions_returned,
        "imports_total": _resolve_total("imports_total", "imports", imports_returned),
        "imports_returned": imports_returned,
        "strings_total": _resolve_total("strings_total", "strings", strings_returned),
        "strings_returned": strings_returned,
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
    safe_max_chars = max(0, _int_arg(max_decompile_chars, "max_decompile_chars"))
    path, data = load_summary(summary_path)
    items = data.get("functions", [])
    if not isinstance(items, list):
        items = []

    wanted_int, normalized_address = _normalize_hex_address(address)
    normalized_name = name.lower().strip()
    if not normalized_address and not normalized_name:
        raise ToolError("at least one of address or name is required")
    matched: dict[str, Any] | None = None
    fallback_match: dict[str, Any] | None = None
    for item in items:
        if not isinstance(item, dict):
            continue
        entry_int, entry_norm = _normalize_hex_address(_func_entry(item))
        item_name = str(item.get("name", "")).lower()
        if normalized_address:
            if wanted_int is not None and entry_int is not None:
                if entry_int != wanted_int:
                    continue
            elif entry_norm != normalized_address:
                continue
        if normalized_name:
            if item_name == normalized_name:
                matched = item
                break
            if normalized_name in item_name and fallback_match is None:
                fallback_match = item
            continue
        matched = item
        break

    if matched is None:
        matched = fallback_match
    if matched is not None:
        result = dict(matched)
        if not include_decompile:
            result.pop("decompile", None)
            result.pop("decompile_preview", None)
        else:
            decompile = result.get("decompile")
            if isinstance(decompile, dict):
                preview = str(decompile.get("preview", ""))
                if len(preview) > safe_max_chars:
                    decompile = dict(decompile)
                    decompile["preview"] = preview[:safe_max_chars] + "..."
                    result["decompile"] = decompile
            elif isinstance(decompile, str) and len(decompile) > safe_max_chars:
                result["decompile"] = decompile[:safe_max_chars] + "..."
            top_preview = result.get("decompile_preview")
            if isinstance(top_preview, str) and len(top_preview) > safe_max_chars:
                result["decompile_preview"] = top_preview[:safe_max_chars] + "..."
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
    safe_limit = max(0, _int_arg(limit, "limit"))
    path, data = load_summary(summary_path)
    items = data.get("functions", [])
    if not isinstance(items, list):
        items = []

    normalized_address = address.strip().lower().removeprefix("0x")
    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        entry = _func_entry(item).strip().lower().removeprefix("0x")
        if normalized_address and normalized_address not in entry:
            continue
        if not match_any(item, query, ["name", "entry", "address", "signature", "calling_convention"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "address": address,
        "matches": matches[:safe_limit],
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
    safe_min_refs = max(0, _int_arg(min_refs, "min_refs"))
    safe_limit = max(0, _int_arg(limit, "limit"))
    path, data = load_summary(summary_path)
    items = data.get("imports", [])
    if not isinstance(items, list):
        items = []

    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if library and not contains(_import_library(item), library):
            continue
        if int(item.get("reference_count", 0) or 0) < safe_min_refs:
            continue
        if not match_any(item, query, ["name", "namespace", "libname", "library", "address"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "library": library,
        "min_refs": min_refs,
        "matches": matches[:safe_limit],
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
    safe_min_length = max(0, _int_arg(min_length, "min_length"))
    safe_limit = max(0, _int_arg(limit, "limit"))
    path, data = load_summary(summary_path)
    items = data.get("strings", [])
    if not isinstance(items, list):
        items = []

    matches = []
    for item in items:
        if not isinstance(item, dict):
            continue
        str_len = int(item["length"]) if item.get("length") is not None else len(str(item.get("value", "")))
        if str_len < safe_min_length:
            continue
        if not match_any(item, query, ["value", "address"]):
            continue
        matches.append(item)

    return {
        "summary_path": str(path),
        "query": query,
        "min_length": min_length,
        "matches": matches[:safe_limit],
        "matches_total": len(matches),
        "exported_strings": len(items),
        "strings_total": data.get("strings_total", 0),
    }


@_tool(effects=READ_ONLY, profiles=SHARED_BINARY_ANALYSIS)
def ghidra_summary_call_focus(
    summary_path: str = "",
    query: str = "",
    behavior: str = "",
    min_body_size: int = 32,
    limit: int = 12,
) -> dict[str, Any]:
    """基于 Ghidra xrefs/calls/decompile/imports/strings 给出函数阅读优先级；兼容 legacy summary。"""
    safe_min_body_size = max(0, _int_arg(min_body_size, "min_body_size"))
    safe_limit = max(0, _int_arg(limit, "limit"))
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
                _import_library(item),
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
    matched_strings.sort(
        key=lambda item: (
            int(item["length"]) if item.get("length") is not None else len(str(item.get("value", ""))),
            str(item.get("value", "")).lower(),
        ),
        reverse=True,
    )

    ranked_functions: list[dict[str, Any]] = []
    for item in functions:
        if not isinstance(item, dict):
            continue
        body_size = _func_size(item)
        if body_size < safe_min_body_size:
            continue
        score, reasons = _score_function(item, all_terms)
        if score <= 0 and all_terms:
            continue
        ranked_functions.append(
            {
                "name": item.get("name", ""),
                "entry": _func_entry(item),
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
        "matched_imports": matched_imports[:safe_limit],
        "matched_imports_total": len(matched_imports),
        "matched_strings": matched_strings[:safe_limit],
        "matched_strings_total": len(matched_strings),
        "suggested_functions": ranked_functions[:safe_limit],
        "suggested_functions_total": len(ranked_functions),
        "evidence_mode": "semantic_xrefs" if any(isinstance(item, dict) and ("import_refs" in item or "string_refs" in item or "callees" in item) for item in functions) else "legacy_heuristic",
    }
