"""
REA-inspired tools for ReverseLab MCP:
1. inspect_go_binary: direct static triage of Go binaries.
2. analyze_electron_app: static inspection of ASAR archives and Electron application trees.
3. inspect_analysis_view: view pagination and facet slicing for large analysis evidence.
4. list_evidence_records: list recent session evidence entries.
"""

from __future__ import annotations

import functools
import importlib.util
import sys
from pathlib import Path
from typing import Any

from ..config import REVERSE_ROOT
from ..evidence_ledger import inspect_analysis_view as inspect_analysis_view_impl, list_evidence, record_evidence
from ..paths import ensure_child_path, ensure_under, resolve_file, resolve_target
from ..registry import _tool


@functools.lru_cache(maxsize=16)
def _get_script_module(rel_path: str, module_name: str) -> Any:
    full_path = ensure_child_path(REVERSE_ROOT, *rel_path.split("/"), label="script_module")
    spec = importlib.util.spec_from_file_location(module_name, full_path)
    if not spec or not spec.loader:
        raise RuntimeError(f"Failed to load script module from: {full_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


@_tool(audit=True)
def inspect_go_binary(path: str, max_user_funcs: int = 100) -> dict[str, Any]:
    """纯静态分析 Go 二进制，提取版本、module 依赖与 pclntab 函数符号。"""
    resolved = resolve_file(path)
    mod = _get_script_module("scripts/general/go_inspect.py", "go_inspect")
    res_full = mod.inspect_go_binary(str(resolved), max_user_funcs=None)

    if res_full.get("is_go"):
        ev_id = record_evidence(
            target=resolved.name,
            operation="inspect_go_binary",
            data=res_full,
            metadata={"format": res_full.get("format"), "arch": res_full.get("architecture")},
        )
        res = dict(res_full)
        if max_user_funcs >= 0:
            res["user_functions"] = res["user_functions"][:max_user_funcs]
        res["evidence_id"] = ev_id
        res["view_hint"] = f"Use inspect_analysis_view(source_ref='{ev_id}', facet='user_functions') to paginate all symbols."
        return res

    return res_full


@_tool(audit=True)
def analyze_electron_app(path: str, extract_to: str = "") -> dict[str, Any]:
    """静态分析 Electron ASAR 包或解包应用目录，提取配置、安全项与 IPC 映射。"""
    resolved = resolve_target(path)
    mod = _get_script_module("scripts/electron/inspect_electron.py", "inspect_electron")
    extract_dest = str(ensure_under(Path(extract_to), [REVERSE_ROOT / "exports"], "extract_to")) if extract_to else None
    res = mod.inspect_electron_app(str(resolved), extract_to=extract_dest)

    if res.get("is_electron"):
        ev_id = record_evidence(
            target=resolved.name,
            operation="analyze_electron_app",
            data=res,
            metadata={"target_type": res.get("target_type")},
        )
        res["evidence_id"] = ev_id
        res["view_hint"] = f"Use inspect_analysis_view(source_ref='{ev_id}', facet='ipc_channels') to paginate IPC mechanisms."

    return res


@_tool()
def inspect_analysis_view(
    source_ref: str,
    facet: str = "summary",
    offset: int = 0,
    limit: int = 50,
    filter_query: str = "",
) -> dict[str, Any]:
    """对分析结果或 Ghidra summary 进行分面切片与按需分页读取，防止上下文超限。"""
    return inspect_analysis_view_impl(
        source_ref=source_ref,
        facet=facet,
        offset=offset,
        limit=limit,
        filter_query=filter_query,
    )


@_tool()
def list_evidence_records(limit: int = 30) -> dict[str, Any]:
    """列出当前工作区会话保留的分析证据记录清单。"""
    items = list_evidence(limit=limit)
    return {"total_records": len(items), "records": items}
