"""
REA-inspired tools for ReverseLab MCP:
1. inspect_go_binary: direct static triage of Go binaries.
2. analyze_electron_app: static inspection of ASAR archives and Electron application trees.
3. inspect_analysis_view: view pagination and facet slicing for large analysis evidence.
4. list_evidence_records: list recent session evidence entries.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reverselab_core.electron_inspect import inspect_electron_app
from reverselab_core.go_inspect import inspect_go_binary as inspect_go_binary_core

from ..config import REVERSE_ROOT
from ..errors import ToolError
from ..evidence_ledger import (
    inspect_analysis_view as inspect_analysis_view_impl,
    list_evidence,
    record_evidence,
)
from ..paths import ensure_under, is_root_itself, resolve_file, resolve_target
from ..registry import _tool


@_tool(audit=True)
def inspect_go_binary(path: str, max_user_funcs: int = 100) -> dict[str, Any]:
    """纯静态分析 Go 二进制，提取版本、module 依赖与 pclntab 函数符号。"""
    resolved = resolve_file(path)
    res_full = inspect_go_binary_core(str(resolved), max_user_funcs=None)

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
    extract_dest: str | None = None
    if extract_to:
        exports_root = REVERSE_ROOT / "exports"
        resolved_extract = ensure_under(Path(extract_to), [exports_root], "extract_to")
        if is_root_itself(resolved_extract, [exports_root]):
            raise ToolError(f"refusing to extract into exports root directory itself: {resolved_extract}")
        extract_dest = str(resolved_extract)
    res = inspect_electron_app(str(resolved), extract_to=extract_dest)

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
