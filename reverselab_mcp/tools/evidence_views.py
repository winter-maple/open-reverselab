"""Read-only evidence ledger and analysis-view pagination tools."""

from __future__ import annotations

from typing import Any

from ..evidence_ledger import (
    inspect_analysis_view as inspect_analysis_view_impl,
    list_evidence,
)
from ..registry import _tool
from ..effects import READ_ONLY
from ..profiles import COMMON


@_tool(effects=READ_ONLY, profiles=COMMON)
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


@_tool(effects=READ_ONLY, profiles=COMMON)
def list_evidence_records(limit: int = 30) -> dict[str, Any]:
    """列出当前工作区会话保留的分析证据记录清单。"""
    items = list_evidence(limit=limit)
    return {"total_records": len(items), "records": items}
