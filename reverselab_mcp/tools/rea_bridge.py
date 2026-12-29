"""
Desktop application static adapters for ReverseLab MCP (Go & Electron).

`inspect_analysis_view` and `list_evidence_records` live in `evidence_views.py`
and are re-exported here without `@_tool()` for backward compatibility.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reverselab_core.adapters import (
    inspect_electron_app,
    inspect_go_binary as inspect_go_binary_core,
)

from ..config import REVERSE_ROOT
from ..errors import ToolError
from ..evidence_ledger import record_evidence
from ..paths import ensure_under, is_root_itself, resolve_file, resolve_target
from ..registry import _tool
from ..effects import WRITES_ARTIFACT
from ..profiles import GENERAL_ONLY, PE_AND_GENERAL
from .evidence_views import inspect_analysis_view, list_evidence_records

__all__ = [
    "analyze_electron_app",
    "inspect_analysis_view",
    "inspect_go_binary",
    "list_evidence_records",
]


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_AND_GENERAL)
def inspect_go_binary(path: str, max_user_funcs: int = 100) -> dict[str, Any]:
    """纯静态分析 Go 二进制，提取版本、module 依赖与 pclntab 函数符号。"""
    if isinstance(max_user_funcs, bool):
        raise ToolError("max_user_funcs must be an integer")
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


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False},
    profiles=GENERAL_ONLY,
)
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
