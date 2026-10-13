"""
REA-inspired tools for ReverseLab MCP:
1. inspect_go_binary: direct static triage of Go binaries.
2. analyze_electron_app: static inspection of ASAR archives and Electron application trees.
3. inspect_analysis_view: view pagination and facet slicing for large analysis evidence.
4. list_evidence_records: list recent session evidence entries.
"""

from __future__ import annotations

import importlib.util
from typing import Any, Dict

from ..config import REVERSE_ROOT
from ..evidence_ledger import inspect_analysis_view as inspect_analysis_view_impl, list_evidence, record_evidence
from ..paths import ensure_child_path, resolve_file, resolve_target


def _get_script_module(rel_path: str, module_name: str) -> Any:
    full_path = ensure_child_path(REVERSE_ROOT, *rel_path.split("/"), label="script_module")
    spec = importlib.util.spec_from_file_location(module_name, full_path)
    if not spec or not spec.loader:
        raise RuntimeError(f"Failed to load script module from: {full_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def inspect_go_binary(path: str, max_user_funcs: int = 100) -> Dict[str, Any]:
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
        if max_user_funcs > 0:
            res["user_functions"] = res["user_functions"][:max_user_funcs]
        res["evidence_id"] = ev_id
        res["view_hint"] = f"Use inspect_analysis_view(source_ref='{ev_id}', facet='user_functions') to paginate all symbols."
        return res

    return res_full


def analyze_electron_app(path: str, extract_to: str = "") -> Dict[str, Any]:
    resolved = resolve_target(path)
    mod = _get_script_module("scripts/electron/inspect_electron.py", "inspect_electron")
    extract_dest = extract_to if extract_to else None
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


def inspect_analysis_view(
    source_ref: str,
    facet: str = "summary",
    offset: int = 0,
    limit: int = 50,
    filter_query: str = "",
) -> Dict[str, Any]:
    return inspect_analysis_view_impl(
        source_ref=source_ref,
        facet=facet,
        offset=offset,
        limit=limit,
        filter_query=filter_query,
    )


def list_evidence_records(limit: int = 30) -> Dict[str, Any]:
    items = list_evidence(limit=limit)
    return {"total_records": len(items), "records": items}
