"""Native WebAssembly (.wasm) inspection via WABT (`wasm-objdump` / `wasm2wat`).

Returns a structured `missing_engine` envelope when WABT is not installed.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import safe_is_file

from ..contracts.envelope import Coverage, component_failure, fail, ok
from ..errors import ToolError, envelope_kind_for_error
from ..paths import resolve_file
from ..registry import _tool
from ..runner import run_component


def _resolve_executable(raw: str) -> str | None:
    candidate = raw.strip()
    if not candidate:
        return None
    expanded = Path(candidate).expanduser()
    if expanded.is_absolute() or "/" in candidate or "\\" in candidate:
        if safe_is_file(expanded):
            return str(expanded)
        found = shutil.which(str(expanded))
        return found if found and safe_is_file(Path(found)) else None
    found = shutil.which(candidate)
    return found if found and safe_is_file(Path(found)) else None


def _find(env_name: str, names: list[str]) -> str | None:
    explicit = os.environ.get(env_name, "").strip()
    if explicit:
        return _resolve_executable(explicit)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


@_tool()
def wasm_info(path: str, wat_bytes: int = 8192) -> dict[str, Any]:
    """调用 WABT（wasm-objdump / wasm2wat）解析 WebAssembly 模块节区、导入导出与 WAT 文本预览。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("wasm_info", kind=envelope_kind_for_error(exc), message=str(exc))

    objdump = _find("WASM_OBJDUMP", ["wasm-objdump", "wasm-objdump.exe"])
    wat = _find("WASM2WAT", ["wasm2wat", "wasm2wat.exe"])
    missing_overrides = [
        f"{env_name}={os.environ[env_name].strip()!r}"
        for env_name, resolved in (("WASM_OBJDUMP", objdump), ("WASM2WAT", wat))
        if not resolved and os.environ.get(env_name, "").strip()
    ]
    if missing_overrides:
        return fail(
            "wasm_info",
            kind="missing_engine",
            message=f"Configured WABT executable override not found: {', '.join(missing_overrides)}",
            remedy="Set WASM_OBJDUMP / WASM2WAT to existing executable paths, or unset them to use PATH.",
            retryable=False,
            target={"path": str(target), "format": "wasm"},
        )
    if not objdump and not wat:
        return fail(
            "wasm_info",
            kind="missing_engine",
            message="No WABT tool was found (wasm-objdump / wasm2wat).",
            remedy="Install WABT and put it on PATH, or set WASM_OBJDUMP / WASM2WAT to absolute paths.",
            retryable=False,
        )

    findings: dict[str, Any] = {"path": str(target)}
    components: list[str] = []
    if objdump:
        components.append("objdump")
        out, failure = run_component([objdump, "-x", str(target)], timeout=120)
        findings["objdump"] = failure or {"exit": 0, "output": out[:200_000]}
    if wat:
        components.append("wat")
        out, failure = run_component([wat, "--enable-all", str(target)], timeout=120)
        limit = max(0, wat_bytes)
        findings["wat"] = failure or {"exit": 0, "preview": out[:limit], "truncated": len(out) > limit}

    descriptor = {"path": str(target), "format": "wasm"}
    failure = component_failure("wasm_info", descriptor, findings, components)
    if failure:
        return failure

    return ok(
        "wasm_info",
        target=descriptor,
        findings=findings,
        coverage=Coverage(scope="module", complete=True),
        metadata={"wabt": {"objdump": objdump, "wasm2wat": wat}},
    )
