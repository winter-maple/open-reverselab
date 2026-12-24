"""Native WebAssembly (.wasm) inspection via WABT (`wasm-objdump` / `wasm2wat`).

Automatically falls back to zero-dependency `reverselab_core.adapters.wasm` when WABT
is absent on PATH (while still failing closed with `missing_engine` for invalid explicit
`WASM_OBJDUMP` / `WASM2WAT` overrides).
"""

from __future__ import annotations

import os
import shutil
from typing import Any

from reverselab_core.adapters.wasm import inspect_wasm

from ..contracts.envelope import Coverage, component_failure, fail, ok
from ..errors import ToolError, envelope_kind_for_error
from ..paths import resolve_executable, resolve_file
from ..registry import _tool
from ..effects import READS_WITH_IDEMPOTENT_PROCESS
from ..profiles import CTF_AND_GENERAL
from ..runner import run_component


def _find(env_name: str, names: list[str]) -> str | None:
    explicit = os.environ.get(env_name, "").strip()
    if explicit:
        return resolve_executable(explicit)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=CTF_AND_GENERAL)
def wasm_info(path: str, wat_bytes: int = 8192) -> dict[str, Any]:
    """调用 WABT（wasm-objdump / wasm2wat）解析 WebAssembly 模块节区、导入导出与 WAT 文本预览；缺 WABT 时自动回落至零依赖 WASM 解析器。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("wasm_info", kind=envelope_kind_for_error(exc), message=str(exc))
    if isinstance(wat_bytes, bool) or wat_bytes < 0:
        return fail("wasm_info", kind="invalid_argument", message="wat_bytes must be a non-negative integer")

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
            remedy="Install WABT or set WASM_OBJDUMP / WASM2WAT to existing executable paths, or unset them to use PATH.",
            retryable=False,
            target={"path": str(target), "format": "wasm"},
        )
    if not objdump and not wat:
        try:
            parsed = inspect_wasm(target)
        except (OSError, ValueError) as exc:
            return fail(
                "wasm_info",
                kind="unsupported",
                message=f"Zero-dependency WASM fallback failed: {exc}",
                target={"path": str(target), "format": "wasm"},
            )
        if not parsed.get("is_wasm"):
            return fail(
                "wasm_info",
                kind="unsupported",
                message=r"Not a valid WebAssembly binary (missing \0asm magic).",
                target={"path": str(target), "format": "wasm"},
            )
        return ok(
            "wasm_info",
            target={"path": str(target), "format": "wasm"},
            findings={
                "path": str(target),
                "fallback_used": True,
                "missing_external_tools": ["wasm-objdump", "wasm2wat"],
                "wasm_inspect": parsed,
            },
            coverage=Coverage(
                scope="binary structure (zero-dep fallback)",
                complete=False,
                reason="WABT (wasm-objdump / wasm2wat) not found; WAT disassembly omitted",
            ),
            metadata={
                "fallback": "reverselab_core.adapters.wasm",
                "missing_external_tools": ["wasm-objdump", "wasm2wat"],
            },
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
