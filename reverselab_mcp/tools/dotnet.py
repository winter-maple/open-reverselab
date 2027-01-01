"""Native .NET (PE/CLI) analysis tools.

`dotnet_metadata` is zero-dependency and delegates PE/CLI `BSJB` parsing to
`reverselab_core.adapters.pe`. `dotnet_list_types` and `dotnet_decompile_type` shell out
to `ilspycmd` when installed, returning a structured `missing_engine` envelope otherwise.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

from reverselab_core.adapters.pe import inspect_dotnet_metadata_bytes

from ..contracts.envelope import Coverage, fail, ok
from ..errors import ToolError, envelope_kind_for_error
from ..paths import resolve_executable, resolve_file
from ..registry import _tool
from ..effects import READS_WITH_IDEMPOTENT_PROCESS, READ_ONLY
from ..profiles import PE_AND_GENERAL
from ..runner import reject_cmd_metachars, run

_MAX_READ = 64 * 1024 * 1024


def _read_bounded(path: Path) -> tuple[bytes, bool]:
    size = path.stat().st_size
    with path.open("rb") as handle:
        data = handle.read(min(size, _MAX_READ))
    return data, size > _MAX_READ


def _read(path: Path) -> bytes:
    data, _truncated = _read_bounded(path)
    return data


def _ilspycmd() -> str | None:
    explicit = os.environ.get("ILSPYCMD_COMMAND", "").strip()
    if explicit:
        return resolve_executable(explicit)
    return shutil.which("ilspycmd") or shutil.which("ilspycmd.exe")


@_tool(effects=READ_ONLY, profiles=PE_AND_GENERAL)
def dotnet_metadata(path: str) -> dict[str, Any]:
    """零依赖静态识别 PE 是否为 .NET 托管程序集，并解析 CLI 头与 BSJB 元数据 CLR 版本。"""
    try:
        target = resolve_file(path)
        data, truncated = _read_bounded(target)
    except (ToolError, OSError) as exc:
        return fail("dotnet_metadata", kind=envelope_kind_for_error(exc), message=str(exc))

    try:
        parsed = inspect_dotnet_metadata_bytes(data)
    except LookupError as exc:
        return fail("dotnet_metadata", kind="unsupported", message=str(exc))
    except (ValueError, struct.error) as exc:
        return fail("dotnet_metadata", kind="invalid_argument", message=str(exc))

    scope = (
        "cli metadata & ecma-335 tables"
        if (parsed.get("ecma335") or {}).get("has_tables")
        else ("cli metadata header" if "metadata_root" in parsed else "cli header")
    )
    return ok(
        "dotnet_metadata",
        target={"path": str(target), "format": "pe"},
        findings={**parsed, "truncated_read": truncated},
        coverage=Coverage(
            scope=scope,
            complete=not truncated,
            reason=f"input file exceeded {_MAX_READ} bytes read limit; metadata may be incomplete" if truncated else "",
        ),
    )


def _run_ilspy(arguments: list[str], operation: str, target: Path) -> dict[str, Any]:
    ilspy = _ilspycmd()
    if not ilspy:
        return fail(
            operation,
            kind="missing_engine",
            message="ilspycmd was not found.",
            remedy="Install `dotnet tool install -g ilspycmd`, or set ILSPYCMD_COMMAND.",
            retryable=False,
        )
    try:
        code, out, err = run([ilspy, *arguments], timeout=300)
    except subprocess.TimeoutExpired as exc:
        return fail(
            operation,
            kind="timeout",
            message=f"ilspycmd exceeded its 300 second deadline: {exc}",
            remedy="Try a smaller assembly or retry later.",
            retryable=True,
            target={"path": str(target), "format": "dotnet"},
        )
    except ToolError as exc:
        return fail(operation, kind=envelope_kind_for_error(exc), message=str(exc), retryable=False)
    except (OSError, RuntimeError, ValueError) as exc:
        return fail(operation, kind="internal", message=f"ilspycmd failed to start: {exc}", retryable=True)
    if code != 0:
        return fail(
            operation,
            kind="unsupported",
            message=f"ilspycmd exited {code}: {(err or out).strip()[:500]}",
            remedy="Check the assembly and type name.",
        )
    return ok(
        operation,
        target={"path": str(target), "format": "dotnet"},
        findings={"output": out[:200_000], "truncated": len(out) > 200_000},
        coverage=Coverage(scope="assembly", complete=True),
        metadata={"ilspycmd": ilspy},
    )


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=PE_AND_GENERAL)
def dotnet_list_types(path: str, kind: str = "classes") -> dict[str, Any]:
    """列举 .NET 托管程序集声明的类型（classes/interfaces/structs/enums/delegates）；缺 ilspycmd 时自动回退零依赖 ECMA-335 元数据表解析。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("dotnet_list_types", kind=envelope_kind_for_error(exc), message=str(exc))
    mapping = {
        "classes": ("c", "class"),
        "interfaces": ("i", "interface"),
        "structs": ("s", "struct"),
        "enums": ("e", "enum"),
        "delegates": ("d", "delegate"),
    }
    key = (kind or "classes").strip().lower()
    if key not in mapping:
        return fail(
            "dotnet_list_types",
            kind="invalid_argument",
            message=f"kind must be one of: {', '.join(mapping)}",
        )
    ilspy_flag, ecma_kind = mapping[key]
    explicit_ilspy = os.environ.get("ILSPYCMD_COMMAND", "").strip()
    if _ilspycmd() or explicit_ilspy:
        return _run_ilspy(["-l", ilspy_flag, str(target)], "dotnet_list_types", target)

    # Zero-dependency ECMA-335 `#~` TypeDef fallback when ilspycmd is absent and no explicit override failed
    try:
        data, truncated = _read_bounded(target)
    except OSError as exc:
        return fail("dotnet_list_types", kind=envelope_kind_for_error(exc), message=str(exc))
    try:
        parsed = inspect_dotnet_metadata_bytes(data)
    except LookupError as exc:
        return fail("dotnet_list_types", kind="unsupported", message=str(exc))
    except (ValueError, struct.error) as exc:
        return fail("dotnet_list_types", kind="invalid_argument", message=str(exc))

    if not parsed.get("is_managed"):
        return fail(
            "dotnet_list_types",
            kind="unsupported",
            message=f"PE file is not a .NET managed assembly: {target.name}",
            target={"path": str(target), "format": "pe"},
        )

    ecma = parsed.get("ecma335") if isinstance(parsed, dict) else None
    if not isinstance(ecma, dict) or not ecma.get("has_tables"):
        return _run_ilspy(["-l", ilspy_flag, str(target)], "dotnet_list_types", target)

    type_defs = ecma.get("type_defs") or []
    matched = [str(td["full_name"]) for td in type_defs if isinstance(td, dict) and td.get("kind") == ecma_kind]
    output = "\n".join(matched)
    return ok(
        "dotnet_list_types",
        engine="reverselab_core.adapters.pe.dotnet",
        target={"path": str(target), "format": "dotnet"},
        findings={
            "output": output,
            "truncated": truncated,
            "kind": key,
            "types": matched,
            "count": len(matched),
            "total_type_count": int(ecma.get("type_count") or len(type_defs)),
            "assembly": ecma.get("assembly") or {},
            "fallback_used": True,
            "missing_external_tools": ["ilspycmd"],
        },
        coverage=Coverage(
            scope="ecma-335 typedef table (zero-dep fallback)",
            complete=not truncated,
            reason=(
                "ilspycmd not installed; listed types via zero-dependency ECMA-335 #~ metadata parser"
                + (" (input truncated at 64 MiB)" if truncated else "")
            ),
        ),
        metadata={"fallback_used": True, "missing_external_tools": ["ilspycmd"]},
    )


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=PE_AND_GENERAL)
def dotnet_decompile_type(path: str, type_name: str) -> dict[str, Any]:
    """调用 ilspycmd 反编译 .NET 程序集中的指定类型为 C# 源码。"""
    cleaned_type = type_name.strip()
    if not cleaned_type:
        return fail("dotnet_decompile_type", kind="invalid_argument", message="type_name is required")
    if (
        cleaned_type.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned_type)
        or reject_cmd_metachars([cleaned_type])
    ):
        return fail(
            "dotnet_decompile_type",
            kind="invalid_argument",
            message=f"invalid type_name: {type_name!r}",
        )
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("dotnet_decompile_type", kind=envelope_kind_for_error(exc), message=str(exc))
    return _run_ilspy(["-t", cleaned_type, str(target)], "dotnet_decompile_type", target)
