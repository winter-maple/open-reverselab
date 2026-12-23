from __future__ import annotations

import csv
import re
import shutil
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reverselab_core.winlinks import safe_exists

from .. import config as _config
from ..config import (
    DIE_ROOT,
    IS_WINDOWS,
    PROCMON_EXPORTS_DIR,
    PROCMON_ROOT,
    find_rizin_exe,
)
from ..errors import ToolError
from ..paths import anchor_path, check_tool, ensure_under, resolve_existing_under, resolve_file
from ..runner import _decode_pipe, launch, reject_cmd_metachars, run, spawn
from ..registry import _tool


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    path: Path
    category: str
    kind: str
    launchable: bool
    supports_target: bool = False
    version_args: tuple[str, ...] = ()
    notes: str = ""
    platforms: tuple[str, ...] = ("all",)


def _platform_name() -> str:
    if IS_WINDOWS:
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def _tool_path(name: str) -> Path:
    exe_name = f"{name}.exe" if IS_WINDOWS else name
    cutter_root = _config.get_cutter_root()
    if name.startswith("rz-"):
        try:
            return find_rizin_exe([exe_name, name] if IS_WINDOWS else [name], name)
        except FileNotFoundError:
            return cutter_root / exe_name
    cutter_candidate = cutter_root / exe_name
    if safe_exists(cutter_candidate):
        return cutter_candidate
    return Path(shutil.which(name) or cutter_candidate)


def _ghidra_gui_path() -> Path:
    return _config.get_ghidra_root() / ("ghidraRun.bat" if IS_WINDOWS else "ghidraRun")


def _supported_on_current_platform(spec: ToolSpec) -> bool:
    platforms = {item.lower() for item in spec.platforms}
    return "all" in platforms or _platform_name() in platforms


def _check_supported(spec: ToolSpec) -> None:
    if not _supported_on_current_platform(spec):
        raise ToolError(
            f"{spec.tool_id} is supported on {', '.join(spec.platforms)}, "
            f"not on {_platform_name()}. Use the Windows release for this toolchain."
        )


_TOOLBOX_CACHE: dict[str, ToolSpec] | None = None


def _build_toolbox() -> dict[str, ToolSpec]:
    x64dbg_root = _config.get_x64dbg_root()
    return {
        "cutter": ToolSpec("cutter", _tool_path("cutter"), "disassembler", "gui", True, True, notes="Cutter GUI，可直接打开样本。"),
        "rizin": ToolSpec("rizin", _config.get_rizin_exe(), "disassembler", "cli", False, True, ("-v",), "Rizin interactive CLI；当前只做版本探测。"),
        "rz_asm": ToolSpec("rz_asm", _config.get_rz_asm_exe(), "rizin", "cli", False, False, ("-v",), "Assembler/disassembler helper。"),
        "rz_ax": ToolSpec("rz_ax", _tool_path("rz-ax"), "rizin", "cli", False, False, ("-v",), "数字、base、地址换算 helper。"),
        "rz_bin": ToolSpec("rz_bin", _config.get_rz_bin_exe(), "rizin", "cli", False, True, ("-v",), "PE/ELF/Mach-O 结构解析；已有专用 triage wrapper。"),
        "rz_diff": ToolSpec("rz_diff", _tool_path("rz-diff"), "rizin", "cli", False, True, ("-v",), "二进制 diff helper，后续可封装 patch diff。"),
        "rz_find": ToolSpec("rz_find", _tool_path("rz-find"), "rizin", "cli", False, True, ("-v",), "二进制搜索 helper。"),
        "rz_hash": ToolSpec("rz_hash", _config.get_rz_hash_exe(), "rizin", "cli", False, True, ("-v",), "Rizin hash helper。"),
        "rz_run": ToolSpec("rz_run", _tool_path("rz-run"), "rizin", "cli", False, False, ("-v",), "运行配置 helper；默认不用于启动样本。"),
        "rz_sign": ToolSpec("rz_sign", _tool_path("rz-sign"), "rizin", "cli", False, False, ("-v",), "signature helper。"),
        "die_gui": ToolSpec("die_gui", DIE_ROOT / ("die.exe" if IS_WINDOWS else "die"), "triage", "gui", True, True, notes="Detect It Easy GUI。"),
        "die_cli": ToolSpec("die_cli", _config.get_diec_exe(), "triage", "cli", False, True, ("-v",), "Detect It Easy CLI；已有 die_scan wrapper。"),
        "diel": ToolSpec("diel", DIE_ROOT / ("diel.exe" if IS_WINDOWS else "diel"), "triage", "gui", True, True, notes="DiE Lite GUI。"),
        "ghidra_gui": ToolSpec("ghidra_gui", _ghidra_gui_path(), "decompiler", "gui", True, False, notes="Ghidra GUI。"),
        "ghidra_headless": ToolSpec("ghidra_headless", _config.get_ghidra_headless(), "decompiler", "cli", False, True, notes="已有 ghidra_headless_analyze wrapper。"),
        "pe_bear": ToolSpec("pe_bear", _config.get_pe_bear_exe(), "pe", "gui", True, True, notes="PE-bear GUI。", platforms=("windows",)),
        "procmon": ToolSpec("procmon", PROCMON_ROOT / "Procmon.exe", "dynamic", "gui", True, False, notes="Process Monitor GUI。", platforms=("windows",)),
        "procmon64": ToolSpec("procmon64", PROCMON_ROOT / "Procmon64.exe", "dynamic", "gui", True, False, notes="Process Monitor x64；支持 capture start/stop。", platforms=("windows",)),
        "procmon64a": ToolSpec("procmon64a", PROCMON_ROOT / "Procmon64a.exe", "dynamic", "gui", True, False, notes="Process Monitor ARM64。", platforms=("windows",)),
        "x32dbg": ToolSpec("x32dbg", x64dbg_root / "x32" / "x32dbg.exe", "debugger", "gui", True, True, notes="x32dbg GUI。", platforms=("windows",)),
        "x64dbg": ToolSpec("x64dbg", x64dbg_root / "x64" / "x64dbg.exe", "debugger", "gui", True, True, notes="x64dbg GUI。", platforms=("windows",)),
        "x96dbg": ToolSpec("x96dbg", x64dbg_root / "x96dbg.exe", "debugger", "gui", True, True, notes="x96dbg launcher。", platforms=("windows",)),
        "x32dbg_unsigned": ToolSpec("x32dbg_unsigned", x64dbg_root / "x32" / "x32dbg-unsigned.exe", "debugger", "gui", True, True, notes="x32dbg unsigned build。", platforms=("windows",)),
        "x64dbg_unsigned": ToolSpec("x64dbg_unsigned", x64dbg_root / "x64" / "x64dbg-unsigned.exe", "debugger", "gui", True, True, notes="x64dbg unsigned build。", platforms=("windows",)),
    }


def _get_toolbox() -> dict[str, ToolSpec]:
    global _TOOLBOX_CACHE
    if "TOOLBOX" in globals():
        return globals()["TOOLBOX"]
    if _TOOLBOX_CACHE is None:
        _TOOLBOX_CACHE = _build_toolbox()
    return _TOOLBOX_CACHE


def reset_toolbox_cache() -> None:
    global _TOOLBOX_CACHE
    _TOOLBOX_CACHE = None
    globals().pop("TOOLBOX", None)


def __getattr__(name: str) -> Any:
    if name == "TOOLBOX":
        return _get_toolbox()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if TYPE_CHECKING:
    TOOLBOX: dict[str, ToolSpec]


_PROCMON_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "/backingfile",
        "/saveas",
        "/saveas1",
        "/saveas2",
        "/openlog",
        "/loadconfig",
        "/saveapplyfilter",
        "/terminate",
    }
)

_X64DBG_TOOL_IDS: frozenset[str] = frozenset(
    {"x32dbg", "x64dbg", "x96dbg", "x32dbg_unsigned", "x64dbg_unsigned"}
)

_X64DBG_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "-a",
        "--attach",
        "-p",
        "--pid",
        "-e",
        "--event",
        "-s",
        "--script",
        "-c",
        "--cmd",
        "--command",
        "--eval",
        "-plugin",
        "--plugin",
        "-ini",
        "--ini",
        "-run",
        "--run",
    }
)

_GHIDRA_GUI_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "-javaagent",
        "-agentlib",
        "-agentpath",
        "-xbootclasspath",
        "-xx:onerror",
        "-xx:onoutofmemoryerror",
        "-cp",
        "-classpath",
        "--class-path",
        "-jar",
        "-vmargs",
        "-prescript",
        "-postscript",
        "-scriptpath",
        "-import",
        "-process",
        "-deleteproject",
        "-overwrite",
        "--script",
        "--eval",
    }
)

_FORBIDDEN_LAUNCH_FLAGS: dict[str, frozenset[str]] = {
    "cutter": frozenset({"-i", "-c", "-e", "-s", "--script", "--python", "--eval", "--command", "--cmd"}),
    "procmon": _PROCMON_FORBIDDEN_FLAGS,
    "procmon64": _PROCMON_FORBIDDEN_FLAGS,
    "procmon64a": _PROCMON_FORBIDDEN_FLAGS,
    "ghidra_gui": _GHIDRA_GUI_FORBIDDEN_FLAGS,
    "x32dbg": _X64DBG_FORBIDDEN_FLAGS,
    "x64dbg": _X64DBG_FORBIDDEN_FLAGS,
    "x96dbg": _X64DBG_FORBIDDEN_FLAGS,
    "x32dbg_unsigned": _X64DBG_FORBIDDEN_FLAGS,
    "x64dbg_unsigned": _X64DBG_FORBIDDEN_FLAGS,
}

_FORBIDDEN_SHORT_OPTION_LETTERS: dict[str, frozenset[str]] = {
    "cutter": frozenset({"i", "c", "e", "s"}),
    "x32dbg": frozenset({"a", "p", "e", "s", "c"}),
    "x64dbg": frozenset({"a", "p", "e", "s", "c"}),
    "x96dbg": frozenset({"a", "p", "e", "s", "c"}),
    "x32dbg_unsigned": frozenset({"a", "p", "e", "s", "c"}),
    "x64dbg_unsigned": frozenset({"a", "p", "e", "s", "c"}),
}


_SAFE_OPTION_VALUE_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
_CUTTER_COMPACT_INT_OPT_RE = re.compile(r"^(?:-A[0-3]|-B(?:0[xX][0-9A-Fa-f]+|[0-9]+)|-b(?:16|32|64))$")

_ALLOWED_NO_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "cutter": frozenset({"-h", "--help", "-v", "--version", "-w", "-n", "-d", "--no-plugins", "--no-python"}),
    "die_gui": frozenset({"-h", "--help", "-v", "--version"}),
    "diel": frozenset({"-h", "--help", "-v", "--version"}),
    "pe_bear": frozenset({"-h", "--help", "-v", "--version"}),
    "ghidra_gui": frozenset({"-h", "--help", "-v", "--version"}),
    "procmon": frozenset({"/accepteula", "/quiet", "/minimized", "/noconnect", "/nofilter", "/pagingfile", "/help", "/?"}),
    "procmon64": frozenset({"/accepteula", "/quiet", "/minimized", "/noconnect", "/nofilter", "/pagingfile", "/help", "/?"}),
    "procmon64a": frozenset({"/accepteula", "/quiet", "/minimized", "/noconnect", "/nofilter", "/pagingfile", "/help", "/?"}),
    "x32dbg": frozenset({"-h", "--help", "-v", "--version"}),
    "x64dbg": frozenset({"-h", "--help", "-v", "--version"}),
    "x96dbg": frozenset({"-h", "--help", "-v", "--version"}),
    "x32dbg_unsigned": frozenset({"-h", "--help", "-v", "--version"}),
    "x64dbg_unsigned": frozenset({"-h", "--help", "-v", "--version"}),
}

_ALLOWED_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "cutter": frozenset({"-a", "-b", "-f"}),
    "procmon": frozenset({"/runtime"}),
    "procmon64": frozenset({"/runtime"}),
    "procmon64a": frozenset({"/runtime"}),
    "x32dbg": frozenset({"-t", "--title"}),
    "x64dbg": frozenset({"-t", "--title"}),
    "x96dbg": frozenset({"-t", "--title"}),
    "x32dbg_unsigned": frozenset({"-t", "--title"}),
    "x64dbg_unsigned": frozenset({"-t", "--title"}),
}


def _validate_safe_option_value(spec: ToolSpec, flag: str, value: str) -> None:
    cleaned = value.strip()
    if (
        not cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ":" in cleaned
        or not _SAFE_OPTION_VALUE_RE.fullmatch(cleaned)
    ):
        raise ToolError(
            f"refusing forbidden extra_args flag value {value!r} for {flag!r} on {spec.tool_id}; "
            "pass file targets via target_path instead"
        )


def _validate_launch_extra_args(spec: ToolSpec, extra_list: list[str]) -> None:
    if not extra_list:
        return
    if spec.path.suffix.lower() in {".bat", ".cmd"}:
        rejection = reject_cmd_metachars(extra_list)
        if rejection:
            raise ToolError(f"refusing to launch {spec.tool_id} with unsafe extra_args: {rejection}")

    blocked = _FORBIDDEN_LAUNCH_FLAGS.get(spec.tool_id)
    blocked_short = _FORBIDDEN_SHORT_OPTION_LETTERS.get(spec.tool_id)
    is_procmon = spec.tool_id.startswith("procmon")
    is_ghidra_gui = spec.tool_id == "ghidra_gui"
    is_xdbg = spec.tool_id in _X64DBG_TOOL_IDS
    is_cutter = spec.tool_id == "cutter"

    # First pass: preserve explicit security diagnostics for known dangerous flags.
    for arg in extra_list:
        stripped = arg.strip()
        if not stripped:
            continue

        if is_procmon:
            token = stripped.split("=", 1)[0].split(":", 1)[0].strip().lower()
            if token.startswith("-"):
                token = "/" + token.lstrip("-")
            if blocked and token in blocked:
                raise ToolError(
                    f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}; "
                    "use dedicated MCP tools (e.g. procmon_start_capture / procmon_export_csv) instead"
                )
            continue

        if is_ghidra_gui:
            token_eq = stripped.split("=", 1)[0].strip().lower()
            token_colon = token_eq.split(":", 1)[0].strip().lower()
            candidates = {token_eq, token_colon}
            if not token_colon.startswith("/"):
                candidates.add(token_colon.split("/", 1)[0])
            if stripped.startswith("@") or (blocked and bool(candidates & blocked)):
                raise ToolError(
                    f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}; "
                    "use ghidra_headless_analyze for scripted analysis instead"
                )
            continue

        norm_stripped = ("-" + stripped[1:]) if (is_xdbg and stripped.startswith("/")) else stripped
        token = norm_stripped.split("=", 1)[0].split(":", 1)[0].strip().lower()
        if blocked and token in blocked:
            raise ToolError(
                f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}; "
                "use dedicated MCP tools instead of passing script/command execution flags"
            )
        if (
            blocked_short
            and norm_stripped.startswith("-")
            and not norm_stripped.startswith("--")
            and len(norm_stripped) >= 2
        ):
            short_part = norm_stripped[1:]
            cluster = short_part.split("=", 1)[0].split(":", 1)[0]
            if short_part[0].lower() in blocked_short or any(ch.lower() in blocked_short for ch in cluster):
                raise ToolError(
                    f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}; "
                    "use dedicated MCP tools instead of passing script/command execution flags"
                )

    # Second pass: strict per-tool allowlist (forbids positional/path arguments and unknown flags).
    allowed_no_val = _ALLOWED_NO_VALUE_FLAGS.get(spec.tool_id, frozenset())
    allowed_val = _ALLOWED_VALUE_FLAGS.get(spec.tool_id, frozenset())
    idx = 0
    while idx < len(extra_list):
        arg = extra_list[idx]
        stripped = arg.strip()
        if not stripped:
            idx += 1
            continue

        if is_procmon:
            norm = ("/" + stripped.lstrip("-")) if stripped.startswith("-") else stripped
            if not norm.startswith("/"):
                raise ToolError(
                    f"refusing forbidden extra_args positional argument {arg!r} for {spec.tool_id}; "
                    "positional/path arguments are not permitted in extra_args"
                )
            if "=" in norm or ":" in norm:
                sep = "=" if "=" in norm else ":"
                flag_part, val_part = norm.split(sep, 1)
                flag_low = flag_part.strip().lower()
                if flag_low in allowed_val:
                    _validate_safe_option_value(spec, flag_part, val_part)
                    idx += 1
                    continue
                raise ToolError(
                    f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}"
                )
            flag_low = norm.lower()
            if flag_low in allowed_no_val:
                idx += 1
                continue
            if flag_low in allowed_val:
                if idx + 1 >= len(extra_list):
                    raise ToolError(f"extra_args flag {arg!r} requires a value for {spec.tool_id}")
                _validate_safe_option_value(spec, arg, extra_list[idx + 1])
                idx += 2
                continue
            raise ToolError(
                f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}"
            )

        norm = ("-" + stripped[1:]) if (is_xdbg and stripped.startswith("/")) else stripped
        if not norm.startswith("-") or norm == "--":
            raise ToolError(
                f"refusing forbidden extra_args positional argument {arg!r} for {spec.tool_id}; "
                "use target_path to open a validated workspace file"
            )

        if is_cutter and _CUTTER_COMPACT_INT_OPT_RE.fullmatch(norm):
            idx += 1
            continue

        if "=" in norm:
            flag_part, val_part = norm.split("=", 1)
            flag_low = flag_part.strip().lower()
            if flag_low in allowed_val:
                _validate_safe_option_value(spec, flag_part, val_part)
                idx += 1
                continue
            raise ToolError(f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}")

        flag_low = norm.lower()
        if flag_low in allowed_no_val:
            idx += 1
            continue
        if flag_low in allowed_val:
            if idx + 1 >= len(extra_list):
                raise ToolError(f"extra_args flag {arg!r} requires a value for {spec.tool_id}")
            _validate_safe_option_value(spec, arg, extra_list[idx + 1])
            idx += 2
            continue
        raise ToolError(
            f"refusing forbidden extra_args flag {arg!r} for {spec.tool_id}; "
            "only allowlisted non-path UI/inspection flags are permitted"
        )


def _split_extra_args(extra_args: str) -> list[str]:
    if not extra_args.strip():
        return []
    return [arg.strip("\"'") for arg in shlex.split(extra_args, posix=False)]


def _spec(tool_id: str) -> ToolSpec:
    tb = _get_toolbox()
    normalized = tool_id.strip().lower()
    if normalized not in tb:
        known = ", ".join(sorted(tb))
        raise ToolError(f"unknown tool_id: {tool_id}; known tool ids: {known}")
    return tb[normalized]


@_tool()
def toolbox_list() -> dict[str, Any]:
    """列出 ReverseLab allowlist 工具箱：DiE、Rizin/Cutter、Ghidra、PE-bear、Procmon、x64dbg。"""
    tools: list[dict[str, Any]] = []
    for spec in sorted(_get_toolbox().values(), key=lambda item: (item.category, item.tool_id)):
        tools.append(
            {
                "tool_id": spec.tool_id,
                "path": str(spec.path),
                "exists": safe_exists(spec.path),
                "supported": _supported_on_current_platform(spec),
                "platforms": list(spec.platforms),
                "category": spec.category,
                "kind": spec.kind,
                "launchable": spec.launchable,
                "supports_target": spec.supports_target,
                "has_version_probe": bool(spec.version_args),
                "notes": spec.notes,
            }
        )
    return {
        "tool_count": len(tools),
        "available_count": sum(1 for item in tools if item["exists"]),
        "tools": tools,
    }


@_tool()
def toolbox_version(tool_id: str, timeout: int = 30) -> dict[str, Any]:
    """对 allowlist 中支持安全版本探测的 CLI 工具执行版本查询。"""
    spec = _spec(tool_id)
    _check_supported(spec)
    check_tool(spec.path, spec.tool_id)
    if not spec.version_args:
        raise ToolError(f"tool has no safe version probe: {spec.tool_id}")
    code, stdout, stderr = run([str(spec.path), *spec.version_args], timeout=max(1, timeout))
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "args": list(spec.version_args),
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
    }


@_tool()
def toolbox_launch(tool_id: str, target_path: str = "", extra_args: str = "", visible: bool = True) -> dict[str, Any]:
    """启动 allowlist 中的 GUI/交互工具，可选打开目标文件；不提供任意 shell。

在**当前用户的桌面会话**里拉起外部程序（x64dbg / PE-bear / Ghidra / Cutter / Procmon 等），
可选把 target_path 作为参数传给它。visible=False 可无窗口启动。工具必须在 allowlist 里 ——
不接受任意命令，这是刻意的（对比 run_ctf_tool 的 args 透传）。
启动的进程不受本 MCP 管理，不会在会话结束时自动关闭。"""
    spec = _spec(tool_id)
    _check_supported(spec)
    check_tool(spec.path, spec.tool_id)
    if not spec.launchable:
        raise ToolError(f"tool is not configured for interactive launch: {spec.tool_id}")

    extra_list = _split_extra_args(extra_args)
    _validate_launch_extra_args(spec, extra_list)
    args = [str(spec.path), *extra_list]
    target = ""
    if target_path:
        if not spec.supports_target:
            raise ToolError(f"tool does not support target_path launch: {spec.tool_id}")
        target = str(resolve_file(target_path))
        args.append(target)

    pid = launch(args, visible=visible, cwd=spec.path.parent)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "target_path": target,
        "args": args,
        "pid": pid,
        "visible": visible,
    }


def _procmon_output_path(pml_path: str) -> Path:
    PROCMON_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if pml_path:
        path = anchor_path(pml_path).resolve()
        ensure_under(path, [PROCMON_EXPORTS_DIR], "procmon backing file")
        if path.suffix.lower() != ".pml":
            raise ToolError(f"Procmon backing file must use .pml suffix: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return PROCMON_EXPORTS_DIR / f"procmon-{stamp}.pml"


def _resolve_procmon_log(path: str) -> Path:
    if not path:
        raise ToolError("procmon log path is required")
    resolved = resolve_existing_under(path, [PROCMON_EXPORTS_DIR], "procmon log path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".pml":
        raise ToolError(f"procmon log must use .pml suffix: {resolved}")
    return resolved


def _resolve_procmon_config(path: str) -> Path:
    if not path:
        raise ToolError("procmon config path is required")
    resolved = resolve_file(path)
    if resolved.suffix.lower() not in {".pmc", ".pmf"}:
        raise ToolError(f"procmon config must use .pmc or .pmf suffix: {resolved}")
    return resolved


def _default_procmon_csv_output(source_log: Path) -> Path:
    PROCMON_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return PROCMON_EXPORTS_DIR / f"{source_log.stem}-export-{stamp}.csv"


def _resolve_procmon_csv_output(output_path: str, source_log: Path) -> Path:
    if not output_path:
        return _default_procmon_csv_output(source_log)
    resolved = anchor_path(output_path).resolve()
    ensure_under(resolved, [PROCMON_EXPORTS_DIR], "procmon csv output")
    if resolved.suffix.lower() != ".csv":
        raise ToolError(f"procmon csv output must use .csv suffix: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def _procmon_processes() -> list[dict[str, str]]:
    if not IS_WINDOWS:
        return []
    code, stdout, _stderr = run(["tasklist", "/FO", "CSV", "/NH", "/FI", "IMAGENAME eq Procmon64.exe"], timeout=15)
    if code != 0 or not stdout.strip():
        return []
    rows: list[dict[str, str]] = []
    for row in csv.reader(stdout.splitlines()):
        if len(row) < 2:
            continue
        image_name = row[0].strip().strip('"')
        if image_name.lower() != "procmon64.exe":
            continue
        rows.append(
            {
                "image_name": image_name,
                "pid": row[1].strip().strip('"'),
            }
        )
    return rows


@_tool(audit=True)
def procmon_start_capture(pml_path: str = "", quiet: bool = True) -> dict[str, Any]:
    """启动 Procmon64 capture，backing file 默认写入 exports\\procmon。"""
    spec = _spec("procmon64")
    _check_supported(spec)
    check_tool(spec.path, spec.tool_id)
    output = _procmon_output_path(pml_path)
    args = [str(spec.path), "/AcceptEula", "/BackingFile", str(output)]
    if quiet:
        args.insert(2, "/Quiet")
    pid = launch(args, visible=not quiet, cwd=spec.path.parent)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "backing_file": str(output),
        "args": args,
        "pid": pid,
        "quiet": quiet,
        "note": "Procmon capture 已启动；停止时调用 procmon_stop_capture。若权限不足，Procmon 可能弹出 UAC 或启动失败。",
    }


@_tool()
def procmon_stop_capture(timeout: int = 30) -> dict[str, Any]:
    """停止 Procmon capture。"""
    spec = _spec("procmon64")
    _check_supported(spec)
    check_tool(spec.path, spec.tool_id)
    args = [str(spec.path), "/Terminate"]
    timed_out = False
    try:
        code, stdout, stderr = run(args, timeout=max(1, timeout))
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        code = None
        stdout = _decode_pipe(exc.stdout)
        stderr = _decode_pipe(exc.stderr)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "args": args,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
    }


def _terminate_export_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
            return
        except subprocess.TimeoutExpired:
            pass
        proc.kill()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


@_tool(audit=True)
def procmon_export_csv(
    pml_path: str,
    output_path: str = "",
    load_config_path: str = "",
    apply_filter: bool = False,
    terminate_when_done: bool = True,
    wait_timeout: int = 60,
) -> dict[str, Any]:
    """将 exports\\procmon 下的 PML 导出为 CSV，可选加载 Procmon 配置并应用当前过滤器。"""
    spec = _spec("procmon64")
    _check_supported(spec)
    check_tool(spec.path, spec.tool_id)

    source_log = _resolve_procmon_log(pml_path)
    output = _resolve_procmon_csv_output(output_path, source_log)
    config = str(_resolve_procmon_config(load_config_path)) if load_config_path else ""

    existing_before = _procmon_processes()
    args = [
        str(spec.path),
        "/AcceptEula",
        "/Quiet",
        "/Minimized",
        "/NoConnect",
        "/OpenLog",
        str(source_log),
    ]
    if config:
        args.extend(["/LoadConfig", config])
    args.extend(["/SaveAs", str(output)])
    if apply_filter:
        args.append("/SaveApplyFilter")

    if output.exists():
        output.unlink()

    timed_out = False
    code: int | None = None
    stdout = ""
    stderr = ""
    export_proc = spawn(args, visible=False, cwd=spec.path.parent)
    try:
        deadline = time.time() + max(1, wait_timeout)
        exported = False
        observed_size = 0
        last_size = -1
        stable_ticks = 0
        while time.time() < deadline:
            proc_rc = export_proc.poll()
            if output.exists():
                current_size = output.stat().st_size
                if proc_rc is not None and current_size > 0:
                    code = proc_rc
                    observed_size = current_size
                    exported = True
                    break
                if current_size > 0 and current_size == last_size:
                    stable_ticks += 1
                    if stable_ticks >= 3:
                        observed_size = current_size
                        exported = True
                        break
                else:
                    stable_ticks = 0
                last_size = current_size
                time.sleep(0.5)
                continue
            if proc_rc is not None:
                code = proc_rc
                break
            time.sleep(0.5)
        if code is None:
            code = export_proc.poll()
        if not exported:
            timed_out = True

        auto_terminated = False
        terminate_result: Any = None
        force_kill_result: dict[str, Any] | None = None
        existing_after = _procmon_processes()
        if terminate_when_done and not existing_before and (export_proc.poll() is None or existing_after):
            time.sleep(0.5)
            terminate_result = procmon_stop_capture(timeout=30)
            auto_terminated = bool(terminate_result and terminate_result.get("returncode") == 0)
            if export_proc.poll() is None:
                try:
                    export_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    _terminate_export_proc(export_proc)
            existing_after = _procmon_processes()
            if existing_after:
                kill_code, kill_stdout, kill_stderr = run(["taskkill", "/IM", "Procmon64.exe", "/F"], timeout=30)
                force_kill_result = {
                    "returncode": kill_code,
                    "stdout": kill_stdout,
                    "stderr": kill_stderr,
                }
                time.sleep(0.5)
                existing_after = _procmon_processes()
        if timed_out:
            _terminate_export_proc(export_proc)
            if code is None:
                code = export_proc.poll()
    except BaseException:
        _terminate_export_proc(export_proc)
        raise

    note = (
        "Procmon CSV export completed."
        if exported
        else "Procmon export command was dispatched, but CSV was not observed before timeout."
    )
    if timed_out:
        note = "Procmon export command timed out before CLI returned."
        if not exported:
            note += " No CSV was observed during the wait window."
    if not exported and not existing_before:
        note += " Procmon may still have required UI interaction or the source log may be invalid."

    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "pml_path": str(source_log),
        "output_path": str(output),
        "load_config_path": config,
        "apply_filter": apply_filter,
        "args": args,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "exported": exported,
        "output_exists": output.exists(),
        "output_size": output.stat().st_size if output.exists() else observed_size,
        "procmon_instances_before": existing_before,
        "procmon_instances_after": existing_after,
        "auto_terminated": auto_terminated,
        "terminate_when_done": terminate_when_done,
        "terminate_result": terminate_result,
        "force_kill_result": force_kill_result,
        "note": note,
    }
