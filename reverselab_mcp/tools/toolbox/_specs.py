"""ToolSpec registry, lazy toolbox construction, and launch-arg validation."""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ... import config as _config
from ...config import DIE_ROOT, IS_WINDOWS, PROCMON_ROOT, find_rizin_exe
from ...errors import ToolError
from ...runner import reject_cmd_metachars


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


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
    if _pkg().safe_exists(cutter_candidate):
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
    if "TOOLBOX" in _pkg().__dict__:
        return _pkg().__dict__["TOOLBOX"]
    if _TOOLBOX_CACHE is None:
        _TOOLBOX_CACHE = _build_toolbox()
    return _TOOLBOX_CACHE


def reset_toolbox_cache() -> None:
    global _TOOLBOX_CACHE
    _TOOLBOX_CACHE = None
    _pkg().__dict__.pop("TOOLBOX", None)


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

