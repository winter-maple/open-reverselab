from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reverselab_core.toolchain import (
    discover_data_root,
    discover_host_python,
    discover_mumu_cli,
    find_android_platform_tools,
    find_cutter_root,
    find_diec_exe,
    find_executable_in_dir,
    find_first_glob_entry,
    find_ghidra,
    find_glob_entry,
    find_pe_bear_exe,
    find_rizin_exe as _core_find_rizin_exe,
    find_x64dbg_root,
)
from reverselab_core.winlinks import safe_exists as _safe_exists


SERVER_NAME = "reverse_lab_tools"
IS_WINDOWS = os.name == "nt"

# ── Project root discovery ──
PACKAGE_ROOT = Path(__file__).resolve().parents[1]

# 结构位：<root>/tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/config.py
# 从 PACKAGE_ROOT (= ReverseLabToolsMCP) 上溯 3 层即仓库根；wheel 安装到
# site-packages 时层级可能更短，做越界保护。
_STRUCTURAL_ROOT = PACKAGE_ROOT.parents[3] if len(PACKAGE_ROOT.parents) > 3 else PACKAGE_ROOT


def _has_repo_markers(candidate: Path) -> bool:
    return (candidate / "AGENTS.md").exists() and (candidate / ".mcp.json").exists()


def _discover_root() -> Path:
    """定位仓库根：marker 探测优先（包路径 → cwd），结构位兜底，都不成立则拒绝启动。

    安全边界依赖 REVERSE_ROOT —— samples/exports/patches 的白名单全部从它派生。
    旧实现兜底到 PACKAGE_ROOT.parents[4]，实测等于当前用户主目录，
    等于把路径白名单静默放大到整个 profile。宁可启动失败，也不放宽边界。
    """
    for parent in [PACKAGE_ROOT, *PACKAGE_ROOT.parents]:
        if _has_repo_markers(parent):
            return parent
    cwd = Path.cwd().resolve()
    for parent in [cwd, *cwd.parents]:
        if _has_repo_markers(parent):
            return parent
    if _STRUCTURAL_ROOT != PACKAGE_ROOT and (_STRUCTURAL_ROOT / ".mcp.json").exists():
        return _STRUCTURAL_ROOT
    raise RuntimeError(
        "cannot locate the ReverseLab workspace root: no ancestor of "
        f"{PACKAGE_ROOT} or {cwd} contains both AGENTS.md and .mcp.json, and the "
        f"structural fallback {_STRUCTURAL_ROOT} has no .mcp.json. "
        "Refusing to start with an unbounded file whitelist — set the "
        "REVERSELAB_ROOT environment variable (or pass --root) to the workspace root instead."
    )


_env_root = os.environ.get("REVERSELAB_ROOT")
REVERSE_ROOT = Path(_env_root).resolve() if _env_root else _discover_root()


# ── Linked worktree awareness ──
# 主检出的 .git 是目录；linked worktree 的 .git 是指向 <主仓库>/.git/worktrees/<name> 的文本文件。
# worktree 只检出 tracked 文件，tools/ 下的 2 GB 二进制与 samples/、exports/、cases/、work/、.env
# 全部缺失，而白名单全部从 REVERSE_ROOT 派生 —— 不提示，调用方只会看到 not found，
# 并把「worktree 里没有样本」误读成「样本不存在」。
def _is_linked_worktree(root: Path) -> bool:
    return (root / ".git").is_file()


IS_LINKED_WORKTREE = _is_linked_worktree(REVERSE_ROOT)
REVERSE_ROOT_OVERRIDDEN = _env_root is not None


def linked_worktree_notice(root: Path = REVERSE_ROOT, overridden: bool = REVERSE_ROOT_OVERRIDDEN) -> str:
    """linked worktree 且根目录未被显式覆盖时返回提示，否则返回空串。"""
    if overridden or not _is_linked_worktree(root):
        return ""
    return (
        f"REVERSE_ROOT={root} is a linked git worktree: gitignored lab assets "
        "(tools/common, tools/windows, tools/android binaries, samples/, exports/, cases/, .env) "
        "are absent here. Set REVERSELAB_ROOT to the main checkout if this task needs them."
    )


# ── Directory shortcuts (pure Path math, zero disk scans) ──
TOOLS_DIR = REVERSE_ROOT / "tools"
TOOLS_COMMON_DIR = TOOLS_DIR / "common"
TOOLS_WINDOWS_DIR = TOOLS_DIR / "windows"
TOOLS_ANDROID_DIR = TOOLS_DIR / "android"
STANDALONE_RIZIN_ROOT = TOOLS_WINDOWS_DIR / "rizin"
DIE_ROOT = TOOLS_WINDOWS_DIR / "die"
PROCMON_ROOT = TOOLS_WINDOWS_DIR / "ProcessMonitor"

EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "triage"
EXPORTS_ROOT = REVERSE_ROOT / "exports"
AUDIT_DIR = REVERSE_ROOT / "exports" / "misc" / "audit"
AUDIT_LOG = AUDIT_DIR / "reverse_lab_tools_audit.jsonl"
GHIDRA_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "ghidra"
GHIDRA_PROJECTS_DIR = REVERSE_ROOT / "projects" / "windows" / "ghidra-headless"
GHIDRA_SCRIPT_DIR = REVERSE_ROOT / "scripts" / "_shared" / "ghidra"
PATCHES_DIR = REVERSE_ROOT / "patches"
PROJECTS_DIR = REVERSE_ROOT / "projects"
REPORTS_DIR = REVERSE_ROOT / "reports"
SAMPLES_DIR = REVERSE_ROOT / "samples"
SAMPLE_QUARANTINE_DIR = SAMPLES_DIR / "_quarantine"
PROCMON_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "procmon"
IOC_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "iocs"
YARA_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "yara"
SIGMA_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "sigma"
ANDROID_EXPORTS_DIR = REVERSE_ROOT / "exports" / "android"
DEBUG_SCRIPTS_DIR = REVERSE_ROOT / "scripts" / "windows" / "debug"
PROCMON_FILTERS_DIR = REVERSE_ROOT / "scripts" / "windows" / "procmon"
SCRIPTS_DIR = REVERSE_ROOT / "scripts"
NOTES_DIR = REVERSE_ROOT / "notes"
MUMU_DEFAULT_SERIAL = os.environ.get("MUMU_SERIAL", "127.0.0.1:16384")


# ── Tool autodiscovery wrappers (delegated to reverselab_core.toolchain) ──
def _find_glob(dir_path: Path, pattern: str, name: str, *, reverse: bool = False) -> Path:
    return find_glob_entry(dir_path, pattern, name, reverse=reverse)


def _find_first_glob(dir_path: Path, patterns: tuple[str, ...], name: str, *, reverse: bool = True) -> Path:
    return find_first_glob_entry(dir_path, patterns, name, reverse=reverse)


def _find_exe(base: Path, names: list[str], label: str) -> Path:
    return find_executable_in_dir(base, names, label, which_fn=shutil.which)


def _first_existing(*candidates: Path) -> Path:
    return next((candidate for candidate in candidates if _safe_exists(candidate)), candidates[0])


def _discover_ghidra(
    tools_common_dir: Path = TOOLS_COMMON_DIR,
    is_windows: bool = IS_WINDOWS,
) -> tuple[Path, Path]:
    return find_ghidra(
        REVERSE_ROOT,
        tools_common_dir=tools_common_dir,
        is_windows=is_windows,
        which_fn=shutil.which,
    )


def find_rizin_exe(
    names: list[str],
    label: str,
    *,
    standalone_root: Path | None = None,
    cutter_root: Path | None = None,
) -> Path:
    """Discover a rizin binary: standalone package -> Cutter bundle -> PATH."""
    rizin_root = STANDALONE_RIZIN_ROOT if standalone_root is None else standalone_root
    cutter = get_cutter_root() if cutter_root is None else cutter_root
    return _core_find_rizin_exe(
        names,
        label,
        reverse_root=REVERSE_ROOT,
        standalone_root=rizin_root,
        cutter_root=cutter,
        which_fn=shutil.which,
    )


def _find_rizin_exe(names: list[str], label: str) -> Path:
    return find_rizin_exe(names, label)


def _resolve_rizin_optional(names: list[str], label: str, fallback_base: str) -> Path:
    """Resolve one rizin binary independently so a missing sibling never clobbers others."""
    try:
        return find_rizin_exe(names, label)
    except FileNotFoundError:
        return get_cutter_root() / (f"{fallback_base}.exe" if IS_WINDOWS else fallback_base)


def _discover_mumu_cli(reverse_root: Path = REVERSE_ROOT, is_windows: bool = IS_WINDOWS) -> Path:
    return discover_mumu_cli(reverse_root, is_windows=is_windows, which_fn=shutil.which)


def _discover_host_python(is_windows: bool = IS_WINDOWS) -> Path:
    return discover_host_python(is_windows=is_windows)


def _discover_data_root(reverse_root: Path = REVERSE_ROOT) -> Path | None:
    return discover_data_root(reverse_root)


# ── Lazy tool discovery (PEP 562) ──
# Zero tool directory globs / PATH scans run at `import reverselab_mcp.config` time.
# Attributes are computed on first access and cached; callers/tests can reset via
# `reset_discovery_cache()` or monkeypatch `config.<ATTR>` directly.
_LAZY_TOOL_CACHE: dict[str, Path] = {}


def _resolve_lazy_tool(name: str) -> Path:
    if name in _LAZY_TOOL_CACHE:
        return _LAZY_TOOL_CACHE[name]
    if name in ("GHIDRA_ROOT", "GHIDRA_HEADLESS_BAT"):
        root, bat = _discover_ghidra()
        _LAZY_TOOL_CACHE["GHIDRA_ROOT"] = root
        _LAZY_TOOL_CACHE["GHIDRA_HEADLESS_BAT"] = bat
    elif name == "CUTTER_ROOT":
        _LAZY_TOOL_CACHE[name] = find_cutter_root(REVERSE_ROOT, tools_windows_dir=TOOLS_WINDOWS_DIR)
    elif name == "RIZIN_EXE":
        _LAZY_TOOL_CACHE[name] = _resolve_rizin_optional(["rizin.exe", "rizin"], "rizin", "rizin")
    elif name == "RZ_BIN_EXE":
        _LAZY_TOOL_CACHE[name] = _resolve_rizin_optional(
            ["rz-bin.exe", "rz-bin", "rizin.exe", "rizin"], "rz-bin", "rz-bin"
        )
    elif name == "RZ_HASH_EXE":
        _LAZY_TOOL_CACHE[name] = _resolve_rizin_optional(["rz-hash.exe", "rz-hash"], "rz-hash", "rz-hash")
    elif name == "RZ_ASM_EXE":
        _LAZY_TOOL_CACHE[name] = _resolve_rizin_optional(["rz-asm.exe", "rz-asm"], "rz-asm", "rz-asm")
    elif name == "DIEC_EXE":
        _LAZY_TOOL_CACHE[name] = find_diec_exe(REVERSE_ROOT, is_windows=IS_WINDOWS, which_fn=shutil.which)
    elif name == "PE_BEAR_EXE":
        _LAZY_TOOL_CACHE[name] = find_pe_bear_exe(REVERSE_ROOT)
    elif name == "X64DBG_ROOT":
        _LAZY_TOOL_CACHE[name] = find_x64dbg_root(REVERSE_ROOT)
    elif name in ("ANDROID_SDK_PLATFORM_TOOLS", "ADB_EXE"):
        platform_tools, adb = find_android_platform_tools(
            REVERSE_ROOT, is_windows=IS_WINDOWS, which_fn=shutil.which
        )
        _LAZY_TOOL_CACHE["ANDROID_SDK_PLATFORM_TOOLS"] = platform_tools
        _LAZY_TOOL_CACHE["ADB_EXE"] = adb
    elif name == "MUMU_CLI_EXE":
        _LAZY_TOOL_CACHE[name] = _discover_mumu_cli()
    elif name == "HOST_PYTHON_EXE":
        _LAZY_TOOL_CACHE[name] = _discover_host_python()
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return _LAZY_TOOL_CACHE[name]


_LAZY_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "GHIDRA_ROOT",
        "GHIDRA_HEADLESS_BAT",
        "CUTTER_ROOT",
        "RIZIN_EXE",
        "RZ_BIN_EXE",
        "RZ_HASH_EXE",
        "RZ_ASM_EXE",
        "DIEC_EXE",
        "PE_BEAR_EXE",
        "X64DBG_ROOT",
        "ANDROID_SDK_PLATFORM_TOOLS",
        "ADB_EXE",
        "MUMU_CLI_EXE",
        "HOST_PYTHON_EXE",
    }
)


def reset_discovery_cache() -> None:
    """Clear cached lazy tool discovery results (useful in tests and dynamic reconfiguration)."""
    _LAZY_TOOL_CACHE.clear()
    g = globals()
    for name in _LAZY_TOOL_NAMES:
        g.pop(name, None)


def _get_lazy_attr(name: str) -> Path:
    if name in globals():
        return globals()[name]
    return _resolve_lazy_tool(name)


def get_ghidra_root() -> Path:
    return _get_lazy_attr("GHIDRA_ROOT")


def get_ghidra_headless() -> Path:
    return _get_lazy_attr("GHIDRA_HEADLESS_BAT")


def get_cutter_root() -> Path:
    return _get_lazy_attr("CUTTER_ROOT")


def get_rizin_exe() -> Path:
    return _get_lazy_attr("RIZIN_EXE")


def get_rz_bin_exe() -> Path:
    return _get_lazy_attr("RZ_BIN_EXE")


def get_rz_hash_exe() -> Path:
    return _get_lazy_attr("RZ_HASH_EXE")


def get_rz_asm_exe() -> Path:
    return _get_lazy_attr("RZ_ASM_EXE")


def get_diec_exe() -> Path:
    return _get_lazy_attr("DIEC_EXE")


def get_pe_bear_exe() -> Path:
    return _get_lazy_attr("PE_BEAR_EXE")


def get_x64dbg_root() -> Path:
    return _get_lazy_attr("X64DBG_ROOT")


def get_android_platform_tools() -> Path:
    return _get_lazy_attr("ANDROID_SDK_PLATFORM_TOOLS")


def get_adb_exe() -> Path:
    return _get_lazy_attr("ADB_EXE")


def get_mumu_cli_exe() -> Path:
    return _get_lazy_attr("MUMU_CLI_EXE")


def get_host_python_exe() -> Path:
    return _get_lazy_attr("HOST_PYTHON_EXE")


def __getattr__(name: str) -> Any:
    if name in _LAZY_TOOL_NAMES:
        return _resolve_lazy_tool(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _LAZY_TOOL_NAMES)


if TYPE_CHECKING:
    GHIDRA_ROOT: Path
    GHIDRA_HEADLESS_BAT: Path
    CUTTER_ROOT: Path
    RIZIN_EXE: Path
    RZ_BIN_EXE: Path
    RZ_HASH_EXE: Path
    RZ_ASM_EXE: Path
    DIEC_EXE: Path
    PE_BEAR_EXE: Path
    X64DBG_ROOT: Path
    ANDROID_SDK_PLATFORM_TOOLS: Path
    ADB_EXE: Path
    MUMU_CLI_EXE: Path
    HOST_PYTHON_EXE: Path


# ── Security: allow-listed roots ──
DATA_ROOT: Path | None = _discover_data_root()

ALLOWED_ROOTS = [REVERSE_ROOT] + ([DATA_ROOT] if DATA_ROOT is not None and _safe_exists(DATA_ROOT) else [])

GENERATED_ROOTS = [
    REVERSE_ROOT / "exports",
    PATCHES_DIR,
    PROJECTS_DIR,
    REPORTS_DIR,
]
