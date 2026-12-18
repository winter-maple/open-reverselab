from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


SERVER_NAME = "reverse_lab_tools"
IS_WINDOWS = os.name == "nt"

# ── Project root discovery ──
PACKAGE_ROOT = Path(__file__).resolve().parents[1]

# 结构位：<root>/tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/config.py
# 从 PACKAGE_ROOT (= ReverseLabToolsMCP) 上溯 3 层即仓库根。
_STRUCTURAL_ROOT = PACKAGE_ROOT.parents[3]


def _discover_root() -> Path:
    """定位仓库根：marker 探测优先，结构位兜底，两者都不成立则拒绝启动。

    安全边界依赖 REVERSE_ROOT —— samples/exports/patches 的白名单全部从它派生。
    旧实现兜底到 PACKAGE_ROOT.parents[4]，实测等于当前用户主目录，
    等于把路径白名单静默放大到整个 profile。宁可启动失败，也不放宽边界。
    """
    for parent in [PACKAGE_ROOT, *PACKAGE_ROOT.parents]:
        if (parent / "AGENTS.md").exists() and (parent / ".mcp.json").exists():
            return parent
    if (_STRUCTURAL_ROOT / ".mcp.json").exists():
        return _STRUCTURAL_ROOT
    raise RuntimeError(
        "cannot locate the ReverseLab workspace root: no ancestor of "
        f"{PACKAGE_ROOT} contains both AGENTS.md and .mcp.json, and the "
        f"structural fallback {_STRUCTURAL_ROOT} has no .mcp.json. "
        "Refusing to start with an unbounded file whitelist — set the "
        "REVERSELAB_ROOT environment variable to the repo root instead."
    )


_env_root = os.environ.get("REVERSELAB_ROOT")
REVERSE_ROOT = Path(_env_root).resolve() if _env_root else _discover_root()

_root_str = str(REVERSE_ROOT)
if _root_str not in sys.path:
    sys.path.append(_root_str)

from reverselab_core.toolchain import (  # noqa: E402
    discover_data_root,
    discover_host_python,
    discover_mumu_cli,
)
from reverselab_core.winlinks import (  # noqa: E402
    safe_exists as _safe_exists,
    safe_is_dir as _safe_is_dir,
    safe_is_file as _safe_is_file,
)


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


# ── Directory shortcuts ──
TOOLS_DIR = REVERSE_ROOT / "tools"
TOOLS_COMMON_DIR = TOOLS_DIR / "common"
TOOLS_WINDOWS_DIR = TOOLS_DIR / "windows"
TOOLS_ANDROID_DIR = TOOLS_DIR / "android"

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


# ── Tool autodiscovery ──
def _find_glob(dir_path: Path, pattern: str, name: str, *, reverse: bool = False) -> Path:
    """Find first match for glob pattern, raise if not found."""
    try:
        candidates = sorted(dir_path.glob(pattern), reverse=reverse)
    except OSError:
        candidates = []
    if not candidates:
        raise FileNotFoundError(
            f"{name} not found at {dir_path / pattern}. "
            f"Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
        )
    return candidates[0]


def _find_first_glob(dir_path: Path, patterns: tuple[str, ...], name: str, *, reverse: bool = True) -> Path:
    """Try multiple glob patterns in order; return the first matching directory/file."""
    for pattern in patterns:
        try:
            candidates = sorted(dir_path.glob(pattern), reverse=reverse)
        except OSError:
            candidates = []
        if candidates:
            return candidates[0]
    raise FileNotFoundError(
        f"{name} not found under {dir_path} (patterns: {', '.join(patterns)}). "
        f"Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )


def _find_exe(base: Path, names: list[str], label: str) -> Path:
    """Find executable by trying multiple possible names."""
    for name in names:
        candidate = base / name
        if _safe_exists(candidate):
            return candidate
        path_candidate = shutil.which(name)
        if path_candidate:
            return Path(path_candidate)
    raise FileNotFoundError(
        f"{label} not found in {base}. Tried: {names}. "
        f"Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )


def _first_existing(*candidates: Path) -> Path:
    return next((candidate for candidate in candidates if _safe_exists(candidate)), candidates[0])


def _discover_ghidra(
    tools_common_dir: Path = TOOLS_COMMON_DIR,
    is_windows: bool = IS_WINDOWS,
) -> tuple[Path, Path]:
    """Discover Ghidra root & analyzeHeadless: env override -> latest local glob -> GHIDRA_INSTALL_DIR -> PATH."""
    primary_name = "analyzeHeadless.bat" if is_windows else "analyzeHeadless"
    secondary_name = "analyzeHeadless" if is_windows else "analyzeHeadless.bat"

    env_headless = os.environ.get("GHIDRA_HEADLESS_BAT", "").strip()
    if env_headless:
        headless = Path(env_headless).expanduser()
        root = headless.parent.parent if headless.parent.name.lower() == "support" else headless.parent
        return root, headless

    try:
        root = _find_glob(tools_common_dir, "ghidra_*_PUBLIC", "Ghidra", reverse=True)
        headless = _first_existing(
            root / "support" / primary_name,
            root / "support" / secondary_name,
        )
        return root, headless
    except FileNotFoundError:
        pass

    env_install_dir = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if env_install_dir:
        root = Path(env_install_dir).expanduser()
        headless = _first_existing(
            root / "support" / primary_name,
            root / "support" / secondary_name,
        )
        return root, headless

    for candidate_name in (primary_name, secondary_name):
        which_hit = shutil.which(candidate_name)
        if which_hit:
            headless = Path(which_hit)
            root = headless.parent.parent if headless.parent.name.lower() == "support" else headless.parent
            return root, headless

    placeholder = tools_common_dir / "ghidra_placeholder"
    return placeholder, placeholder / "support" / primary_name


# Ghidra (version-flexible; picks newest local version, falls back to GHIDRA_INSTALL_DIR / PATH)
GHIDRA_ROOT, GHIDRA_HEADLESS_BAT = _discover_ghidra()

# Cutter / Rizin (version-flexible; supports both Cutter/Cutter-v* and Cutter-*/Cutter-*)
try:
    CUTTER_ROOT = _find_first_glob(
        TOOLS_WINDOWS_DIR,
        ("Cutter/Cutter-*", "Cutter-*/Cutter-*"),
        "Cutter",
        reverse=True,
    )
except FileNotFoundError:
    CUTTER_ROOT = TOOLS_WINDOWS_DIR / "Cutter" / "Cutter-placeholder"

# rizin 有两种来源：Cutter 内置的 rizin，或官方 standalone 包
# （Windows shared/static zip 解压后 bin/ 下即 rz-*.exe）。
STANDALONE_RIZIN_ROOT = TOOLS_WINDOWS_DIR / "rizin"


def find_rizin_exe(
    names: list[str],
    label: str,
    *,
    standalone_root: Path | None = None,
    cutter_root: Path | None = None,
) -> Path:
    """Discover a rizin binary: standalone package -> Cutter bundle -> PATH."""
    rizin_root = STANDALONE_RIZIN_ROOT if standalone_root is None else standalone_root
    cutter = CUTTER_ROOT if cutter_root is None else cutter_root
    for name in names:
        # 仓库内 standalone 包优先，保证 `rizin_*` 工具用的版本可控；
        # 没有时回退 Cutter 内置 rizin，最后才用 PATH。
        direct = rizin_root / "bin" / name
        if _safe_is_file(direct):
            return direct
        if _safe_is_dir(rizin_root):
            try:
                hits = sorted((p for p in rizin_root.rglob(name) if _safe_is_file(p)), reverse=True)
            except OSError:
                hits = []
            if hits:
                return hits[0]
        candidate = cutter / name
        if _safe_exists(candidate):
            return candidate
        path_candidate = shutil.which(name)
        if path_candidate:
            return Path(path_candidate)
    raise FileNotFoundError(
        f"{label} not found in {cutter} or {rizin_root}. "
        f"Install Cutter, a standalone rizin release under {rizin_root}, "
        "or put it on PATH."
    )


def _find_rizin_exe(names: list[str], label: str) -> Path:
    return find_rizin_exe(names, label)


def _resolve_rizin_optional(names: list[str], label: str, fallback_base: str) -> Path:
    """Resolve one rizin binary independently so a missing sibling never clobbers others."""
    try:
        return find_rizin_exe(names, label)
    except FileNotFoundError:
        return CUTTER_ROOT / (f"{fallback_base}.exe" if IS_WINDOWS else fallback_base)


RIZIN_EXE = _resolve_rizin_optional(["rizin.exe", "rizin"], "rizin", "rizin")
RZ_BIN_EXE = _resolve_rizin_optional(["rz-bin.exe", "rz-bin", "rizin.exe", "rizin"], "rz-bin", "rz-bin")
RZ_HASH_EXE = _resolve_rizin_optional(["rz-hash.exe", "rz-hash"], "rz-hash", "rz-hash")
RZ_ASM_EXE = _resolve_rizin_optional(["rz-asm.exe", "rz-asm"], "rz-asm", "rz-asm")

# DiE (version-flexible)
DIE_ROOT = TOOLS_WINDOWS_DIR / "die"
try:
    DIEC_EXE = _find_exe(DIE_ROOT, ["diec.exe", "diec"], "diec")
except FileNotFoundError:
    DIEC_EXE = DIE_ROOT / ("diec.exe" if IS_WINDOWS else "diec")

# PE-bear (version-flexible)
try:
    PE_BEAR_EXE = _find_glob(
        TOOLS_WINDOWS_DIR / "PE-bear", "PE-bear*.exe", "PE-bear"
    )
except FileNotFoundError:
    PE_BEAR_EXE = TOOLS_WINDOWS_DIR / "PE-bear" / "PE-bear.exe"

# Procmon
PROCMON_ROOT = TOOLS_WINDOWS_DIR / "ProcessMonitor"

# x64dbg (version-flexible)
try:
    X64DBG_ROOT = _find_glob(TOOLS_WINDOWS_DIR, "x64dbg/release", "x64dbg")
except FileNotFoundError:
    X64DBG_ROOT = TOOLS_WINDOWS_DIR / "x64dbg" / "release"

# Android
_ANDROID_PLATFORM_TOOLS_ENV = os.environ.get("ANDROID_SDK_PLATFORM_TOOLS", "").strip()
_ANDROID_SDK_ENV = (
    os.environ.get("ANDROID_SDK_ROOT", "").strip()
    or os.environ.get("ANDROID_HOME", "").strip()
)
if _ANDROID_PLATFORM_TOOLS_ENV:
    ANDROID_SDK_PLATFORM_TOOLS = Path(_ANDROID_PLATFORM_TOOLS_ENV).expanduser()
elif _safe_is_dir(TOOLS_ANDROID_DIR / "platform-tools"):
    ANDROID_SDK_PLATFORM_TOOLS = TOOLS_ANDROID_DIR / "platform-tools"
elif _ANDROID_SDK_ENV:
    ANDROID_SDK_PLATFORM_TOOLS = Path(_ANDROID_SDK_ENV).expanduser() / "platform-tools"
else:
    ANDROID_SDK_PLATFORM_TOOLS = (
        Path(r"C:\Program Files (x86)\Android\android-sdk")
        if IS_WINDOWS
        else Path.home() / "Android" / "Sdk"
    ) / "platform-tools"
_ADB_NAME = "adb.exe" if IS_WINDOWS else "adb"
if _ANDROID_PLATFORM_TOOLS_ENV:
    ADB_EXE = ANDROID_SDK_PLATFORM_TOOLS / _ADB_NAME
elif _safe_is_file(TOOLS_ANDROID_DIR / "platform-tools" / _ADB_NAME):
    ADB_EXE = TOOLS_ANDROID_DIR / "platform-tools" / _ADB_NAME
elif _which_adb := shutil.which("adb"):
    ADB_EXE = Path(_which_adb)
else:
    ADB_EXE = ANDROID_SDK_PLATFORM_TOOLS / _ADB_NAME
MUMU_DEFAULT_SERIAL = os.environ.get("MUMU_SERIAL", "127.0.0.1:16384")


def _discover_mumu_cli(reverse_root: Path = REVERSE_ROOT, is_windows: bool = IS_WINDOWS) -> Path:
    return discover_mumu_cli(reverse_root, is_windows=is_windows, which_fn=shutil.which)


MUMU_CLI_EXE = _discover_mumu_cli()


# ── Host Python discovery ──
def _discover_host_python(is_windows: bool = IS_WINDOWS) -> Path:
    return discover_host_python(is_windows=is_windows)


HOST_PYTHON_EXE = _discover_host_python()


# ── Security: allow-listed roots ──
def _discover_data_root(reverse_root: Path = REVERSE_ROOT) -> Path | None:
    return discover_data_root(reverse_root)


DATA_ROOT: Path | None = _discover_data_root()

ALLOWED_ROOTS = [REVERSE_ROOT] + ([DATA_ROOT] if DATA_ROOT is not None and _safe_exists(DATA_ROOT) else [])

GENERATED_ROOTS = [
    REVERSE_ROOT / "exports",
    PATCHES_DIR,
    PROJECTS_DIR,
    REPORTS_DIR,
]
