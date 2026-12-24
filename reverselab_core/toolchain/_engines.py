"""Discovery helpers for external reverse-engineering engines (Ghidra, IDA, Rizin, DiE, ADB)."""

from __future__ import annotations

import fnmatch
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

from ..winlinks import is_link_or_junction, safe_exists, safe_is_dir, safe_is_file, safe_walk
from ._common import (
    _first_existing,
    _natural_sort_key,
    find_executable_in_dir,
    find_first_glob_entry,
    find_glob_entry,
)

_RIZIN_WALK_MAX_DEPTH = 4


def find_ghidra(
    reverse_root: Path,
    *,
    tools_common_dir: Path | None = None,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> tuple[Path, Path]:
    """Discover Ghidra root & analyzeHeadless: env override -> latest local glob -> GHIDRA_INSTALL_DIR -> PATH."""
    win = (os.name == "nt") if is_windows is None else is_windows
    common_dir = tools_common_dir if tools_common_dir is not None else (reverse_root / "tools" / "common")
    primary_name = "analyzeHeadless.bat" if win else "analyzeHeadless"
    secondary_name = "analyzeHeadless" if win else "analyzeHeadless.bat"

    env_headless = os.environ.get("GHIDRA_HEADLESS_BAT", "").strip()
    if env_headless:
        headless = Path(env_headless).expanduser()
        root = headless.parent.parent if headless.parent.name.lower() == "support" else headless.parent
        return root, headless

    try:
        root = find_glob_entry(common_dir, "ghidra_*_PUBLIC", "Ghidra", reverse=True)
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
        which_hit = which_fn(candidate_name)
        if which_hit:
            headless = Path(which_hit)
            root = headless.parent.parent if headless.parent.name.lower() == "support" else headless.parent
            return root, headless

    placeholder = common_dir / "ghidra_placeholder"
    return placeholder, placeholder / "support" / primary_name


def find_cutter_root(
    reverse_root: Path,
    *,
    tools_windows_dir: Path | None = None,
) -> Path:
    """Discover the newest Cutter installation root under `tools/windows`."""
    win_dir = tools_windows_dir if tools_windows_dir is not None else (reverse_root / "tools" / "windows")
    try:
        return find_first_glob_entry(
            win_dir,
            ("Cutter/Cutter-*", "Cutter-*/Cutter-*"),
            "Cutter",
            reverse=True,
        )
    except FileNotFoundError:
        return win_dir / "Cutter" / "Cutter-placeholder"


def find_rizin_exe(
    names: list[str],
    label: str,
    *,
    reverse_root: Path | None = None,
    standalone_root: Path | None = None,
    cutter_root: Path | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Discover a rizin binary: standalone package (junction-safe) -> Cutter bundle -> PATH."""
    if standalone_root is None:
        if reverse_root is None:
            raise ValueError("either standalone_root or reverse_root must be provided")
        rizin_root = reverse_root / "tools" / "windows" / "rizin"
    else:
        rizin_root = standalone_root
    if cutter_root is None:
        cutter = find_cutter_root(reverse_root) if reverse_root is not None else (rizin_root.parent / "Cutter" / "Cutter-placeholder")
    else:
        cutter = cutter_root

    for name in names:
        direct = rizin_root / "bin" / name
        if safe_is_file(direct):
            return direct
        if safe_is_dir(rizin_root):
            hits: list[Path] = []
            for current, _dirnames, filenames in safe_walk(rizin_root, max_depth=_RIZIN_WALK_MAX_DEPTH):
                if name in filenames:
                    cand = Path(current) / name
                    if safe_is_file(cand):
                        hits.append(cand)
            if hits:
                hits.sort(key=_natural_sort_key, reverse=True)
                return hits[0]
        candidate = cutter / name
        if safe_exists(candidate):
            return candidate
        path_candidate = which_fn(name)
        if path_candidate:
            return Path(path_candidate)
    raise FileNotFoundError(
        f"{label} not found in {cutter} or {rizin_root}. "
        f"Install Cutter, a standalone rizin release under {rizin_root}, "
        "or put it on PATH."
    )


def find_diec_exe(
    reverse_root: Path,
    *,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Discover Detect It Easy CLI (`diec`)."""
    win = (os.name == "nt") if is_windows is None else is_windows
    die_root = reverse_root / "tools" / "windows" / "die"
    try:
        return find_executable_in_dir(die_root, ["diec.exe", "diec"], "diec", which_fn=which_fn)
    except FileNotFoundError:
        return die_root / ("diec.exe" if win else "diec")


def find_pe_bear_exe(reverse_root: Path) -> Path:
    """Discover PE-bear executable under `tools/windows/PE-bear`."""
    pe_bear_dir = reverse_root / "tools" / "windows" / "PE-bear"
    try:
        return find_glob_entry(pe_bear_dir, "PE-bear*.exe", "PE-bear")
    except FileNotFoundError:
        return pe_bear_dir / "PE-bear.exe"


def find_x64dbg_root(reverse_root: Path) -> Path:
    """Discover x64dbg release root under `tools/windows/x64dbg/release`."""
    win_dir = reverse_root / "tools" / "windows"
    try:
        return find_glob_entry(win_dir, "x64dbg/release", "x64dbg")
    except FileNotFoundError:
        return win_dir / "x64dbg" / "release"


def find_android_platform_tools(
    reverse_root: Path,
    *,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> tuple[Path, Path]:
    """Discover Android `platform-tools` directory and `adb` executable."""
    win = (os.name == "nt") if is_windows is None else is_windows
    tools_android_dir = reverse_root / "tools" / "android"
    platform_tools_env = os.environ.get("ANDROID_SDK_PLATFORM_TOOLS", "").strip()
    sdk_env = (
        os.environ.get("ANDROID_SDK_ROOT", "").strip()
        or os.environ.get("ANDROID_HOME", "").strip()
    )
    if platform_tools_env:
        platform_tools = Path(platform_tools_env).expanduser()
    elif safe_is_dir(tools_android_dir / "platform-tools"):
        platform_tools = tools_android_dir / "platform-tools"
    elif sdk_env:
        platform_tools = Path(sdk_env).expanduser() / "platform-tools"
    else:
        platform_tools = (
            Path(r"C:\Program Files (x86)\Android\android-sdk")
            if win
            else Path.home() / "Android" / "Sdk"
        ) / "platform-tools"

    adb_name = "adb.exe" if win else "adb"
    if platform_tools_env:
        adb_exe = platform_tools / adb_name
    elif safe_is_file(tools_android_dir / "platform-tools" / adb_name):
        adb_exe = tools_android_dir / "platform-tools" / adb_name
    elif (which_adb := which_fn("adb")):
        adb_exe = Path(which_adb)
    else:
        adb_exe = platform_tools / adb_name
    return platform_tools, adb_exe


def describe_ida_executable(
    *,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    include_registry: bool = True,
) -> tuple[Path | None, str]:
    """Discover IDA Pro (`idat`/`idat64`/`ida`/`ida64`) and report its discovery source."""
    win = (os.name == "nt") if is_windows is None else is_windows
    override = os.environ.get("REVERSELAB_IDA_EXE", "").strip()
    if override:
        return Path(override).expanduser(), "env:REVERSELAB_IDA_EXE"

    names = (
        ["idat64.exe", "idat.exe", "ida64.exe", "ida.exe"]
        if win
        else ["idat64", "idat", "ida64", "ida"]
    )

    ida_home = os.environ.get("IDA_HOME", "").strip()
    if ida_home:
        home_dir = Path(ida_home).expanduser()
        for name in names:
            cand = home_dir / name
            if safe_is_file(cand):
                return cand, "env:IDA_HOME"

    for name in names:
        found = which_fn(name)
        if found:
            return Path(found), "PATH"

    homes: list[tuple[Path, str]] = []
    if win:
        if include_registry and sys.platform == "win32":
            try:
                import winreg

                for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                        try:
                            with winreg.OpenKey(
                                hive,
                                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                                0,
                                winreg.KEY_READ | view,
                            ) as parent:
                                for i in range(winreg.QueryInfoKey(parent)[0]):
                                    try:
                                        with winreg.OpenKey(parent, winreg.EnumKey(parent, i)) as key:
                                            label = str(winreg.QueryValueEx(key, "DisplayName")[0])
                                            if label.startswith("IDA Professional") or label.startswith("IDA Pro "):
                                                install_loc = str(winreg.QueryValueEx(key, "InstallLocation")[0]).strip()
                                                if install_loc:
                                                    loc = Path(install_loc)
                                                    homes.append((loc, loc.name or "registry"))
                                    except OSError:
                                        continue
                        except OSError:
                            continue
            except ImportError:
                pass
        for variable in ("ProgramFiles", "ProgramFiles(x86)"):
            raw = os.environ.get(variable, "").strip()
            if not raw:
                continue
            base = Path(raw)
            if not safe_is_dir(base):
                continue
            try:
                with os.scandir(base) as it:
                    for entry in sorted(it, key=lambda e: _natural_sort_key(e.name), reverse=True):
                        if fnmatch.fnmatch(entry.name, "IDA*") and not is_link_or_junction(entry):
                            homes.append((Path(entry.path), entry.name))
            except OSError:
                continue
    elif sys.platform == "darwin":
        apps = Path("/Applications")
        if safe_is_dir(apps):
            try:
                with os.scandir(apps) as it:
                    for entry in sorted(it, key=lambda e: _natural_sort_key(e.name), reverse=True):
                        if fnmatch.fnmatch(entry.name, "IDA*.app") and not is_link_or_junction(entry):
                            homes.append((Path(entry.path) / "Contents" / "MacOS", entry.name))
            except OSError:
                pass

    for home, source_label in homes:
        for name in names:
            cand = home / name
            if safe_is_file(cand):
                return cand, source_label
    return None, ""


def find_ida_executable(
    *,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    include_registry: bool = True,
) -> Path | None:
    """Discover IDA Pro executable path via `describe_ida_executable`."""
    path, _source = describe_ida_executable(
        is_windows=is_windows,
        which_fn=which_fn,
        include_registry=include_registry,
    )
    return path
