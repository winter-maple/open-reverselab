"""Shared zero-dependency environment, toolchain path, and registry helpers."""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .winlinks import is_link_or_junction, safe_exists, safe_is_dir, safe_is_file, safe_walk

_REGISTRY_GLOB_MAX_DEPTH = 8
_RIZIN_WALK_MAX_DEPTH = 4


def discover_data_root(reverse_root: Path) -> Path | None:
    """Resolve `REVERSELAB_DATA_ROOT` or an adjacent `<parent>/lab-data` directory."""
    raw_data_root = os.environ.get("REVERSELAB_DATA_ROOT", "").strip()
    if raw_data_root:
        return Path(raw_data_root).expanduser().resolve()
    sibling = reverse_root.parent / "lab-data"
    if safe_is_dir(sibling):
        return sibling.resolve()
    return None


def discover_mumu_cli(
    reverse_root: Path,
    is_windows: bool | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Discover `mumu-cli` via env var, PATH, or sibling MuMuPlayer directory."""
    win = (os.name == "nt") if is_windows is None else is_windows
    env_cli = os.environ.get("MUMU_CLI_EXE", "").strip()
    if env_cli:
        return Path(env_cli).expanduser()
    which_cli = which_fn("mumu-cli")
    if which_cli:
        return Path(which_cli)
    if win:
        return reverse_root.parent / "MuMuPlayer" / "nx_main" / "mumu-cli.exe"
    return Path("mumu-cli")


def _python_dir_version(path: Path) -> tuple[int, str]:
    name = path.parent.name
    suffix = name[6:] if name.lower().startswith("python") else ""
    try:
        return int(suffix), name
    except ValueError:
        return -1, name


def _scandir_entries_resilient(directory: Path) -> list[tuple[str, Path]]:
    """List `(name, path)` entries under `directory`, isolating per-entry OSError.

    Preserves valid NTFS junctions (such as `tools/common/ghidra_*_PUBLIC` and
    `tools/windows/Cutter`) while ensuring a single unreadable/broken entry
    does not zero out sibling matches.
    """
    entries: list[tuple[str, Path]] = []
    try:
        with os.scandir(directory) as it:
            while True:
                try:
                    entry = next(it)
                except StopIteration:
                    break
                except OSError:
                    continue
                try:
                    name = entry.name
                    path = Path(entry.path)
                except OSError:
                    continue
                entries.append((name, path))
    except OSError:
        return entries
    return entries


def _resilient_glob(base: Path, pattern: str) -> list[Path]:
    """Segment-by-segment non-recursive glob using `os.scandir()` with per-entry OSError isolation.

    Unlike `bounded_glob()`, this preserves valid NTFS junctions for tool discovery
    while preventing one broken sibling entry from zeroing out the entire directory.
    """
    normalized = pattern.replace("\\", "/").strip("/")
    if not normalized:
        return []
    parts = [p for p in normalized.split("/") if p and p != "."]
    if not parts or "**" in parts or ".." in parts:
        return []
    current: list[Path] = [base]
    for idx, part in enumerate(parts):
        is_last = idx == len(parts) - 1
        has_glob = any(ch in part for ch in "*?[")
        nxt: list[Path] = []
        for parent in current:
            if not has_glob:
                cand = parent / part
                if is_last:
                    if safe_exists(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
                continue
            if not safe_is_dir(parent):
                continue
            for name, cand in _scandir_entries_resilient(parent):
                if not fnmatch.fnmatch(name, part):
                    continue
                if is_last:
                    if safe_exists(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
        current = nxt
        if not current:
            break
    return current


def discover_host_python(is_windows: bool | None = None) -> Path:
    """Discover host Python via env var, Windows Python install dir, or `sys.executable`."""
    win = (os.name == "nt") if is_windows is None else is_windows
    env_python = os.environ.get("REVERSELAB_HOST_PYTHON", "").strip()
    if env_python:
        candidate = Path(env_python).expanduser()
        if safe_exists(candidate):
            return candidate
    if win:
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            py_root = Path(local_app_data) / "Programs" / "Python"
            if safe_is_dir(py_root):
                candidates = sorted(
                    _resilient_glob(py_root, "Python3*/python.exe"),
                    key=_python_dir_version,
                    reverse=True,
                )
                for candidate in candidates:
                    if safe_exists(candidate):
                        return candidate
    return Path(sys.executable).resolve()


def load_tool_registry(root: Path) -> dict[str, Any]:
    """Load `tools/ai-tool-registry.json` relative to `root`."""
    registry_path = root / "tools" / "ai-tool-registry.json"
    return json.loads(registry_path.read_text(encoding="utf-8"))


def find_tool_entry(tool_id: str, root: Path) -> dict[str, Any] | None:
    """Find a single tool entry by `id` in `tools/ai-tool-registry.json`."""
    registry = load_tool_registry(root)
    for item in registry.get("tools") or []:
        if isinstance(item, dict) and item.get("id") == tool_id:
            return item
    return None


def _glob_parts_match(rel_parts: tuple[str, ...], pattern_parts: list[str]) -> bool:
    """Match relative path segments against glob segments where `**` matches 0+ segments."""
    n = len(rel_parts)
    m = len(pattern_parts)
    dp = [False] * (m + 1)
    dp[0] = True
    for j in range(1, m + 1):
        if pattern_parts[j - 1] == "**":
            dp[j] = dp[j - 1]
    for i in range(1, n + 1):
        next_dp = [False] * (m + 1)
        part = rel_parts[i - 1]
        for j in range(1, m + 1):
            pat = pattern_parts[j - 1]
            if pat == "**":
                next_dp[j] = next_dp[j - 1] or dp[j]
            elif dp[j - 1] and fnmatch.fnmatch(part, pat):
                next_dp[j] = True
        dp = next_dp
    return dp[m]


def resolve_registry_path(value: str, root: Path) -> Path:
    """Resolve a registry path or version-agnostic glob relative to `root`.

    Supports `*`, `?`, and `**` globs under a non-wildcard prefix directory so
    version upgrades (e.g. Cutter, Burp JAR, frida-server) never break registry
    entries. Picks the newest matching file when multiple versions exist.
    Uses `safe_walk` (bounded depth) for `**` globs so NTFS junctions are never traversed.
    """
    normalized = value.replace("\\", "/")
    if not normalized:
        return Path("")
    if any(ch in normalized for ch in "*?["):
        raw_path = Path(normalized)
        prefix_parts: list[str] = []
        pattern_parts: list[str] = []
        in_pattern = False
        for part in raw_path.parts:
            if not in_pattern and not any(ch in part for ch in "*?["):
                prefix_parts.append(part)
            else:
                in_pattern = True
                pattern_parts.append(part)

        is_anchored = raw_path.is_absolute() or bool(raw_path.anchor)
        if is_anchored:
            base_dir = Path(*prefix_parts) if prefix_parts else Path(raw_path.anchor)
        else:
            base_dir = (root / Path(*prefix_parts)) if prefix_parts else root

        if pattern_parts and safe_is_dir(base_dir):
            matches: list[Path] = []
            if "**" in pattern_parts:
                for current, _dirnames, filenames in safe_walk(
                    base_dir, max_depth=_REGISTRY_GLOB_MAX_DEPTH
                ):
                    current_path = Path(current)
                    try:
                        rel_dir_parts = current_path.relative_to(base_dir).parts
                    except ValueError:
                        continue
                    for fname in filenames:
                        if _glob_parts_match((*rel_dir_parts, fname), pattern_parts):
                            candidate = current_path / fname
                            if safe_is_file(candidate):
                                matches.append(candidate)
            else:
                pattern = "/".join(pattern_parts)
                matches = [p for p in _resilient_glob(base_dir, pattern) if safe_is_file(p)]
            if matches:
                def _sort_key(p: Path) -> tuple[float, str]:
                    try:
                        return (p.stat().st_mtime, p.name)
                    except OSError:
                        return (0.0, p.name)

                matches.sort(key=_sort_key, reverse=True)
                return matches[0].resolve()
        return raw_path if is_anchored else (root / raw_path)

    path = Path(normalized)
    if not path.is_absolute() and "/" in normalized:
        return (root / path).resolve()
    return path


def bounded_glob(base: Path, rel_pattern: str) -> list[Path]:
    """Bounded segment-by-segment matcher that forbids `**` and never traverses junctions on wildcards."""
    parts = Path(rel_pattern).parts
    if not parts or "**" in parts:
        return []
    current: list[Path] = [base]
    for idx, part in enumerate(parts):
        is_last = idx == len(parts) - 1
        has_glob = any(ch in part for ch in "*?[")
        nxt: list[Path] = []
        for parent in current:
            if not has_glob:
                cand = parent / part
                if is_last:
                    if safe_is_file(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
                continue
            if not safe_is_dir(parent):
                continue
            try:
                with os.scandir(parent) as it:
                    entries = sorted(it, key=lambda e: e.name, reverse=True)
            except OSError:
                continue
            for entry in entries:
                if not fnmatch.fnmatch(entry.name, part):
                    continue
                if is_link_or_junction(entry):
                    continue
                cand = Path(entry.path)
                if is_last:
                    if safe_is_file(cand):
                        nxt.append(cand)
                elif safe_is_dir(cand):
                    nxt.append(cand)
        current = nxt
        if not current:
            break
    return sorted(current, reverse=True)


def resolve_tool_by_id(tool_id: str, root: Path) -> Path | None:
    """Resolve an installed tool file from `tools/ai-tool-registry.json` by tool `id`."""
    try:
        entry = find_tool_entry(tool_id, root)
    except OSError:
        return None
    if not entry:
        return None
    raw_paths: list[str] = []
    if isinstance(entry.get("path"), str) and entry["path"].strip():
        raw_paths.append(entry["path"].strip())
    for extra in entry.get("paths") or []:
        if isinstance(extra, str) and extra.strip():
            raw_paths.append(extra.strip())
    safe_probe = entry.get("safe_probe")
    if isinstance(safe_probe, dict):
        probe_path = safe_probe.get("path")
        if isinstance(probe_path, str) and probe_path.strip():
            raw_paths.append(probe_path.strip())
    cmd = entry.get("command")
    if isinstance(cmd, str) and cmd.strip():
        cmd_str = cmd.strip()
        if any(ch in cmd_str for ch in ("/", "\\", "*", "?", "[")):
            raw_paths.append(cmd_str)

    seen: set[str] = set()
    for raw in raw_paths:
        if raw in seen:
            continue
        seen.add(raw)
        resolved = resolve_registry_path(raw, root)
        candidates: list[Path] = [resolved]
        if os.name != "nt" and resolved.suffix.lower() in {".bat", ".cmd"}:
            candidates = [resolved.with_suffix(""), resolved.with_suffix(".sh"), resolved]
        for cand in candidates:
            if safe_is_file(cand):
                return cand
    return None


def _first_existing(*candidates: Path) -> Path:
    return next((candidate for candidate in candidates if safe_exists(candidate)), candidates[0])


def find_glob_entry(
    dir_path: Path,
    pattern: str,
    name: str,
    *,
    reverse: bool = False,
) -> Path:
    """Find first match for a non-recursive glob pattern under `dir_path`, raising if absent."""
    candidates = sorted(_resilient_glob(dir_path, pattern), reverse=reverse)
    if not candidates:
        raise FileNotFoundError(
            f"{name} not found at {dir_path / pattern}. "
            "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
        )
    return candidates[0]


def find_first_glob_entry(
    dir_path: Path,
    patterns: tuple[str, ...],
    name: str,
    *,
    reverse: bool = True,
) -> Path:
    """Try multiple glob patterns in order; return the first matching directory or file."""
    for pattern in patterns:
        candidates = sorted(_resilient_glob(dir_path, pattern), reverse=reverse)
        if candidates:
            return candidates[0]
    raise FileNotFoundError(
        f"{name} not found under {dir_path} (patterns: {', '.join(patterns)}). "
        "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )


def find_executable_in_dir(
    base: Path,
    names: list[str],
    label: str,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> Path:
    """Find executable inside `base` or on `PATH` by trying candidate names."""
    for name in names:
        candidate = base / name
        if safe_exists(candidate):
            return candidate
        path_candidate = which_fn(name)
        if path_candidate:
            return Path(path_candidate)
    raise FileNotFoundError(
        f"{label} not found in {base}. Tried: {names}. "
        "Run install_tools.ps1 on Windows or install the native tool on PATH for macOS/Linux."
    )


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
                hits.sort(reverse=True)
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
    """Discover IDA Pro (`idat`/`idat64`/`ida`/`ida64`) and report its discovery source.

    Precedence:
    1. `REVERSELAB_IDA_EXE` (preserved even if nonexistent so callers surface invalid overrides)
    2. `IDA_HOME`
    3. `PATH`
    4. Windows Uninstall registry (when `include_registry=True`)
    5. Standard `ProgramFiles`/`ProgramFiles(x86)` `IDA*` or macOS `/Applications/IDA*.app`
    """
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
                    for entry in sorted(it, key=lambda e: e.name, reverse=True):
                        if fnmatch.fnmatch(entry.name, "IDA*") and not is_link_or_junction(entry):
                            homes.append((Path(entry.path), entry.name))
            except OSError:
                continue
    elif sys.platform == "darwin":
        apps = Path("/Applications")
        if safe_is_dir(apps):
            try:
                with os.scandir(apps) as it:
                    for entry in sorted(it, key=lambda e: e.name, reverse=True):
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
