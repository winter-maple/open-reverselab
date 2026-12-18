#!/usr/bin/env python3
"""Deterministic, redacted machine environment snapshot generator (`~/.open-reverselab/env/env.md`).

Replaces ad-hoc LLM shell improvisation with a fast (<3s), read-only parallel probe that
redacts sensitive environment variables *before* anything touches stdout or disk.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, UTC
import fnmatch
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

PROTOCOL_VERSION = 1
TTL_DAYS = 7
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.winlinks import is_link_or_junction, safe_is_dir, safe_is_file  # noqa: E402

SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL)", re.I)
SAFE_ENV_KEYS = (
    "JAVA_HOME",
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "PYTHONPATH",
    "GOPATH",
    "CARGO_HOME",
    "LANG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "REVERSELAB_DATA_ROOT",
    "REVERSELAB_TOOLS_ROOT",
    "REVERSELAB_STATIC_BACKEND",
    "REVERSELAB_IDA_EXE",
    "IDA_HOME",
    "ILSPYCMD_COMMAND",
    "TSHARK_COMMAND",
    "CAPINFOS_COMMAND",
    "WASM_OBJDUMP",
    "WASM2WAT",
)

DEV_TOOLS: tuple[tuple[str, list[str]], ...] = (
    ("python", [sys.executable, "--version"]),
    ("uv", ["uv", "--version"]),
    ("node", ["node", "--version"]),
    ("pnpm", ["pnpm", "--version"]),
    ("git", ["git", "--version"]),
    ("cargo", ["cargo", "--version"]),
    ("go", ["go", "version"]),
    ("java", ["java", "-version"]),
)

RE_TOOLS: tuple[tuple[str, tuple[str, ...], list[str]], ...] = (
    (
        "rz-bin",
        (
            "tools/windows/rizin/bin/rz-bin.exe",
            "tools/windows/rizin/rz-bin.exe",
            "tools/windows/rizin/*/bin/rz-bin.exe",
            "tools/windows/rizin/*/rz-bin.exe",
            "tools/windows/Cutter/rz-bin.exe",
            "tools/windows/Cutter/Cutter-*/rz-bin.exe",
            "tools/windows/Cutter/Cutter-*/Cutter-*/rz-bin.exe",
            "tools/windows/Cutter-*/Cutter-*/rz-bin.exe",
        ),
        ["-v"],
    ),
    ("diec", ("tools/windows/die/diec.exe",), ["--version"]),
    ("jadx", ("tools/android/jadx/bin/jadx.bat",), ["--version"]),
    ("apktool", ("tools/android/apktool/apktool.bat",), ["--version"]),
    ("frida", (), ["--version"]),
    ("sqlmap", ("tools/ctf-website/sqlmap/sqlmap.py",), ["--version"]),
)

FORMAT_ENGINES: tuple[tuple[str, str, str, list[str]], ...] = (
    ("ilspycmd", "ILSPYCMD_COMMAND", "ilspycmd", ["--version"]),
    ("tshark", "TSHARK_COMMAND", "tshark", ["--version"]),
    ("capinfos", "CAPINFOS_COMMAND", "capinfos", ["--version"]),
    ("wasm-objdump", "WASM_OBJDUMP", "wasm-objdump", ["--version"]),
    ("wasm2wat", "WASM2WAT", "wasm2wat", ["--version"]),
)

PY_RE_LIBS = ("pefile", "lief", "capstone", "keystone", "unicorn", "frida", "Crypto", "yara", "angr")


def env_file_path() -> Path:
    override = os.environ.get("REVERSELAB_ENV_DIR", "").strip()
    base = Path(override).expanduser() if override else (Path.home() / ".open-reverselab" / "env")
    return base / "env.md"


def is_fresh(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:600]
    except OSError:
        return False
    if not head.startswith("---"):
        return False
    ver_m = re.search(r"(?m)^protocol_version:\s*(\d+)\s*$", head)
    time_m = re.search(r"(?m)^probe_time:\s*(\S+)\s*$", head)
    if not ver_m or not time_m or int(ver_m.group(1)) != PROTOCOL_VERSION:
        return False
    try:
        ts = datetime.fromisoformat(time_m.group(1).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        return datetime.now(UTC) - ts <= timedelta(days=TTL_DAYS)
    except ValueError:
        return False


def _bounded_glob(base: Path, rel_pattern: str) -> list[Path]:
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


def _resolve_local_tool(patterns: tuple[str, ...]) -> Path | None:
    for rel in patterns:
        if "**" in rel:
            continue
        if any(ch in rel for ch in "*?["):
            for match in _bounded_glob(ROOT, rel):
                if safe_is_file(match):
                    return match
        else:
            cand = ROOT / rel
            if safe_is_file(cand):
                return cand
    return None


def _probe_ida() -> str:
    """Detect IDA Pro (`idat`/`idat64`/`ida`/`ida64`) without launching a GUI process."""
    override = os.environ.get("REVERSELAB_IDA_EXE", "").strip()
    if override:
        cand = Path(override).expanduser()
        if safe_is_file(cand):
            return f"可用 ({cand.name}, env:REVERSELAB_IDA_EXE)"
        return f"配置无效 ({cand.name or override}, env:REVERSELAB_IDA_EXE)"

    names = ["idat64.exe", "idat.exe", "ida64.exe", "ida.exe"] if os.name == "nt" else ["idat64", "idat", "ida64", "ida"]
    ida_home = os.environ.get("IDA_HOME", "").strip()
    if ida_home:
        home_dir = Path(ida_home).expanduser()
        for name in names:
            cand = home_dir / name
            if safe_is_file(cand):
                return f"可用 ({cand.name}, env:IDA_HOME)"

    for name in names:
        hit = shutil.which(name)
        if hit:
            return f"可用 ({Path(hit).name}, PATH)"

    candidate_dirs: list[Path] = []
    if os.name == "nt":
        for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
            raw = os.environ.get(env_key, "").strip()
            if not raw:
                continue
            base = Path(raw)
            if not safe_is_dir(base):
                continue
            try:
                with os.scandir(base) as it:
                    for entry in sorted(it, key=lambda e: e.name, reverse=True):
                        if fnmatch.fnmatch(entry.name, "IDA*") and not is_link_or_junction(entry):
                            candidate_dirs.append(Path(entry.path))
            except OSError:
                continue
    elif sys.platform == "darwin":
        apps = Path("/Applications")
        if safe_is_dir(apps):
            try:
                with os.scandir(apps) as it:
                    for entry in sorted(it, key=lambda e: e.name, reverse=True):
                        if fnmatch.fnmatch(entry.name, "IDA*.app") and not is_link_or_junction(entry):
                            candidate_dirs.append(Path(entry.path) / "Contents" / "MacOS")
            except OSError:
                pass

    for directory in candidate_dirs:
        for name in names:
            cand = directory / name
            if safe_is_file(cand):
                return f"可用 ({cand.name}, {directory.name})"

    return "未安装 (可选，静态分析自动回落 Ghidra)"


def _probe_env_or_path_tool(env_var: str, cmd_name: str, flags: list[str]) -> str:
    override = os.environ.get(env_var, "").strip()
    if override:
        cand = Path(override).expanduser()
        if safe_is_file(cand):
            return _run_short([str(cand), *flags])
        hit = shutil.which(override)
        if hit:
            return _run_short([hit, *flags])
        return f"配置无效 (env:{env_var})"
    return _run_short([cmd_name, *flags])


def _run_short(cmd: list[str], timeout: float = 2.5) -> str:
    exe = shutil.which(cmd[0]) if not Path(cmd[0]).is_file() else cmd[0]
    if not exe:
        return "未安装"
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([exe, *cmd[1:]], **kwargs)
        if proc.returncode != 0:
            return f"不可用 (exit={proc.returncode})"
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        first = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "")
        return first[:120] if first else "可用"
    except Exception:
        return "探测超时/不可用"


def _probe_adb_devices(adb_exe: str, timeout: float = 3.0) -> str:
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([adb_exe, "devices"], **kwargs)
        if proc.returncode != 0:
            return f"adb 异常 (exit={proc.returncode})"
        devices: list[str] = []
        for raw_line in (proc.stdout or "").splitlines():
            line = raw_line.strip()
            if not line or line.lower().startswith("list of devices") or line.startswith("*"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                devices.append(f"{parts[0]} ({parts[1]})")
            else:
                devices.append(line)
        if not devices:
            return "已连接 0 台设备"
        return f"已连接 {len(devices)} 台设备: {', '.join(devices[:5])}"
    except Exception:
        return "adb 探测超时/不可用"


def redact_env_value(name: str, value: str) -> str:
    if not value:
        return "未设置"
    if SECRET_NAME_RE.search(name):
        return "已设置(脱敏)"
    if name.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}:
        has_scheme = "://" in value
        probe = value if has_scheme else f"http://{value}"
        try:
            parts = urlsplit(probe)
            if "@" in parts.netloc:
                _, hostport = parts.netloc.rsplit("@", 1)
                redacted_netloc = f"***:***@{hostport}"
                rebuilt = urlunsplit((parts.scheme, redacted_netloc, parts.path, parts.query, parts.fragment))
                cleaned = rebuilt if has_scheme else rebuilt.removeprefix("http://")
            else:
                cleaned = value
        except ValueError:
            cleaned = "***:***@<redacted-proxy>"
        return f"已设置 ({cleaned})"
    return value


def collect_snapshot() -> str:
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = platform.node() or "unknown-host"

    disk_free_gb = "unknown"
    try:
        usage = shutil.disk_usage(ROOT)
        disk_free_gb = f"{usage.free / (1024 ** 3):.1f} GB free / {usage.total / (1024 ** 3):.1f} GB total"
    except OSError:
        pass

    with ThreadPoolExecutor(max_workers=8) as pool:
        dev_futures = {label: pool.submit(_run_short, cmd) for label, cmd in DEV_TOOLS}
        ida_future = pool.submit(_probe_ida)
        re_futures = {}
        for label, rel_patterns, flags in RE_TOOLS:
            local_cand = _resolve_local_tool(rel_patterns) if rel_patterns else None
            if local_cand is not None:
                if local_cand.suffix.lower() == ".py":
                    re_futures[label] = pool.submit(_run_short, [sys.executable, str(local_cand), *flags])
                else:
                    re_futures[label] = pool.submit(_run_short, [str(local_cand), *flags])
            else:
                re_futures[label] = pool.submit(_run_short, [label, *flags])
        format_futures = {
            label: pool.submit(_probe_env_or_path_tool, env_var, cmd_name, flags)
            for label, env_var, cmd_name, flags in FORMAT_ENGINES
        }
        ghidra_dirs: list[Path] = []
        common_dir = ROOT / "tools" / "common"
        if safe_is_dir(common_dir):
            try:
                with os.scandir(common_dir) as it:
                    ghidra_dirs = sorted(
                        (Path(entry.path) for entry in it if fnmatch.fnmatch(entry.name, "ghidra_*")),
                        key=lambda p: p.name,
                    )
            except OSError:
                ghidra_dirs = []
        adb_cand = ROOT / "tools" / "android" / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
        adb_exe = str(adb_cand) if safe_is_file(adb_cand) else (shutil.which("adb") or "")
        adb_future = pool.submit(_probe_adb_devices, adb_exe, 3.0) if adb_exe else None
        git_branch = pool.submit(_run_short, ["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"])

        dev_lines = [f"- **{k}**: {f.result()}" for k, f in dev_futures.items()]
        re_lines = [
            f"- **ida**: {ida_future.result()}",
            f"- **ghidra**: {ghidra_dirs[-1].name}" if ghidra_dirs else "- **ghidra**: 未在 tools/common 发现",
            *[f"- **{k}**: {f.result()}" for k, f in re_futures.items()],
            *[f"- **{k}**: {f.result()}" for k, f in format_futures.items()],
        ]
        adb_status = adb_future.result() if adb_future else "adb 未安装"
        branch = git_branch.result()

    py_libs = [
        f"- **{lib}**: {'已安装' if importlib.util.find_spec(lib) is not None else '未安装'}"
        for lib in PY_RE_LIBS
    ]

    env_lines = []
    for key in SAFE_ENV_KEYS:
        val = os.environ.get(key, "")
        if val:
            env_lines.append(f"- `{key}`: {redact_env_value(key, val)}")
    for key in sorted(os.environ):
        if SECRET_NAME_RE.search(key) and any(p in key.upper() for p in ("OPENAI", "ANTHROPIC", "GEMINI", "GITHUB", "REVERSELAB", "EXA", "SENTRY")):
            env_lines.append(f"- `{key}`: 已设置(脱敏)")

    return "\n".join(
        [
            "---",
            f"protocol_version: {PROTOCOL_VERSION}",
            f"probe_time: {now_iso}",
            f"host: {host}",
            "---",
            "",
            "# 本机环境快照 (open-reverseLab)",
            "",
            "## 系统",
            f"- **OS**: {platform.system()} {platform.release()} ({platform.version()})",
            f"- **Arch / CPU**: {platform.machine()} · cores={os.cpu_count() or '?'}",
            f"- **Disk ({ROOT.drive or '/'})**: {disk_free_gb}",
            "",
            "## 开发环境",
            *dev_lines,
            "",
            "## 逆向工具链",
            *re_lines,
            "",
            "## Python 逆向库",
            *py_libs,
            "",
            "## 设备",
            f"- **adb**: {adb_status}",
            "",
            "## 环境变量（脱敏）",
            *(env_lines or ["- （无关键变量设置）"]),
            "",
            "## 工作区",
            f"- **Root**: `{ROOT}`",
            f"- **Git Branch**: `{branch}`",
            "",
        ]
    )


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true", help="ignore 7-day TTL and re-probe immediately")
    ap.add_argument("--check", action="store_true", help="only report whether env.md is fresh without writing")
    args = ap.parse_args()

    target = env_file_path()
    fresh = is_fresh(target)
    if args.check:
        print(json.dumps({"env_path": str(target), "fresh": fresh, "exists": target.is_file()}, ensure_ascii=False))
        return 0 if fresh else 1

    if fresh and not args.force:
        print(json.dumps({"env_path": str(target), "status": "cached", "fresh": True}, ensure_ascii=False))
        return 0

    content = collect_snapshot()
    _atomic_write_text(target, content)
    print(json.dumps({"env_path": str(target), "status": "updated", "fresh": True}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
