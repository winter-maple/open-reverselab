#!/usr/bin/env python3
"""Deterministic, redacted machine environment snapshot generator (`~/.open-reverselab/env/env.md`).

Replaces ad-hoc LLM shell improvisation with a fast (<3s), read-only parallel probe that
redacts sensitive environment variables *before* anything touches stdout or disk.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

PROTOCOL_VERSION = 1
TTL_DAYS = 7
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.winlinks import safe_is_file  # noqa: E402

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
    "REVERSELAB_DATA_ROOT",
    "REVERSELAB_TOOLS_ROOT",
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
            "tools/windows/rizin/**/rz-bin.exe",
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
    ("adb", ("tools/android/platform-tools/adb.exe",), ["version"]),
    ("frida", (), ["--version"]),
    ("sqlmap", ("tools/ctf-website/sqlmap/sqlmap.py",), ["--version"]),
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
            ts = ts.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - ts <= timedelta(days=TTL_DAYS)
    except ValueError:
        return False


def _resolve_local_tool(patterns: tuple[str, ...]) -> Path | None:
    for rel in patterns:
        if any(ch in rel for ch in "*?["):
            try:
                matches = sorted(ROOT.glob(rel), reverse=True)
            except OSError:
                matches = []
            for match in matches:
                if safe_is_file(match):
                    return match
        else:
            cand = ROOT / rel
            if safe_is_file(cand):
                return cand
    return None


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
        cleaned = re.sub(r"://[^/@]+@", "://***:***@", value)
        return f"已设置 ({cleaned})"
    return value


def collect_snapshot() -> str:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = platform.node() or "unknown-host"

    disk_free_gb = "unknown"
    try:
        usage = shutil.disk_usage(ROOT)
        disk_free_gb = f"{usage.free / (1024 ** 3):.1f} GB free / {usage.total / (1024 ** 3):.1f} GB total"
    except OSError:
        pass

    with ThreadPoolExecutor(max_workers=8) as pool:
        dev_futures = {label: pool.submit(_run_short, cmd) for label, cmd in DEV_TOOLS}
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
        ghidra_dirs = sorted((ROOT / "tools" / "common").glob("ghidra_*")) if (ROOT / "tools" / "common").is_dir() else []
        adb_cand = ROOT / "tools" / "android" / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
        adb_exe = str(adb_cand) if adb_cand.is_file() else (shutil.which("adb") or "")
        adb_future = pool.submit(_probe_adb_devices, adb_exe, 3.0) if adb_exe else None
        git_branch = pool.submit(_run_short, ["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"])

        dev_lines = [f"- **{k}**: {f.result()}" for k, f in dev_futures.items()]
        re_lines = [
            f"- **ghidra**: {ghidra_dirs[-1].name}" if ghidra_dirs else "- **ghidra**: 未在 tools/common 发现",
            *[f"- **{k}**: {f.result()}" for k, f in re_futures.items()],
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
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    print(json.dumps({"env_path": str(target), "status": "updated", "fresh": True}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
