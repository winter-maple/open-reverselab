#!/usr/bin/env python3
"""Deterministic, redacted machine environment snapshot generator (`~/.open-reverselab/env/env.md`).

Replaces ad-hoc LLM shell improvisation with a fast (<3s), read-only parallel probe that
redacts sensitive environment variables *before* anything touches stdout or disk.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, UTC
import importlib.util
import json
import locale
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROTOCOL_VERSION = 1
TTL_DAYS = 7
DEFAULT_PROBE_TIMEOUT = 8.0 if os.name == "nt" else 4.0
DEFAULT_ADB_TIMEOUT = 5.0 if os.name == "nt" else 3.0
DEFAULT_MAX_WORKERS = 6 if os.name == "nt" else 8
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.toolchain import (  # noqa: E402
    bounded_glob as _bounded_glob,
    describe_ida_executable,
    find_android_platform_tools,
    find_diec_exe,
    find_ghidra,
    find_rizin_exe,
    resolve_tool_by_id,
)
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

# Tool specs: (label, optional registry_id_or_patterns, probe_flags).
# Discovery delegates to `reverselab_core.toolchain` / `tools/ai-tool-registry.json`
# rather than maintaining hardcoded duplicate globs here.
RE_TOOLS: tuple[tuple[str, tuple[str, ...], list[str]], ...] = (
    ("rz-bin", (), ["-v"]),
    ("diec", (), ["--version"]),
    ("jadx", ("android.jadx",), ["--version"]),
    ("apktool", ("android.apktool",), ["--version"]),
    ("frida", (), ["--version"]),
    ("sqlmap", ("ctf.sqlmap",), ["--version", "--non-interactive"]),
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
        delta = datetime.now(UTC) - ts
        return timedelta(minutes=-5) <= delta <= timedelta(days=TTL_DAYS)
    except ValueError:
        return False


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


def _resolve_re_tool(label: str, hints: tuple[str, ...]) -> Path | None:
    if label == "rz-bin":
        try:
            cand = find_rizin_exe(
                ["rz-bin.exe", "rz-bin"] if os.name == "nt" else ["rz-bin"],
                "rz-bin",
                reverse_root=ROOT,
                which_fn=shutil.which,
            )
            return cand if safe_is_file(cand) else None
        except FileNotFoundError:
            return None
    if label == "diec":
        cand = find_diec_exe(ROOT, which_fn=shutil.which)
        return cand if safe_is_file(cand) else None
    path_hints: list[str] = []
    for hint in hints:
        if "/" not in hint and "\\" not in hint and "." in hint:
            resolved = resolve_tool_by_id(hint, ROOT)
            if resolved is not None and safe_is_file(resolved):
                return resolved
            continue
        path_hints.append(hint)
    return _resolve_local_tool(tuple(path_hints)) if path_hints else None


_JAVA_VERSION_RE = re.compile(r'version\s+"(\d+)(?:\.(\d+))?|openjdk\s+(\d+)', re.I)


def _read_ghidra_java_min(ghidra_root: Path) -> str:
    props = ghidra_root / "Ghidra" / "application.properties"
    try:
        if not props.is_file():
            return ""
        text = props.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("application.java.min="):
            return line.split("=", 1)[1].strip()
    return ""


def _parse_java_major(java_line: str) -> int | None:
    match = _JAVA_VERSION_RE.search(java_line or "")
    if not match:
        return None
    if match.group(3):
        return int(match.group(3))
    major = int(match.group(1))
    if major == 1 and match.group(2):
        return int(match.group(2))
    return major


def _probe_ida() -> str:
    """Detect IDA Pro (`idat`/`idat64`/`ida`/`ida64`) via shared `reverselab_core.toolchain`."""
    cand, source = describe_ida_executable(which_fn=shutil.which)
    if cand is None:
        return "未安装 (可选，静态分析自动回落 Ghidra)"
    if safe_is_file(cand):
        return f"可用 ({cand.name}, {source})"
    return f"配置无效 ({cand.name or cand}, {source})"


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


def _decode_output(data: bytes | str | None) -> str:
    if not data:
        return ""
    if isinstance(data, str):
        return data
    for encoding in ("utf-8", locale.getpreferredencoding(False)):
        if not encoding:
            continue
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _run_short(cmd: list[str], timeout: float = DEFAULT_PROBE_TIMEOUT) -> str:
    if not cmd or not cmd[0]:
        return "未安装"
    exe = shutil.which(cmd[0]) if not Path(cmd[0]).is_file() else cmd[0]
    if not exe and cmd[0] == "java":
        java_home = os.environ.get("JAVA_HOME", "").strip()
        if java_home:
            cand = Path(java_home).expanduser() / "bin" / ("java.exe" if os.name == "nt" else "java")
            if safe_is_file(cand):
                exe = str(cand)
    if not exe:
        return "未安装"
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([exe, *cmd[1:]], **kwargs)
        stdout = _decode_output(proc.stdout)
        stderr = _decode_output(proc.stderr)
        if proc.returncode != 0:
            return f"不可用 (exit={proc.returncode})"
        combined = (stdout + "\n" + stderr).strip()
        first = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "")
        return first[:120] if first else "可用"
    except subprocess.TimeoutExpired:
        return "探测超时"
    except Exception:
        return "探测超时/不可用"


def _probe_adb_devices(adb_exe: str, timeout: float = DEFAULT_ADB_TIMEOUT) -> str:
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([adb_exe, "devices"], **kwargs)
        if proc.returncode != 0:
            return f"adb 异常 (exit={proc.returncode})"
        devices: list[str] = []
        for raw_line in _decode_output(proc.stdout).splitlines():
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
        scheme, rest = value.split("://", 1) if has_scheme else ("http", value)
        if "@" in rest:
            # Fail-closed across all unencoded userinfo characters ('@', '/', '#', '?'):
            # strip everything before the last '@' so partial credentials can never leak.
            _, host_tail = rest.rsplit("@", 1)
            redacted = f"***:***@{host_tail}"
            cleaned = f"{scheme}://{redacted}" if has_scheme else redacted
        else:
            cleaned = value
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

    with ThreadPoolExecutor(max_workers=DEFAULT_MAX_WORKERS) as pool:
        dev_futures = {label: pool.submit(_run_short, cmd) for label, cmd in DEV_TOOLS}
        ida_future = pool.submit(_probe_ida)
        re_futures = {}
        for label, rel_patterns, flags in RE_TOOLS:
            local_cand = _resolve_re_tool(label, rel_patterns)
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
        ghidra_root, ghidra_headless = find_ghidra(ROOT, which_fn=shutil.which)
        ghidra_line = (
            f"- **ghidra**: {ghidra_root.name}"
            if safe_is_file(ghidra_headless)
            else "- **ghidra**: 未在 tools/common 或 PATH 发现"
        )
        _pt_dir, adb_cand = find_android_platform_tools(ROOT, which_fn=shutil.which)
        adb_exe = str(adb_cand) if safe_is_file(adb_cand) else ""
        adb_future = pool.submit(_probe_adb_devices, adb_exe, DEFAULT_ADB_TIMEOUT) if adb_exe else None
        git_branch = pool.submit(_run_short, ["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"])

        dev_results = {k: f.result() for k, f in dev_futures.items()}
        dev_lines = [f"- **{k}**: {v}" for k, v in dev_results.items()]
        if safe_is_file(ghidra_headless):
            java_min = _read_ghidra_java_min(ghidra_root)
            host_java = _parse_java_major(dev_results.get("java", ""))
            if java_min.isdigit() and host_java is not None and host_java < int(java_min):
                ghidra_line = f"- **ghidra**: {ghidra_root.name} (需 JDK >= {java_min}，当前 JDK {host_java})"
        re_lines = [
            f"- **ida**: {ida_future.result()}",
            ghidra_line,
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
            "# 本机环境快照 (open-reverselab)",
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
