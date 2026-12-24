"""CTF challenge lifecycle, autopilot wrapper, CLI tool execution, and sqlmap tools."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from reverselab_core.manifest import resolve_manifest_path as _core_resolve_manifest_path
from reverselab_core.shell_safety import windows_cmd_unsafe_reason as _windows_cmd_unsafe_reason

from ...errors import ToolError
from ...paths import anchor_path, ensure_child_path, resolve_existing_under
from ...registry import _tool
from ...effects import READ_ONLY
from ...profiles import CTF_ONLY
from ...runner import CMD_METACHARS, reject_cmd_metachars as _runner_reject_cmd_metachars
from ...utils import slug


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


@_tool(audit=True, effects={'writes_filesystem': True, 'idempotent': False}, profiles=CTF_ONLY)
def ctf_new_challenge(name: str, url: str = "") -> dict[str, Any]:
    """创建新的 CTF 题目 case 目录，从模板初始化。"""
    safe_name = _safe_case_name(name)
    try:
        case_dir = ensure_child_path(_pkg().REVERSE_ROOT / "cases", safe_name, label="case dir")
    except Exception as e:
        return {"error": str(e)}
    template_dir = _pkg().REVERSE_ROOT / "templates" / "cases"

    if case_dir.exists():
        return {"error": f"case already exists: {case_dir}"}

    case_dir.mkdir(parents=True)

    if template_dir.exists():
        for f in template_dir.iterdir():
            if f.is_file():
                (case_dir / f.name).write_text(
                    f.read_text(encoding="utf-8", errors="replace"),
                    encoding="utf-8",
                )

    # Write links.md
    links = case_dir / "links.md"
    links.write_text(
        f"# {safe_name} Links\n\n"
        f"## URL\n{url}\n\n"
        f"## Board\nctf-website\n\n"
        f"## Quick Links\n"
        f"- Exports: `exports/ctf-website/{safe_name}/`\n"
        f"- Notes: `notes/ctf-website/{safe_name}/`\n"
        f"- Reports: `reports/ctf-website/{safe_name}/`\n",
        encoding="utf-8",
    )

    return {
        "case": _display_path(case_dir),
        "url": url,
        "links": _display_path(links),
    }


_CTF_AUTOPILOT_MIN_ACTIONS = 1
_CTF_AUTOPILOT_MAX_ACTIONS = 20
_CTF_AUTOPILOT_MIN_TIMEOUT = 1
_CTF_AUTOPILOT_MAX_TIMEOUT = 600


def _resolve_manifest_file(manifest_path: str) -> Path:
    if not manifest_path or not manifest_path.strip():
        raise ValueError("manifest_path is required")
    try:
        resolved = _core_resolve_manifest_path(manifest_path, _pkg().REVERSE_ROOT)
    except ValueError as exc:
        if "outside workspace root" not in str(exc):
            raise
        anchored = anchor_path(manifest_path)
        preliminary = _pkg().ensure_under(anchored, _pkg().ALLOWED_ROOTS, "manifest path")
        if preliminary.name != "ai_manifest.json":
            raise ValueError(f"expected ai_manifest.json, got: {preliminary}") from exc
        if _pkg().ensure_under is _pkg()._paths_ensure_under:
            resolved = resolve_existing_under(manifest_path, _pkg().ALLOWED_ROOTS, "manifest path")
        else:
            try:
                resolved = anchored.resolve(strict=True)
            except FileNotFoundError as fnf:
                raise ToolError(f"manifest path does not exist: {manifest_path}") from fnf
            resolved = _pkg().ensure_under(resolved, _pkg().ALLOWED_ROOTS, "manifest path")
    else:
        resolved = _pkg().ensure_under(resolved, _pkg().ALLOWED_ROOTS, "manifest path")
    if resolved.name != "ai_manifest.json":
        raise ValueError(f"expected ai_manifest.json, got: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"not a file: {resolved}")
    return resolved


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'accesses_network': True, 'idempotent': False},
    profiles=CTF_ONLY,
)
def ctf_autopilot_round(
    manifest_path: str,
    max_actions: int = 4,
    execute: bool = False,
    allow_network_cve: bool = False,
    timeout: int = 600,
) -> dict[str, Any]:
    """读取 Web CTF ai_manifest.json，执行一轮带 checkpoint 的 autopilot 计划/allowlist 动作。"""
    if not _pkg().CTF_AUTOPILOT.exists():
        return {"error": f"ctf_autopilot.py not found: {_pkg().CTF_AUTOPILOT}"}
    if isinstance(max_actions, bool) or isinstance(timeout, bool):
        return {"error": "max_actions and timeout must be integers"}
    try:
        resolved = _resolve_manifest_file(manifest_path)
    except Exception as e:
        return {"error": str(e)}

    clamped_actions = max(_CTF_AUTOPILOT_MIN_ACTIONS, min(max_actions, _CTF_AUTOPILOT_MAX_ACTIONS))
    clamped_timeout = max(_CTF_AUTOPILOT_MIN_TIMEOUT, min(timeout, _CTF_AUTOPILOT_MAX_TIMEOUT))

    cmd = [
        sys.executable,
        str(_pkg().CTF_AUTOPILOT),
        str(resolved),
        "--max-actions",
        str(clamped_actions),
        "--command-timeout",
        str(clamped_timeout),
    ]
    if execute:
        cmd.append("--execute")
    if allow_network_cve:
        cmd.append("--allow-network-cve")

    try:
        exit_code, stdout, stderr = _pkg()._runner_run(cmd, timeout=max(clamped_timeout + 30, 60))
    except subprocess.TimeoutExpired:
        return {"error": f"timeout after {clamped_timeout}s", "manifest": str(resolved)}

    try:
        payload: dict[str, Any] = json.loads(stdout)
    except json.JSONDecodeError:
        payload = {
            "stdout": stdout[-8192:],
            "stderr": stderr[-4096:],
        }
    payload.update(
        {
            "returncode": exit_code,
            "exit_code": exit_code,
            "stderr": stderr[-4096:],
        }
    )
    return payload


# ── CTF Tool Runner ──

_CTF_TOOL_MAP: dict[str, dict[str, Path]] = {
    "sqlmap": {
        "script": _pkg().CTF_TOOLS_DIR / "sqlmap" / "sqlmap.py",
        "wrapper": _pkg().BIN_DIR / "sqlmap.bat",
    },
    "dirsearch": {
        "script": _pkg().CTF_TOOLS_DIR / "dirsearch" / "dirsearch.py",
        "wrapper": _pkg().BIN_DIR / "dirsearch.bat",
    },
    "jwt_tool": {
        "script": _pkg().CTF_TOOLS_DIR / "jwt_tool" / "jwt_tool.py",
        "wrapper": _pkg().BIN_DIR / "jwt_tool.bat",
    },
    "tplmap": {
        "script": _pkg().CTF_TOOLS_DIR / "tplmap" / "tplmap.py",
        "wrapper": _pkg().BIN_DIR / "tplmap.bat",
    },
}


def _split_args(args: str) -> list[str]:
    """Split a user-supplied command line while preserving Windows backslashes and escaped quotes."""
    if not args:
        return []
    if "\\" in args:
        args = re.sub(r'\\(?!")', r"\\\\", args)
    return shlex.split(args, posix=True)


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(_pkg().REVERSE_ROOT))
    except ValueError:
        return str(path)


def _install_cmd() -> str:
    if os.name == "nt":
        return ".\\scripts\\misc\\install_tools.ps1 -CTF"
    return "Install the native CLI tool on PATH, or run scripts/misc/bootstrap.sh for core wrappers."


def _wrapper_candidates(wrapper_path: Path) -> list[Path]:
    if os.name == "nt" or wrapper_path.suffix.lower() not in {".bat", ".cmd"}:
        return [wrapper_path]
    return [wrapper_path.with_suffix(""), wrapper_path.with_suffix(".sh")]


# cmd.exe metacharacters shared with runner.py (keep `_CMD_METACHARS` /
# `_reject_cmd_metachars` module symbols for boundary tests and callers).
_CMD_METACHARS = CMD_METACHARS


def _reject_cmd_metachars(arg_list: list[str]) -> str | None:
    return _runner_reject_cmd_metachars(arg_list)


def _posix_sh_exe() -> str:
    """Return explicit POSIX sh rather than user's login $SHELL (which may be fish/csh/nologin)."""
    if Path("/bin/sh").exists():
        return "/bin/sh"
    return shutil.which("sh") or "/bin/sh"


def _tool_command(tool: str) -> tuple[list[str] | None, dict]:
    entry = _CTF_TOOL_MAP[tool]
    script_path = entry["script"]
    wrapper_path = entry["wrapper"]
    if script_path.exists():
        return [sys.executable, str(script_path)], {}
    for candidate in _pkg()._wrapper_candidates(wrapper_path):
        if candidate.exists():
            if candidate.suffix.lower() in {".bat", ".cmd"}:
                return [os.environ.get("COMSPEC", "cmd.exe"), "/c", str(candidate)], {
                    "warning": f"{tool} source script is missing; using wrapper fallback",
                    "via_cmd": True,
                }
            argv = [str(candidate)] if os.access(candidate, os.X_OK) else [_posix_sh_exe(), str(candidate)]
            return argv, {
                "warning": f"{tool} source script is missing; using POSIX wrapper fallback"
            }
    return None, {
        "error": f"{tool} not installed at {script_path}. "
        f"Run: {_install_cmd()}"
    }


def _run_ctf_tool_argv(tool: str, arg_list: list[str], args_display: str, timeout: int = 120) -> dict[str, Any]:
    if tool not in _CTF_TOOL_MAP:
        available = ", ".join(_CTF_TOOL_MAP)
        return {"error": f"unknown tool: {tool}. Available: {available}"}

    base_cmd, meta = _pkg()._tool_command(tool)
    if base_cmd is None:
        return meta

    cmd = base_cmd + arg_list
    env = os.environ.copy()
    env["PATH"] = str(_pkg().BIN_DIR) + os.pathsep + str(_pkg().CTF_TOOLS_DIR / "bin") + os.pathsep + env.get("PATH", "")

    if meta.get("via_cmd"):
        check_targets = arg_list
        if len(base_cmd) >= 3 and base_cmd[1].strip().lower() in {"/c", "/k"}:
            check_targets = [*base_cmd[2:], *arg_list]
        rejection = _reject_cmd_metachars(check_targets)
        if rejection:
            return {
                "tool": tool,
                "args": args_display,
                "error": f"refusing to run through cmd.exe: {rejection}. "
                f"Install the tool source under {_pkg().CTF_TOOLS_DIR} or run it directly.",
            }
    else:
        unsafe = _windows_cmd_unsafe_reason(cmd, search_path=env["PATH"])
        if unsafe is not None:
            _kind, rejection = unsafe
            return {
                "tool": tool,
                "args": args_display,
                "error": f"refusing to run through cmd.exe: {rejection}. "
                f"Install the tool source under {_pkg().CTF_TOOLS_DIR} or run it directly.",
            }
    try:
        exit_code, stdout, stderr = _pkg()._runner_run(cmd, timeout=max(1, timeout), env=env)
        return {
            "tool": tool,
            "args": args_display,
            "returncode": exit_code,
            "exit_code": exit_code,
            "stdout": stdout[-8192:],
            "stderr": stderr[-2048:],
            **meta,
        }
    except subprocess.TimeoutExpired:
        return {"tool": tool, "args": args_display, "error": f"timeout after {timeout}s"}
    except Exception as e:
        return {"tool": tool, "args": args_display, "error": str(e)}


@_tool(
    effects={'launches_process': True, 'executes_foreign_code': True, 'accesses_network': True, 'idempotent': False},
    profiles=CTF_ONLY,
)
def run_ctf_tool(tool: str, args: str, timeout: int = 120) -> dict[str, Any]:
    """运行 CTF 工具。tool: sqlmap/dirsearch/jwt_tool/tplmap。args: 命令行参数。

**执行第三方安全工具**，args 按 shell 词法切分后作为真实 argv 传给目标脚本
（Windows 上走 cmd 回退分支时会拒绝含 cmd 元字符的参数）。
工具会对**调用方指定的目标**发起真实网络请求 —— sqlmap 的注入探测、dirsearch 的目录爆破
都是主动扫描流量。只对 lab 内网 / 自建靶机使用。timeout 默认 120s，到时终止子进程。
stdout/stderr 原样返回，可能很大（受全局响应上限裁剪）。"""
    if tool not in _CTF_TOOL_MAP:
        available = ", ".join(_CTF_TOOL_MAP)
        return {"error": f"unknown tool: {tool}. Available: {available}"}
    if isinstance(timeout, bool) or timeout <= 0:
        return {"tool": tool, "args": args, "error": "timeout must be a positive integer"}

    try:
        arg_list = _split_args(args)
    except ValueError as e:
        return {"tool": tool, "args": args, "error": f"cannot parse args: {e}"}

    return _pkg()._run_ctf_tool_argv(tool, arg_list, args, timeout=timeout)


@_tool(effects=READ_ONLY, profiles=CTF_ONLY)
def ctf_tool_status() -> dict[str, Any]:
    """检查 CTF 工具安装状态。"""
    status = {}
    for name, entry in _CTF_TOOL_MAP.items():
        status[name] = {
            "script": _display_path(entry["script"]),
            "wrapper": _display_path(entry["wrapper"]),
            "wrapper_candidates": [
                _display_path(candidate)
                for candidate in _pkg()._wrapper_candidates(entry["wrapper"])
            ],
            "installed": entry["script"].exists(),
            "wrapper_installed": any(candidate.exists() for candidate in _pkg()._wrapper_candidates(entry["wrapper"])),
        }
    status["burp"] = _pkg().burp_status()
    return {"tools": status, "install_cmd": _install_cmd()}


def _safe_case_name(case_name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in (case_name or "")).strip("._")
    if not cleaned:
        return "default"
    return slug(cleaned)


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'may_discard_data': True, 'idempotent': False},
    profiles=CTF_ONLY,
)
def ctf_save_request(raw_request: str, case_name: str = "default", filename: str = "request.txt") -> dict[str, Any]:
    """保存 raw HTTP request 到 exports/ctf-website/<case>/requests，供 Burp Repeater/Intruder 或 sqlmap -r 使用。"""
    if not raw_request.strip():
        return {"error": "raw_request is required"}
    leaf = Path(filename or "request.txt").name
    safe_filename = slug(leaf)
    if not safe_filename.lower().endswith(".txt"):
        safe_filename += ".txt"
    request_dir = (_pkg().CTF_EXPORTS_DIR / _safe_case_name(case_name) / "requests").resolve()
    try:
        _pkg().ensure_under(request_dir, [_pkg().CTF_EXPORTS_DIR], "request output dir")
        request_path = _pkg().ensure_under(request_dir / safe_filename, [_pkg().CTF_EXPORTS_DIR], "request output path")
    except Exception as e:
        return {"error": str(e)}
    request_dir.mkdir(parents=True, exist_ok=True)
    normalized_req = raw_request.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    request_path.write_text(normalized_req, encoding="utf-8", newline="")
    return {
        "path": _display_path(request_path),
        "sqlmap_args": f'-r "{request_path}" --batch',
        "burp_note": "Import or paste this raw request into Burp Repeater/Intruder.",
    }


@_tool(
    audit=True,
    effects={'launches_process': True, 'executes_foreign_code': True, 'accesses_network': True, 'writes_filesystem': True, 'idempotent': False},
    profiles=CTF_ONLY,
)
def run_sqlmap_request(request_path: str, extra_args: str = "--batch", timeout: int = 300) -> dict[str, Any]:
    """用 sqlmap -r 运行已保存的 raw HTTP request。"""
    if isinstance(timeout, bool) or timeout <= 0:
        return {"error": "timeout must be a positive integer"}
    try:
        anchored = anchor_path(request_path)
        _pkg().ensure_under(anchored, _pkg().ALLOWED_ROOTS, "request path")
        resolved = anchored.resolve(strict=True)
        _pkg().ensure_under(resolved, _pkg().ALLOWED_ROOTS, "request path")
    except Exception as e:
        return {"error": str(e)}
    if not resolved.is_file():
        return {"error": f"request path is not a file: {resolved}"}
    try:
        extra_arg_list = _split_args(extra_args)
    except ValueError as e:
        return {"tool": "sqlmap", "args": extra_args, "error": f"cannot parse extra_args: {e}"}
    args_display = f'-r "{resolved}" {extra_args}'.strip()
    return _pkg()._run_ctf_tool_argv("sqlmap", ["-r", str(resolved), *extra_arg_list], args_display, timeout=timeout)

