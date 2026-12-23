"""Burp Suite JAR discovery, status, argument validation, and launcher tools."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from ...errors import ToolError
from ...paths import anchor_path, is_root_itself
from ...registry import _tool
from ...effects import READ_ONLY
from ...profiles import CTF_ONLY
from ._ctf import _display_path, _split_args


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


def _find_burp_jars() -> list[Path]:
    jars: list[Path] = []
    for pattern in ("burpsuite*.jar", "burp*.jar"):
        jars.extend(p for p in _pkg().BURP_DIR.glob(pattern) if p.is_file())
    return sorted(set(jars), key=lambda p: (p.stat().st_mtime, p.name), reverse=True)


@_tool(effects=READ_ONLY, profiles=CTF_ONLY)
def burp_status() -> dict[str, Any]:
    """检查 Burp Suite JAR、wrapper 和默认代理状态；不启动 GUI。"""
    jars = _find_burp_jars()
    wrapper_candidates = _pkg()._wrapper_candidates(_pkg().BIN_DIR / "burp.bat")
    wrapper = next((cand for cand in wrapper_candidates if cand.exists()), wrapper_candidates[0])
    return {
        "installed": bool(jars),
        "wrapper_installed": wrapper.exists(),
        "wrapper": _display_path(wrapper),
        "jars": [
            {
                "path": _display_path(jar),
                "size": jar.stat().st_size,
            }
            for jar in jars
        ],
        "proxy": "http://127.0.0.1:8080",
        "install_note": "Download Burp Community/Professional JAR from PortSwigger into tools/ctf-website/burp/.",
    }


_BURP_NO_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-h",
        "--help",
        "-v",
        "--version",
        "--diagnostics",
        "--disable-extensions",
        "--disable-auto-update",
        "--unpause-spider-and-scanner",
        "--use-defaults",
    }
)
_BURP_PATH_FLAGS: frozenset[str] = frozenset(
    {
        "--project-file",
        "--config-file",
        "--user-config-file",
    }
)


def _validate_burp_extra_args(arg_list: list[str]) -> list[str]:
    validated: list[str] = []
    idx = 0
    while idx < len(arg_list):
        arg = arg_list[idx]
        stripped = arg.strip()
        if not stripped:
            idx += 1
            continue
        flag_low = stripped.lower()
        if flag_low in _BURP_NO_VALUE_FLAGS:
            validated.append(stripped)
            idx += 1
            continue
        if "=" in stripped:
            flag, raw_val = stripped.split("=", 1)
            key = flag.strip().lower()
            if key in _BURP_PATH_FLAGS:
                val = raw_val.strip()
                if not val:
                    raise ToolError(f"Burp flag {flag!r} requires a path value")
                resolved = _pkg().ensure_under(anchor_path(val), _pkg().ALLOWED_ROOTS, f"burp {key}")
                if is_root_itself(resolved, _pkg().ALLOWED_ROOTS):
                    raise ToolError(f"refusing to pass workspace root itself to Burp {key}: {resolved}")
                validated.append(f"{key}={resolved}")
                idx += 1
                continue
            raise ToolError(f"refusing forbidden Burp extra_args flag {arg!r}")
        if flag_low in _BURP_PATH_FLAGS:
            if idx + 1 >= len(arg_list) or not arg_list[idx + 1].strip():
                raise ToolError(f"Burp flag {stripped!r} requires a path value")
            val = arg_list[idx + 1].strip()
            resolved = _pkg().ensure_under(anchor_path(val), _pkg().ALLOWED_ROOTS, f"burp {flag_low}")
            if is_root_itself(resolved, _pkg().ALLOWED_ROOTS):
                raise ToolError(f"refusing to pass workspace root itself to Burp {flag_low}: {resolved}")
            validated.extend([flag_low, str(resolved)])
            idx += 2
            continue
        raise ToolError(
            f"refusing forbidden Burp extra_args argument {arg!r}; "
            "allowed flags: --help, --version, --diagnostics, --disable-extensions, "
            "--disable-auto-update, --unpause-spider-and-scanner, --use-defaults, "
            "--project-file, --config-file, --user-config-file (paths must stay inside allowed roots)"
        )
    return validated


@_tool(
    effects={'launches_process': True, 'executes_foreign_code': True, 'idempotent': False},
    profiles=CTF_ONLY,
)
def burp_launch(extra_args: str = "", launch: bool = False) -> dict[str, Any]:
    """生成或可选启动 Burp Suite。默认 launch=False，只返回命令，不弹 GUI。"""
    jars = _find_burp_jars()
    if not jars:
        return {
            "error": f"Burp Suite JAR not found under {_pkg().BURP_DIR}. "
            "Download from PortSwigger and place burpsuite*.jar there."
        }
    try:
        arg_list = _split_args(extra_args)
    except ValueError as e:
        return {"error": f"cannot parse extra_args: {e}"}
    try:
        arg_list = _validate_burp_extra_args(arg_list)
    except ToolError as e:
        return {"error": str(e)}
    cmd = ["java", "-jar", str(jars[0]), *arg_list]
    response: dict[str, Any] = {
        "jar": _display_path(jars[0]),
        "command": cmd,
        "proxy": "http://127.0.0.1:8080",
        "launched": False,
    }
    if launch:
        pid = _pkg()._runner_launch(cmd, visible=True, cwd=_pkg().REVERSE_ROOT)
        response.update({"launched": True, "pid": pid})
    return response
