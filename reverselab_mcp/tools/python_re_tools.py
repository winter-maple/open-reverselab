from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .. import config as _config
from ..audit import append_audit, audit_log_path
from ..errors import ToolError
from ..runner import run
from ..registry import _tool
from ..effects import READS_WITH_IDEMPOTENT_PROCESS
from ..profiles import OPS_ONLY

HOST_PYTHON_EXE: Path | None = None


def _host_python_exe() -> Path:
    return HOST_PYTHON_EXE if HOST_PYTHON_EXE is not None else _config.get_host_python_exe()


PACKAGE_MAP = {
    "lief": ("lief",),
    "frida": ("frida",),
    "angr": ("angr",),
    "capstone": ("capstone",),
    "keystone": ("keystone-engine",),
    "unicorn": ("unicorn",),
}


def _normalize_tool_id(tool_id: str) -> str:
    normalized = tool_id.strip().lower()
    if normalized not in PACKAGE_MAP:
        known = ", ".join(sorted(PACKAGE_MAP))
        raise ToolError(f"unknown tool_id: {tool_id}; known tool ids: {known}")
    return normalized


def _run_host_python_json(source: str) -> dict[str, Any]:
    host_py = _host_python_exe()
    if not host_py.exists():
        raise ToolError(f"host python not found: {host_py}")
    code, stdout, stderr = run([str(host_py), "-c", source], timeout=180)
    if code != 0:
        raise ToolError(f"host python failed: returncode={code}; stderr={stderr or stdout}")
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ToolError(f"host python returned non-JSON output: {stdout}") from exc
    if not isinstance(value, dict):
        raise ToolError(f"host python returned unexpected payload: {type(value).__name__}")
    return value


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=OPS_ONLY)
def python_re_tool_status() -> dict[str, Any]:
    """检查 LIEF/Frida/angr/capstone/keystone 等 Python 逆向库是否已安装。"""
    payload = {
        "package_map": {tool_id: list(packages) for tool_id, packages in PACKAGE_MAP.items()},
    }
    script = f"""
import importlib.util, json, sys
payload = {json.dumps(payload, ensure_ascii=False)}
tools = []
for tool_id, packages in sorted(payload["package_map"].items()):
    tools.append({{"tool_id": tool_id, "packages": packages, "installed": bool(importlib.util.find_spec(tool_id))}})
print(json.dumps({{"python_executable": sys.executable, "tools": tools, "installed_count": sum(1 for item in tools if item["installed"])}}, ensure_ascii=False))
"""
    return _run_host_python_json(script)


@_tool(
    effects={'writes_filesystem': True, 'launches_process': True, 'accesses_network': True, 'idempotent': False},
    profiles=OPS_ONLY,
)
def python_re_tool_install(tool_id: str, version: str = "", user_scope: bool = True, timeout: int = 600) -> dict[str, Any]:
    """按 allowlist 安装 Python 逆向库，例如 lief、frida、angr。"""
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    normalized = _normalize_tool_id(tool_id)
    host_py = _host_python_exe()
    if not host_py.exists():
        raise ToolError(f"host python not found: {host_py}")
    cleaned_version = version.strip()
    if cleaned_version and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", cleaned_version):
        raise ToolError(f"invalid version specifier: {version!r}")
    packages = [f"{pkg}=={cleaned_version}" if cleaned_version else pkg for pkg in PACKAGE_MAP[normalized]]
    args = [str(host_py), "-m", "pip", "install"]
    if user_scope:
        args.append("--user")
    args.extend(packages)
    code, stdout, stderr = run(args, timeout=max(30, timeout))
    if code != 0:
        raise ToolError(f"pip install failed: returncode={code}; stderr={stderr or stdout}")
    audit_record = append_audit(
        {
            "action": "python_re_tool_install",
            "status": "ok",
            "tool_id": normalized,
            "packages": packages,
            "user_scope": user_scope,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "tool_id": normalized,
        "packages": packages,
        "user_scope": user_scope,
        "python_executable": str(host_py),
        "stdout": stdout,
        "stderr": stderr,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=OPS_ONLY)
def python_re_tool_version(tool_id: str) -> dict[str, Any]:
    """查询指定 Python 逆向库的版本和模块路径。"""
    normalized = _normalize_tool_id(tool_id)
    dist_name = PACKAGE_MAP[normalized][0]
    script = f"""
import importlib, importlib.metadata, importlib.util, json, pathlib, sys
tool_id = {json.dumps(normalized, ensure_ascii=False)}
dist_name = {json.dumps(dist_name, ensure_ascii=False)}
if not importlib.util.find_spec(tool_id):
    print(json.dumps({{"error": f"module is not installed: {{tool_id}}"}}))
    raise SystemExit(0)
module = importlib.import_module(tool_id)
try:
    version = importlib.metadata.version(dist_name)
except Exception:
    raw_ver = getattr(module, "__version__", "")
    version = raw_ver if isinstance(raw_ver, str) else ""
module_path = getattr(module, "__file__", "")
print(json.dumps({{"tool_id": tool_id, "version": str(version), "module_path": str(pathlib.Path(module_path).resolve()) if module_path else "", "python_executable": sys.executable}}, ensure_ascii=False))
"""
    result = _run_host_python_json(script)
    if "error" in result:
        raise ToolError(str(result["error"]))
    return result
