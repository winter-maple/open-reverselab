"""adb/shell 执行层：root su 方言记忆、mumu 回退，及三个发现类公开工具。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from ... import config as _config
from ...errors import ToolError
from ...paths import check_tool
from ...registry import _tool
from ...effects import READS_WITH_PROCESS
from ...profiles import ANDROID_CORE
from ...runner import run
from ._mumu_cli import _mumu_cli, _mumu_vmindex
from ._serial import _candidate_serials, _is_default_mumu_serial, _mumu_info, _serial, _tcp_open

ADB_EXE: Path | None = None


def _adb_exe() -> Path:
    return ADB_EXE if ADB_EXE is not None else _config.get_adb_exe()


def _online_adb_serials() -> list[str]:
    """已由 adb server 直接托管且 state=device 的 serial 列表。"""
    code, stdout, stderr = _adb(["devices"], timeout=20, check=False)
    serials: list[str] = []
    for line in stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials


# Device `su` dialects differ: toybox/MuMu su takes `su -c "cmd"`, while AOSP
# su is `su [WHO [COMMAND...]]` and parses `-c` as a target user name. Try the
# last known-good form first, then fall through the rest, and remember whichever
# one actually produced root.
_ROOT_SU_DIALECTS: dict[str, str] = {}
_ROOT_SU_DIALECTS_LOCK = threading.Lock()


_ROOT_SU_DIALECTS_ORDER = ("su_c", "su_who", "su_root_c")


def _root_shell_candidates(command: str, serial: str = "") -> list[tuple[str, str]]:
    """Return (dialect_name, shell_command) pairs, best-known dialect first."""
    key = serial.strip() or _serial("")
    with _ROOT_SU_DIALECTS_LOCK:
        preferred = _ROOT_SU_DIALECTS.get(key)
    order = list(_ROOT_SU_DIALECTS_ORDER)
    # 显式收窄 str | None：`preferred in order` 不会让类型检查器收窄，
    # pyrefly 会报 list.remove/insert 收到 str | None。语义与原来一致
    # （None in order 本就是 False）。
    if preferred is not None and preferred in order:
        order.remove(preferred)
        order.insert(0, preferred)
    quoted = _sh_quote(command)
    forms = {
        "su_c": f"su -c {quoted}",
        "su_who": f"su 0 sh -c {quoted}",
        "su_root_c": f"su root -c {quoted}",
    }
    return [(name, forms[name]) for name in order]


def _is_su_dialect_error(stderr: str) -> bool:
    text = (stderr or "").lower()
    return "invalid uid/gid" in text or "failed to exec" in text or ("not found" in text and "su" in text)


def _is_adb_transport_error(stderr: str) -> bool:
    text = (stderr or "").lower()
    return any(
        marker in text
        for marker in (
            "device offline",
            "no devices/emulators found",
            "more than one device",
            "protocol fault",
            "closed",
        )
    ) or ("device " in text and " not found" in text)


_ADB_GLOBAL_COMMANDS: frozenset[str] = frozenset(
    {
        "devices",
        "start-server",
        "kill-server",
        "connect",
        "disconnect",
        "version",
        "help",
        "reconnect",
        "pair",
        "mdns",
        "keygen",
        "host-features",
    }
)


def _needs_device_serial(args: list[str]) -> bool:
    if not args:
        return False
    first = args[0].strip().lower()
    if not first or first in _ADB_GLOBAL_COMMANDS:
        return False
    if first in {"-s", "-d", "-e", "-t"}:
        return False
    return True


def _adb(args: list[str], serial: str = "", timeout: int = 60, check: bool = True) -> tuple[int, str, str]:
    adb = _adb_exe()
    check_tool(adb, "adb")
    cmd = [str(adb)]
    if _needs_device_serial(args):
        cmd.extend(["-s", _serial(serial)])
    cmd.extend(args)
    code, stdout, stderr = run(cmd, timeout=max(5, timeout))
    if check and code != 0:
        raise ToolError(f"adb command failed: returncode={code}; stderr={stderr or stdout}")
    return code, stdout, stderr


def _shell(
    command: str,
    serial: str = "",
    as_root: bool = False,
    timeout: int = 30,
    check: bool = True,
) -> dict[str, Any]:
    code = 0
    stdout = ""
    stderr = ""
    inner_command_failed = False
    try:
        if as_root:
            for dialect, candidate in _root_shell_candidates(command, serial=serial):
                code, stdout, stderr = _adb(["shell", candidate], serial=serial, timeout=timeout, check=False)
                if code == 0:
                    with _ROOT_SU_DIALECTS_LOCK:
                        _ROOT_SU_DIALECTS[serial.strip() or _serial("")] = dialect
                    break
                diag = stderr or stdout
                if _is_adb_transport_error(diag):
                    raise ToolError(f"adb command failed: returncode={code}; stderr={diag}")
                if not _is_su_dialect_error(diag):
                    inner_command_failed = True
                    break
            else:
                raise ToolError(f"root shell failed: returncode={code}; stderr={stderr or stdout}")
        else:
            code, stdout, stderr = _adb(["shell", command], serial=serial, timeout=timeout, check=check)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        wrapped = _su_cmd(command) if as_root else command
        code, stdout, stderr = _mumu_cli(
            ["sh", "--vmindex", _mumu_vmindex(), "--cmd", wrapped],
            timeout=timeout,
            check=check,
        )
    if inner_command_failed and check and code != 0:
        raise ToolError(f"root shell command failed: returncode={code}; stderr={stderr or stdout}")
    return {
        "command": command,
        "as_root": as_root,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
    }


def _sh_quote(value: str) -> str:
    """POSIX single-quote a string for embedding in a shell command.

    Wrapping in double quotes (the old approach) still expands `$(...)` and
    backticks inside, so a remote path was an injection vector. Single quotes
    suppress all expansion; the only character needing care is `'` itself,
    escaped as `'\\''` (close, escaped quote, reopen).
    """
    return "'" + value.replace("'", "'\\''") + "'"


def _su_cmd(inner: str) -> str:
    """Wrap a command for `su -c`, quoting the payload so the outer shell
    passes it through verbatim instead of interpreting it."""
    return f"su -c {_sh_quote(inner)}"


def _shell_stdout(
    command: str,
    serial: str = "",
    as_root: bool = False,
    timeout: int = 30,
    check: bool = True,
) -> str:
    return _shell(command, serial=serial, as_root=as_root, timeout=timeout, check=check).get("stdout", "")


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
def android_mumu_instance_info(serial: str = "") -> dict[str, Any]:
    """读取 MuMu 当前实例状态、候选 serial 和 adb 可达性。"""
    adb_devices = android_adb_devices()
    info = adb_devices.get("mumu_info") if isinstance(adb_devices.get("mumu_info"), dict) else _mumu_info()
    candidates = _candidate_serials(serial, mumu_info=info)
    candidate_status = [{"serial": item, "tcp_open": _tcp_open(item)} for item in candidates]
    explicit = serial.strip()
    if explicit:
        resolved = explicit
    else:
        resolved = next((row["serial"] for row in candidate_status if row["tcp_open"]), candidates[0])
    return {
        "vmindex": _mumu_vmindex(),
        "resolved_serial": resolved,
        "candidate_serials": candidate_status,
        "mumu_info": info,
        "adb_devices": adb_devices,
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
def android_adb_connect(serial: str = "") -> dict[str, Any]:
    """连接 MuMu/Android ADB 端点；默认使用 MuMu 当前实例 serial。"""
    attempts = []
    last_stdout = ""
    last_stderr = ""
    resolved = _serial(serial)
    # AVD 与真机由 adb server 直接托管，不需要（也不该）走 `adb connect`：旧实现
    # 无条件连 TCP 端点，对 emulator-5554 会先白等 20s 超时，再往 adb server 里塞一个
    # offline 垃圾 transport，污染后续所有 `-s emulator-5554` 命令。
    explicit = serial.strip()
    online = _online_adb_serials()
    managed = explicit if explicit in online else (resolved if resolved in online else "")
    if managed:
        return {
            "serial": managed,
            "resolved_serial": resolved,
            "connected": True,
            "already_connected": True,
            "returncode": 0,
            "stdout": f"{managed} is already managed by adb (state=device); no connect needed",
            "stderr": "",
            "attempts": attempts,
            "online_devices": online,
            "mumu_info": _mumu_info(),
        }
    targets = [explicit] if explicit else _candidate_serials("")
    for candidate in targets:
        tcp_open = _tcp_open(candidate)
        attempt: dict[str, Any] = {"serial": candidate, "tcp_open": tcp_open}
        if not tcp_open:
            attempt["skipped"] = True
            attempt["reason"] = "tcp port closed"
            attempts.append(attempt)
            continue
        code, stdout, stderr = _adb(["connect", candidate], timeout=20, check=False)
        attempt.update({"returncode": code, "stdout": stdout, "stderr": stderr})
        attempts.append(attempt)
        last_stdout = stdout
        last_stderr = stderr
        if code == 0 and ("connected" in stdout.lower() or "already connected" in stdout.lower()):
            return {
                "serial": candidate,
                "resolved_serial": resolved,
                "connected": True,
                "returncode": code,
                "stdout": stdout,
                "stderr": stderr,
                "attempts": attempts,
                "mumu_info": _mumu_info(),
            }
    return {
        "serial": resolved,
        "resolved_serial": resolved,
        "connected": False,
        "returncode": 1,
        "stdout": last_stdout,
        "stderr": last_stderr,
        "attempts": attempts,
        "mumu_info": _mumu_info(),
        "warning": "No reachable MuMu adb endpoint was found; CLI-based shell/app controls may still work.",
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
def android_adb_devices() -> dict[str, Any]:
    """列出当前 adb devices -l。"""
    code, stdout, stderr = _adb(["devices", "-l"], timeout=20, check=True)
    devices = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices attached"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        item = {
            "serial": parts[0],
            "state": parts[1],
        }
        for token in parts[2:]:
            if ":" in token:
                key, value = token.split(":", 1)
                item[key] = value
        devices.append(item)
    info = _mumu_info()
    candidates = _candidate_serials("", mumu_info=info)
    candidate_status = [{"serial": item, "tcp_open": _tcp_open(item)} for item in candidates]
    resolved = next((row["serial"] for row in candidate_status if row["tcp_open"]), candidates[0])
    return {
        "returncode": code,
        "stderr": stderr,
        "devices": devices,
        "device_count": len(devices),
        "resolved_serial": resolved,
        "candidate_serials": candidate_status,
        "mumu_info": info,
    }
