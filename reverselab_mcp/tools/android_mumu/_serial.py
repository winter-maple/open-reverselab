"""MuMu/Android serial 发现：候选组装、TCP 可达性探测、最终解析。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import json
import re
import socket
from typing import Any

from ...config import MUMU_DEFAULT_SERIAL
from ...errors import ToolError
from ._mumu_cli import _mumu_cli, _mumu_cli_available, _mumu_vmindex

_ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _validate_serial_value(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _ADB_SERIAL_RE.fullmatch(cleaned):
        raise ToolError(f"invalid ADB device serial: {value!r}")
    return cleaned


def _mumu_info() -> dict[str, Any]:
    try:
        _, stdout, _ = _mumu_cli(["info", "--vmindex", _mumu_vmindex()], timeout=20, check=True)
        value = json.loads(stdout)
        if isinstance(value, dict):
            return value
    except Exception:
        pass
    return {}


def _candidate_serials(serial: str = "", mumu_info: dict[str, Any] | None = None) -> list[str]:
    candidates: list[str] = []
    if serial.strip():
        candidates.append(serial.strip())
    info = _mumu_info() if mumu_info is None else mumu_info
    adb_port = info.get("adb_port")
    if isinstance(adb_port, int) and adb_port > 0:
        candidates.append(f"127.0.0.1:{adb_port}")
    candidates.extend([MUMU_DEFAULT_SERIAL, "127.0.0.1:5555"])
    deduped: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def _tcp_open(serial: str, timeout_seconds: float = 0.5) -> bool:
    if ":" not in serial:
        return False
    host, port_text = serial.rsplit(":", 1)
    try:
        port = int(port_text)
    except ValueError:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_seconds)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _serial(serial: str = "", candidates: list[str] | None = None) -> str:
    explicit = serial.strip()
    # 只要调用方显式指定了 serial（无论是 emulator-5554、USB 真机，还是 127.0.0.1:16384 等
    # host:port TCP 端点），必须原样返回；绝不能在该目标暂时离线时静默切换到本机其他
    # 开放端口的模拟器，否则会把命令/卸载/推送误打到错误设备上。
    if explicit:
        return _validate_serial_value(explicit)
    cands = candidates if candidates is not None else _candidate_serials("")
    for candidate in cands:
        if _tcp_open(candidate):
            return candidate
    return cands[0]


def _is_default_mumu_serial(serial: str) -> bool:
    """True when the mumu-cli fallback can actually serve this serial.

    A 127.0.0.1:* endpoint looks like MuMu, but the CLI is what provides the
    fallback; without it the caller must surface the original adb error instead
    of failing later with a confusing 'mumu-cli not found'.
    """
    if not _mumu_cli_available():
        return False
    candidate = serial.strip() or _serial("")
    return candidate.startswith("127.0.0.1:")
