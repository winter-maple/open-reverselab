"""mumu-cli 命令行执行器（Windows 专属的 MuMu 管理通道）。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

from pathlib import Path

from ... import config as _config
from ...config import IS_WINDOWS
from ...errors import ToolError
from ...paths import check_tool
from ...runner import run

MUMU_CLI_EXE: Path | None = None


def _mumu_cli_exe() -> Path:
    return MUMU_CLI_EXE if MUMU_CLI_EXE is not None else _config.get_mumu_cli_exe()


def _mumu_cli_available() -> bool:
    return IS_WINDOWS and _mumu_cli_exe().exists()


def _mumu_vmindex() -> str:
    return "0"


def _mumu_cli(args: list[str], timeout: int = 60, check: bool = True) -> tuple[int, str, str]:
    if not IS_WINDOWS:
        raise ToolError("mumu-cli is Windows-only; use adb with an explicit serial on macOS/Linux.")
    mumu_cli = _mumu_cli_exe()
    check_tool(mumu_cli, "mumu-cli")
    cmd = [str(mumu_cli), *args]
    code, stdout, stderr = run(cmd, timeout=max(5, timeout))
    if check and code != 0:
        raise ToolError(f"mumu-cli command failed: returncode={code}; stderr={stderr or stdout}")
    return code, stdout, stderr
