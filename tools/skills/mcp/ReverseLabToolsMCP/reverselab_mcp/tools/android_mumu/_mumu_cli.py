"""mumu-cli 命令行执行器（Windows 专属的 MuMu 管理通道）。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

from ...config import IS_WINDOWS, MUMU_CLI_EXE
from ...errors import ToolError
from ...paths import check_tool
from ...runner import run


def _mumu_cli_available() -> bool:
    return IS_WINDOWS and MUMU_CLI_EXE.exists()


def _mumu_vmindex() -> str:
    return "0"


def _mumu_cli(args: list[str], timeout: int = 60, check: bool = True) -> tuple[int, str, str]:
    if not IS_WINDOWS:
        raise ToolError("mumu-cli is Windows-only; use adb with an explicit serial on macOS/Linux.")
    check_tool(MUMU_CLI_EXE, "mumu-cli")
    cmd = [str(MUMU_CLI_EXE), *args]
    code, stdout, stderr = run(cmd, timeout=max(5, timeout))
    if check and code != 0:
        raise ToolError(f"mumu-cli command failed: returncode={code}; stderr={stderr or stdout}")
    return code, stdout, stderr
