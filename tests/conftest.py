from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_script_module(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def go_command(*args: str) -> list[str]:
    """构造可执行的 go 命令 argv。

    Windows 上 ``shutil.which("go")`` 往往命中 PATH 里的 ``go.bat`` 包装器，
    而 ``subprocess.run(["go", ...])`` 无法直接执行 .bat/.cmd（WinError 2）。
    与 reverselab_mcp/tools/web_ctf.py 的 wrapper 处理保持一致：经 COMSPEC 调用。
    """
    import os
    import shutil

    exe = shutil.which("go")
    if exe is None:
        raise RuntimeError("go compiler not installed")
    if exe.lower().endswith((".bat", ".cmd")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", exe, *args]
    return [exe, *args]
