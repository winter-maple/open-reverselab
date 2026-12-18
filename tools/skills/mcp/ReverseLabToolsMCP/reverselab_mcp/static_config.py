"""Optional static-analysis backend discovery (IDA Pro / idat); no machine paths in repo."""

from __future__ import annotations

import shutil
from pathlib import Path

from reverselab_core.toolchain import find_ida_executable as _core_find_ida_executable

from .config import REVERSE_ROOT

IDA_EXPORTS_DIR = REVERSE_ROOT / "exports" / "windows" / "ida"
IDA_PROJECTS_DIR = REVERSE_ROOT / "projects" / "windows" / "ida-headless"
IDA_SCRIPT = REVERSE_ROOT / "scripts" / "_shared" / "ida" / "export_summary.py"


def find_ida_executable() -> Path | None:
    """Prefer explicit `REVERSELAB_IDA_EXE`, then `IDA_HOME`, `PATH`, then standard install dirs."""
    return _core_find_ida_executable(which_fn=shutil.which)
