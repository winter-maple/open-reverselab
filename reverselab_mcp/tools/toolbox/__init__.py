"""Toolbox inspection, launcher, and Procmon capture tools (monkeypatch-safe facade)."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from reverselab_core.winlinks import safe_exists

from ... import config as _config
from ...config import DIE_ROOT, IS_WINDOWS, PROCMON_EXPORTS_DIR, PROCMON_ROOT, find_rizin_exe
from ...paths import check_tool
from ...runner import launch, run, spawn
from ._launcher import toolbox_launch, toolbox_list, toolbox_version
from ._procmon import (
    _default_procmon_csv_output,
    _procmon_output_path,
    _procmon_processes,
    _resolve_procmon_config,
    _resolve_procmon_csv_output,
    _resolve_procmon_log,
    _terminate_export_proc,
    procmon_export_csv,
    procmon_start_capture,
    procmon_stop_capture,
)
from ._specs import (
    ToolSpec,
    _build_toolbox,
    _check_supported,
    _get_toolbox,
    _ghidra_gui_path,
    _platform_name,
    _spec,
    _split_extra_args,
    _supported_on_current_platform,
    _tool_path,
    _validate_launch_extra_args,
    _validate_safe_option_value,
    reset_toolbox_cache,
)

if TYPE_CHECKING:
    TOOLBOX: dict[str, ToolSpec]


def __getattr__(name: str) -> Any:
    if name == "TOOLBOX":
        return _get_toolbox()
    if name == "_TOOLBOX_CACHE":
        from . import _specs

        return _specs._TOOLBOX_CACHE
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "DIE_ROOT",
    "IS_WINDOWS",
    "PROCMON_EXPORTS_DIR",
    "PROCMON_ROOT",
    "TOOLBOX",
    "ToolSpec",
    "_build_toolbox",
    "_check_supported",
    "_config",
    "_default_procmon_csv_output",
    "_get_toolbox",
    "_ghidra_gui_path",
    "_platform_name",
    "_procmon_output_path",
    "_procmon_processes",
    "_resolve_procmon_config",
    "_resolve_procmon_csv_output",
    "_resolve_procmon_log",
    "_spec",
    "_split_extra_args",
    "_supported_on_current_platform",
    "_terminate_export_proc",
    "_tool_path",
    "_validate_launch_extra_args",
    "_validate_safe_option_value",
    "check_tool",
    "find_rizin_exe",
    "launch",
    "procmon_export_csv",
    "procmon_start_capture",
    "procmon_stop_capture",
    "reset_toolbox_cache",
    "run",
    "safe_exists",
    "spawn",
    "time",
    "toolbox_launch",
    "toolbox_list",
    "toolbox_version",
]
