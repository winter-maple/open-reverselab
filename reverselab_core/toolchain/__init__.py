"""Shared zero-dependency environment, toolchain path, and registry helpers."""

from __future__ import annotations

import os  # noqa: F401 - compatibility attribute for tests monkeypatching toolchain.os.scandir

from ._common import (
    _first_existing,
    _python_dir_version,
    _resilient_glob,
    _scandir_entries_resilient,
    discover_data_root,
    discover_host_python,
    discover_mumu_cli,
    find_executable_in_dir,
    find_first_glob_entry,
    find_glob_entry,
)
from ._engines import (
    describe_ida_executable,
    find_android_platform_tools,
    find_cutter_root,
    find_diec_exe,
    find_ghidra,
    find_ida_executable,
    find_pe_bear_exe,
    find_rizin_exe,
    find_x64dbg_root,
)
from ._registry import (
    _glob_parts_match,
    bounded_glob,
    find_tool_entry,
    load_tool_registry,
    resolve_registry_path,
    resolve_tool_by_id,
)

__all__ = [
    "_first_existing",
    "_glob_parts_match",
    "_python_dir_version",
    "_resilient_glob",
    "_scandir_entries_resilient",
    "bounded_glob",
    "describe_ida_executable",
    "discover_data_root",
    "discover_host_python",
    "discover_mumu_cli",
    "find_android_platform_tools",
    "find_cutter_root",
    "find_diec_exe",
    "find_executable_in_dir",
    "find_first_glob_entry",
    "find_ghidra",
    "find_glob_entry",
    "find_ida_executable",
    "find_pe_bear_exe",
    "find_rizin_exe",
    "find_tool_entry",
    "find_x64dbg_root",
    "load_tool_registry",
    "resolve_registry_path",
    "resolve_tool_by_id",
]
