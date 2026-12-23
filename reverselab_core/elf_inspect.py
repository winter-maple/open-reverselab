"""Backward-compatibility module alias for `reverselab_core.adapters.elf`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.elf import inspect_elf, render_gdb_breakpoint_script
else:
    from .adapters import elf as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_elf", "render_gdb_breakpoint_script"]
