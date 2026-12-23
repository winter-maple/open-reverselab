"""Backward-compatibility module alias for `reverselab_core.adapters.go`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.go import (
        BUILDINFO_MAGIC,
        MODULE_END,
        MODULE_START,
        PCLNTAB_MAGICS,
        classify_functions,
        inspect_go_binary,
        parse_go_buildinfo,
        parse_module_text,
        parse_pclntab_functions,
        read_uleb128,
    )
else:
    from .adapters import go as _impl

    _sys.modules[__name__] = _impl

__all__ = [
    "BUILDINFO_MAGIC",
    "MODULE_END",
    "MODULE_START",
    "PCLNTAB_MAGICS",
    "classify_functions",
    "inspect_go_binary",
    "parse_go_buildinfo",
    "parse_module_text",
    "parse_pclntab_functions",
    "read_uleb128",
]
