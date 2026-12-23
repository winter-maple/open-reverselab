"""Backward-compatibility module alias for `reverselab_core.adapters.rust`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.rust import inspect_rust_binary
else:
    from .adapters import rust as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_rust_binary"]
