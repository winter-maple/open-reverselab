"""Backward-compatibility module alias for `reverselab_core.adapters.python_bundle`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.python_bundle import inspect_python_bundle
else:
    from .adapters import python_bundle as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_python_bundle"]
