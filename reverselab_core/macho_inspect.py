"""Backward-compatibility module alias for `reverselab_core.adapters.macho`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.macho import inspect_macho
else:
    from .adapters import macho as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_macho"]
