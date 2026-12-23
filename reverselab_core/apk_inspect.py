"""Backward-compatibility module alias for `reverselab_core.adapters.apk`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.apk import inspect_apk
else:
    from .adapters import apk as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_apk"]
