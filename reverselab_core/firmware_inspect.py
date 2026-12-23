"""Backward-compatibility module alias for `reverselab_core.adapters.firmware`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.firmware import inspect_firmware_image
else:
    from .adapters import firmware as _impl

    _sys.modules[__name__] = _impl

__all__ = ["inspect_firmware_image"]
