"""Backward-compatibility module alias for `reverselab_core.adapters.electron`."""

import sys as _sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .adapters.electron import (
        DEFAULT_MAX_EXTRACT_BYTES,
        DEFAULT_MAX_EXTRACT_FILES,
        MAX_ASAR_HEADER_BYTES,
        MAX_SCAN_FILE_BYTES,
        AsarArchive,
        ElectronScanner,
        inspect_electron_app,
    )
else:
    from .adapters import electron as _impl

    _sys.modules[__name__] = _impl

__all__ = [
    "AsarArchive",
    "DEFAULT_MAX_EXTRACT_BYTES",
    "DEFAULT_MAX_EXTRACT_FILES",
    "ElectronScanner",
    "MAX_ASAR_HEADER_BYTES",
    "MAX_SCAN_FILE_BYTES",
    "inspect_electron_app",
]
