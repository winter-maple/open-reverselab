"""Compatibility re-export of Windows reparse-point / junction helpers from `reverselab_core.winlinks`."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from reverselab_core.winlinks import (  # noqa: E402, F401
    FILE_ATTRIBUTE_REPARSE_POINT,
    IO_REPARSE_TAG_MOUNT_POINT,
    is_junction,
    is_link_or_junction,
    is_reparse_point,
    safe_exists,
    safe_is_dir,
    safe_is_file,
)
