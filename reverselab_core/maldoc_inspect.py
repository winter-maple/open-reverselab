"""Backward-compatibility shim for `reverselab_core.adapters.maldoc`."""

from __future__ import annotations

from .adapters.maldoc import (
    LNK_HEADER_PREFIX,
    OLE2_MAGIC,
    PDF_MAGIC,
    inspect_delivery_artifact,
    inspect_delivery_artifact_bytes,
    is_lnk_magic,
)

__all__ = [
    "LNK_HEADER_PREFIX",
    "OLE2_MAGIC",
    "PDF_MAGIC",
    "inspect_delivery_artifact",
    "inspect_delivery_artifact_bytes",
    "is_lnk_magic",
]
