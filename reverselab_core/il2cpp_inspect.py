"""Compatibility shim re-exporting `reverselab_core.adapters.il2cpp`."""

from __future__ import annotations

from .adapters.il2cpp import (
    DART_SNAPSHOT_MAGIC,
    IL2CPP_METADATA_MAGIC,
    inspect_il2cpp_metadata,
    inspect_il2cpp_metadata_bytes,
)

__all__ = [
    "DART_SNAPSHOT_MAGIC",
    "IL2CPP_METADATA_MAGIC",
    "inspect_il2cpp_metadata",
    "inspect_il2cpp_metadata_bytes",
]
