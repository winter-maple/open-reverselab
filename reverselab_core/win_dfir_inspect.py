"""Compatibility shim re-exporting `reverselab_core.adapters.win_dfir`."""

from __future__ import annotations

from .adapters.win_dfir import (
    EVTX_MAGIC,
    PREFETCH_MAM_MAGIC,
    PREFETCH_SCCA_MAGIC,
    REGF_MAGIC,
    decompress_xpress_huff,
    inspect_windows_dfir,
    inspect_windows_dfir_bytes,
)

__all__ = [
    "EVTX_MAGIC",
    "PREFETCH_MAM_MAGIC",
    "PREFETCH_SCCA_MAGIC",
    "REGF_MAGIC",
    "decompress_xpress_huff",
    "inspect_windows_dfir",
    "inspect_windows_dfir_bytes",
]
