"""Backward-compatibility re-export shim for `reverselab_core.adapters.pe`."""

from __future__ import annotations

from .adapters.pe import (
    address_to_offset,
    inspect_pe,
    inspect_pe_bytes,
    pe_info,
    rva_to_file_offset,
    rva_to_offset,
)

__all__ = [
    "address_to_offset",
    "inspect_pe",
    "inspect_pe_bytes",
    "pe_info",
    "rva_to_file_offset",
    "rva_to_offset",
]
