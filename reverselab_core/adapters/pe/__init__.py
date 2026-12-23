"""PE32/PE32+ zero-dependency adapter package."""

from __future__ import annotations

from .address import address_to_offset, pe_info, rva_to_file_offset, rva_to_offset
from .inspector import inspect_pe, inspect_pe_bytes

__all__ = [
    "address_to_offset",
    "inspect_pe",
    "inspect_pe_bytes",
    "pe_info",
    "rva_to_file_offset",
    "rva_to_offset",
]
