"""PE32/PE32+ zero-dependency adapter package."""

from __future__ import annotations

from .address import address_to_offset, pe_info, pe_info_bytes, rva_to_file_offset, rva_to_offset
from .dotnet import parse_ecma335_metadata
from .inspector import inspect_pe, inspect_pe_bytes
from .tables import inspect_dotnet_metadata_bytes

__all__ = [
    "address_to_offset",
    "inspect_dotnet_metadata_bytes",
    "inspect_pe",
    "inspect_pe_bytes",
    "parse_ecma335_metadata",
    "pe_info",
    "pe_info_bytes",
    "rva_to_file_offset",
    "rva_to_offset",
]
