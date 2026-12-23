"""Zero-dependency static format adapters consolidated under `reverselab_core.adapters`."""

from __future__ import annotations

from .apk import inspect_apk
from .electron import AsarArchive, ElectronScanner, inspect_electron_app
from .elf import inspect_elf, render_gdb_breakpoint_script
from .firmware import inspect_firmware_image
from .go import BUILDINFO_MAGIC, inspect_go_binary
from .macho import inspect_macho
from .pe import address_to_offset, inspect_pe, inspect_pe_bytes, pe_info, rva_to_file_offset, rva_to_offset
from .python_bundle import inspect_python_bundle
from .rust import inspect_rust_binary

__all__ = [
    "AsarArchive",
    "BUILDINFO_MAGIC",
    "ElectronScanner",
    "address_to_offset",
    "inspect_apk",
    "inspect_electron_app",
    "inspect_elf",
    "inspect_firmware_image",
    "inspect_go_binary",
    "inspect_macho",
    "inspect_pe",
    "inspect_pe_bytes",
    "inspect_python_bundle",
    "inspect_rust_binary",
    "pe_info",
    "render_gdb_breakpoint_script",
    "rva_to_file_offset",
    "rva_to_offset",
]
