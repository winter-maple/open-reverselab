"""Zero-dependency static format adapters consolidated under `reverselab_core.adapters`."""

from __future__ import annotations

from .apk import inspect_apk, inspect_dex, inspect_dex_bytes
from .electron import AsarArchive, ElectronScanner, inspect_electron_app
from .elf import inspect_elf, render_gdb_breakpoint_script
from .firmware import inspect_firmware_image
from .go import BUILDINFO_MAGIC, inspect_go_binary
from .il2cpp import (
    DART_SNAPSHOT_MAGIC,
    IL2CPP_METADATA_MAGIC,
    inspect_il2cpp_metadata,
    inspect_il2cpp_metadata_bytes,
)
from .java_jar import JAVA_CLASS_MAGIC, inspect_java_archive, inspect_java_class_bytes, is_java_class_magic
from .macho import inspect_macho
from .maldoc import (
    LNK_HEADER_PREFIX,
    OLE2_MAGIC,
    PDF_MAGIC,
    inspect_delivery_artifact,
    inspect_delivery_artifact_bytes,
    is_lnk_magic,
)
from .minidump import inspect_minidump, inspect_minidump_bytes
from .pcap import inspect_pcap, inspect_pcap_bytes
from .pe import (
    address_to_offset,
    inspect_dotnet_metadata_bytes,
    inspect_pe,
    inspect_pe_bytes,
    parse_authenticode,
    parse_pe_resources,
    pe_info,
    pe_info_bytes,
    rva_to_file_offset,
    rva_to_offset,
)
from .python_bundle import inspect_python_bundle
from .rust import inspect_rust_binary
from .script_stager import (
    SCRIPT_EXTENSIONS,
    detect_script_language,
    inspect_script_artifact,
    inspect_script_artifact_bytes,
    is_script_stager_bytes,
)
from .shellcode import (
    compute_winapi_hash,
    inspect_shellcode,
    inspect_shellcode_bytes,
    is_shellcode_bytes,
)
from .wasm import inspect_wasm, inspect_wasm_bytes
from .win_dfir import (
    EVTX_MAGIC,
    PREFETCH_MAM_MAGIC,
    PREFETCH_SCCA_MAGIC,
    REGF_MAGIC,
    decompress_xpress_huff,
    inspect_windows_dfir,
    inspect_windows_dfir_bytes,
)

__all__ = [
    "AsarArchive",
    "BUILDINFO_MAGIC",
    "DART_SNAPSHOT_MAGIC",
    "EVTX_MAGIC",
    "ElectronScanner",
    "IL2CPP_METADATA_MAGIC",
    "JAVA_CLASS_MAGIC",
    "LNK_HEADER_PREFIX",
    "OLE2_MAGIC",
    "PDF_MAGIC",
    "PREFETCH_MAM_MAGIC",
    "PREFETCH_SCCA_MAGIC",
    "REGF_MAGIC",
    "SCRIPT_EXTENSIONS",
    "address_to_offset",
    "compute_winapi_hash",
    "decompress_xpress_huff",
    "detect_script_language",
    "inspect_apk",
    "inspect_delivery_artifact",
    "inspect_delivery_artifact_bytes",
    "inspect_dex",
    "inspect_dex_bytes",
    "inspect_dotnet_metadata_bytes",
    "inspect_electron_app",
    "inspect_elf",
    "inspect_firmware_image",
    "inspect_go_binary",
    "inspect_il2cpp_metadata",
    "inspect_il2cpp_metadata_bytes",
    "inspect_java_archive",
    "inspect_java_class_bytes",
    "inspect_macho",
    "inspect_minidump",
    "inspect_minidump_bytes",
    "inspect_pcap",
    "inspect_pcap_bytes",
    "inspect_pe",
    "inspect_pe_bytes",
    "inspect_python_bundle",
    "inspect_rust_binary",
    "inspect_script_artifact",
    "inspect_script_artifact_bytes",
    "inspect_shellcode",
    "inspect_shellcode_bytes",
    "inspect_wasm",
    "inspect_wasm_bytes",
    "inspect_windows_dfir",
    "inspect_windows_dfir_bytes",
    "is_java_class_magic",
    "is_lnk_magic",
    "is_script_stager_bytes",
    "is_shellcode_bytes",
    "parse_authenticode",
    "parse_pe_resources",
    "pe_info",
    "pe_info_bytes",
    "render_gdb_breakpoint_script",
    "rva_to_file_offset",
    "rva_to_offset",
]
