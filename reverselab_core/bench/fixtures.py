"""Deterministic, benign synthetic artifact builders for ReverseLab-Bench v1."""

from __future__ import annotations

from ._fixtures_binary import (
    PE_BRANCH_BYTES,
    PE_BRANCH_FILE_OFFSET,
    PE_BRANCH_PATCH_OFFSET,
    PE_BRANCH_RVA,
    PE_PATCH_NOP_JZ,
    build_elf64_fixture,
    build_firmware_image_fixture,
    build_macho_arm64_fixture,
    build_pe_dotnet_fixture,
    build_rust_binary_fixture,
)
from ._fixtures_bundles import (
    HMAC_DEMO_PAYLOAD,
    HMAC_DEMO_SEED,
    PYC_EXPECTED_MARKER,
    _build_minimal_axml,
    _build_minimal_dex,
    build_apk_fixture,
    build_electron_asar_fixture,
    build_frida_hmac_trace_fixture,
    build_ioc_summary_fixture,
    build_patch_diff_summaries,
    build_pyc_fixture,
    build_pyinstaller_fixture,
)

__all__ = [
    "HMAC_DEMO_PAYLOAD",
    "HMAC_DEMO_SEED",
    "PE_BRANCH_BYTES",
    "PE_BRANCH_FILE_OFFSET",
    "PE_BRANCH_PATCH_OFFSET",
    "PE_BRANCH_RVA",
    "PE_PATCH_NOP_JZ",
    "PYC_EXPECTED_MARKER",
    "_build_minimal_axml",
    "_build_minimal_dex",
    "build_apk_fixture",
    "build_electron_asar_fixture",
    "build_elf64_fixture",
    "build_firmware_image_fixture",
    "build_frida_hmac_trace_fixture",
    "build_ioc_summary_fixture",
    "build_macho_arm64_fixture",
    "build_patch_diff_summaries",
    "build_pe_dotnet_fixture",
    "build_pyc_fixture",
    "build_pyinstaller_fixture",
    "build_rust_binary_fixture",
]
