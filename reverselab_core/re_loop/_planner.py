"""Target fingerprinting and multi-layer adapter planner for the Autonomous RE Loop."""

from __future__ import annotations

from pathlib import Path

from .._binary import (
    DART_SNAPSHOT_MAGIC,
    MACHO_MAGICS,
    probe_toolchain_markers,
    read_head_and_tail,
)
from ..plugins import AdapterPlugin, detect_adapter_for_file

_ADAPTER_TO_BOARD: dict[str, str] = {
    "apk": "android",
    "elf": "general",
    "macho": "general",
    "python_bundle": "general",
    "electron": "general",
    "go": "general",
    "rust": "general",
    "firmware": "general",
    "pe": "windows",
    "wasm": "general",
    "pcap": "general",
    "java_jar": "general",
    "maldoc": "windows",
    "script_stager": "windows",
    "minidump": "windows",
    "il2cpp": "android",
    "win_dfir": "windows",
    "shellcode": "windows",
}

_BINARY_CONTAINER_ADAPTERS: frozenset[str] = frozenset({"pe", "elf", "macho", "wasm", "go", "rust", "python_bundle"})


def _detect_outer_container(head: bytes, plugins: dict[str, AdapterPlugin]) -> str:
    if len(head) >= 0x40 and head.startswith(b"MZ") and "pe" in plugins:
        pe_off = int.from_bytes(head[0x3C:0x40], "little")
        if 0x40 <= pe_off <= len(head) - 4 and head[pe_off : pe_off + 4] == b"PE\x00\x00":
            return "pe"
    if head.startswith(b"\x7fELF") and "elf" in plugins:
        return "elf"
    if "macho" in plugins and (
        head[:4] in MACHO_MAGICS
        or (head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and 1 <= int.from_bytes(head[4:8], "big") <= 32)
    ):
        return "macho"
    return ""


def _plan_adapters(
    target: Path,
    plugins: dict[str, AdapterPlugin],
    explicit_adapters: list[str] | None = None,
) -> list[str]:
    """Select primary + layered secondary zero-dependency adapters for `target`."""
    if explicit_adapters:
        planned: list[str] = []
        for raw_name in explicit_adapters:
            clean = raw_name.strip().lower()
            if not clean:
                continue
            if clean not in plugins:
                available = ", ".join(sorted(plugins))
                raise ValueError(f"unknown adapter {raw_name!r}; available: {available}")
            if clean not in planned:
                planned.append(clean)
        return planned

    planned = []
    primary = detect_adapter_for_file(target, plugins)
    if primary is not None:
        planned.append(primary.name)

    # Probe content markers for layered binary toolchains (Rust / Go / PyInstaller / PE)
    head, tail, size = read_head_and_tail(target, head_size=2 * 1024 * 1024, tail_size=65536)

    # If a layered toolchain (go/rust/python_bundle) won first, prepend its outer PE/ELF/Mach-O container
    # so header, IAT, TLS, Authenticode, and checksec triage are never dropped.
    if planned and planned[0] in {"go", "rust", "python_bundle"}:
        outer = _detect_outer_container(head, plugins)
        if outer and outer not in planned:
            planned.insert(0, outer)
    elif not planned and "pe" in plugins and head.startswith(b"MZ"):
        planned.append("pe")

    # Only probe secondary executable toolchains (Go/Rust/PyInstaller) on binary containers or unknown targets,
    # never on text scripts, PCAP captures, or maldocs where generic strings like `runtime.main` could false-hit.
    if not planned or planned[0] in _BINARY_CONTAINER_ADAPTERS:
        want_rust = "rust" in plugins and "rust" not in planned
        want_go = "go" in plugins and "go" not in planned
        want_pyi = "python_bundle" in plugins and "python_bundle" not in planned
        has_rust, has_go, has_pyi = probe_toolchain_markers(
            target,
            head=head,
            tail=tail,
            file_size=size,
            check_rust=want_rust,
            check_go=want_go,
            check_pyinstaller=want_pyi,
        )
        if has_rust:
            planned.append("rust")
        if has_go:
            planned.append("go")
        if has_pyi:
            planned.append("python_bundle")
        if (
            "il2cpp" in plugins
            and "il2cpp" not in planned
            and (DART_SNAPSHOT_MAGIC in head or target.name.lower() == "libapp.so")
        ):
            planned.append("il2cpp")

    if not planned and "firmware" in plugins and target.is_file():
        planned.append("firmware")

    return planned
