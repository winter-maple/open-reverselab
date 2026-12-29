"""Target fingerprinting and multi-layer adapter planner for the Autonomous RE Loop."""

from __future__ import annotations

from pathlib import Path

from .._binary import (
    GO_QUICK_MARKERS,
    PYINSTALLER_COOKIE_MAGIC,
    RUST_QUICK_MARKERS,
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
}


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

    if not planned and "pe" in plugins and head.startswith(b"MZ"):
        planned.append("pe")

    want_rust = "rust" in plugins and "rust" not in planned
    want_go = "go" in plugins and "go" not in planned
    want_pyi = "python_bundle" in plugins and "python_bundle" not in planned
    should_deep_scan = not planned or planned[0] in {"pe", "elf", "macho"}

    if should_deep_scan:
        has_rust, has_go, has_pyi = probe_toolchain_markers(
            target,
            head=head,
            tail=tail,
            file_size=size,
            check_rust=want_rust,
            check_go=want_go,
            check_pyinstaller=want_pyi,
        )
    else:
        sample_bytes = head + tail if head or tail else b""
        has_rust = want_rust and sum(1 for m in RUST_QUICK_MARKERS if m in sample_bytes) >= 2
        has_go = want_go and any(m in sample_bytes for m in GO_QUICK_MARKERS)
        has_pyi = want_pyi and PYINSTALLER_COOKIE_MAGIC in sample_bytes

    if has_rust:
        planned.append("rust")
    if has_go:
        planned.append("go")
    if has_pyi:
        planned.append("python_bundle")

    if not planned and "firmware" in plugins and target.is_file():
        planned.append("firmware")

    return planned
