"""Target fingerprinting and multi-layer adapter planner for the Autonomous RE Loop."""

from __future__ import annotations

from pathlib import Path

from .._binary import (
    GO_QUICK_MARKERS,
    PYINSTALLER_COOKIE_MAGIC,
    RUST_QUICK_MARKERS,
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

    # Probe cheap content markers for layered binary toolchains (Rust / Go / PyInstaller / PE)
    head, tail, _size = read_head_and_tail(target, head_size=2 * 1024 * 1024, tail_size=65536)
    sample_bytes = head + tail if head or tail else b""

    if not planned and "pe" in plugins and sample_bytes.startswith(b"MZ"):
        planned.append("pe")

    if "rust" in plugins and "rust" not in planned:
        if sum(1 for m in RUST_QUICK_MARKERS if m in sample_bytes) >= 2:
            planned.append("rust")

    if "go" in plugins and "go" not in planned:
        if any(m in sample_bytes for m in GO_QUICK_MARKERS):
            planned.append("go")

    if "python_bundle" in plugins and "python_bundle" not in planned:
        if PYINSTALLER_COOKIE_MAGIC in sample_bytes:
            planned.append("python_bundle")

    if not planned and "firmware" in plugins and target.is_file():
        planned.append("firmware")

    return planned
