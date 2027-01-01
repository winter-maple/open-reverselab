"""Backward-compatible re-export shim for `reverselab_core.adapters.shellcode`."""

from __future__ import annotations

from .adapters.shellcode import (
    compute_winapi_hash,
    inspect_shellcode,
    inspect_shellcode_bytes,
    is_shellcode_bytes,
)

__all__ = [
    "compute_winapi_hash",
    "inspect_shellcode",
    "inspect_shellcode_bytes",
    "is_shellcode_bytes",
]
