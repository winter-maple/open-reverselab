"""Compatibility shim re-exporting `reverselab_core.adapters.minidump`."""

from __future__ import annotations

from .adapters.minidump import inspect_minidump, inspect_minidump_bytes

__all__ = ["inspect_minidump", "inspect_minidump_bytes"]
