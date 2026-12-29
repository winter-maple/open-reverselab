"""Backward-compatible shim for `reverselab_core.adapters.script_stager`."""

from __future__ import annotations

from .adapters.script_stager import (
    SCRIPT_EXTENSIONS,
    detect_script_language,
    inspect_script_artifact,
    inspect_script_artifact_bytes,
    is_script_stager_bytes,
)

__all__ = [
    "SCRIPT_EXTENSIONS",
    "detect_script_language",
    "inspect_script_artifact",
    "inspect_script_artifact_bytes",
    "is_script_stager_bytes",
]
