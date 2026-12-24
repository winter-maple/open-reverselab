"""Backward-compatibility shim for `reverselab_core.adapters.java_jar`."""

from __future__ import annotations

from .adapters.java_jar import (
    JAVA_CLASS_MAGIC,
    inspect_java_archive,
    inspect_java_class_bytes,
    is_java_class_magic,
)

__all__ = [
    "JAVA_CLASS_MAGIC",
    "inspect_java_archive",
    "inspect_java_class_bytes",
    "is_java_class_magic",
]
