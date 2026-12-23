"""Shared result envelope for optional format adapters and multi-backend routers."""

from __future__ import annotations

from .envelope import ENVELOPE_SCHEMA, Coverage, OperationError, component_failure, fail, ok

__all__ = [
    "Coverage",
    "ENVELOPE_SCHEMA",
    "OperationError",
    "component_failure",
    "fail",
    "ok",
]
