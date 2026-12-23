"""Shared result envelope and unified metadata facade for ReverseLab MCP."""

from __future__ import annotations

from .envelope import ENVELOPE_SCHEMA, Coverage, OperationError, component_failure, fail, ok
from .metadata import (
    ToolMetadata,
    get_tool_metadata,
    list_all_tool_metadata,
    validate_metadata_consistency,
)

__all__ = [
    "Coverage",
    "ENVELOPE_SCHEMA",
    "OperationError",
    "ToolMetadata",
    "component_failure",
    "fail",
    "get_tool_metadata",
    "list_all_tool_metadata",
    "ok",
    "validate_metadata_consistency",
]
