"""Thin ToolError-wrapping facade over `reverselab_core.adapters.pe.address`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reverselab_core.adapters.pe import address as _pe_addr

from .errors import ToolError


def pe_info(path: Path) -> dict[str, Any]:
    try:
        return _pe_addr.pe_info(path)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _rva_to_offset(info: dict[str, Any], rva: int) -> dict[str, Any]:
    try:
        return _pe_addr.rva_to_file_offset(info, rva)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def rva_to_offset(path: Path, rva: int) -> dict[str, Any]:
    try:
        return _pe_addr.rva_to_offset(path, rva)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def address_to_offset(path: Path, address: int | str, address_type: str = "auto") -> dict[str, Any]:
    try:
        return _pe_addr.address_to_offset(path, address, address_type)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
