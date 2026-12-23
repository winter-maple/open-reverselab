"""Tool implementations for ReverseLabToolsMCP with package auto-discovery."""

from __future__ import annotations

import importlib
import pkgutil


def load_all_tools() -> list[str]:
    """Import every public tool module/subpackage under `reverselab_mcp.tools`.

    Each module registers its `@_tool()` functions at import time. Submodules
    prefixed with `_` are skipped so private helpers stay internal.
    """
    loaded: list[str] = []
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda item: item.name):
        if info.name.startswith("_"):
            continue
        importlib.import_module(f"{__name__}.{info.name}")
        loaded.append(info.name)
    return loaded


__all__ = ["load_all_tools"]
