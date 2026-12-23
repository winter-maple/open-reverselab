"""ReverseLab local MCP helpers."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

# Editable install via `[tool.uv.sources]` provides `reverselab_core` natively.
# Only fall back to appending the structural repo root when invoked outside uv/venv.
if importlib.util.find_spec("reverselab_core") is None:
    _repo_root = str(Path(__file__).resolve().parents[1])
    if _repo_root not in sys.path:
        sys.path.append(_repo_root)
