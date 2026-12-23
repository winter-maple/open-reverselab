# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp>=1.2.0,<2",
#     "pycryptodome>=3.20.0,<4",
# ]
# ///

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[4]
if (_REPO_ROOT / "reverselab_mcp").is_dir() and str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from reverselab_mcp import server as _server  # noqa: E402
from reverselab_mcp.server import main  # noqa: E402

# Keep module-level re-exports and registration side effects intact for existing
# callers, tests, and stdio MCP configs pointing directly at this script.
__all__ = ["main"]


def __getattr__(name: str):
    return _server.__getattr__(name)


if __name__ == "__main__":
    main()
