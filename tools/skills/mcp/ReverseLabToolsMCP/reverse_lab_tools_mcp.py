# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp>=1.2.0,<2",
#     "pycryptodome>=3.20.0,<4",
# ]
# ///

from __future__ import annotations

from reverselab_mcp import server as _server
from reverselab_mcp.server import main

# Keep module-level re-exports and registration side effects intact for existing
# callers, tests, and stdio MCP configs pointing directly at this script.
__all__ = ["main"]


def __getattr__(name: str):
    return _server.__getattr__(name)


if __name__ == "__main__":
    main()
