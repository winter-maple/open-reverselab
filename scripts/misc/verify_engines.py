#!/usr/bin/env python3
"""Verify static-analysis backends and optional native format engines (.NET / PCAP / WASM).

Usage:
    python scripts/misc/verify_engines.py
    python scripts/misc/verify_engines.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_mcp.tools.static_analysis import static_backend_status  # noqa: E402


def _probe_binary(env_var: str, names: list[str]) -> dict[str, Any]:
    explicit = os.environ.get(env_var, "").strip()
    if explicit:
        found = Path(explicit).expanduser()
        if found.is_file():
            return {"available": True, "path": str(found), "source": f"env:{env_var}"}
        if os.sep not in explicit and "/" not in explicit and "\\" not in explicit:
            hit = shutil.which(explicit)
            if hit:
                return {"available": True, "path": hit, "source": f"env:{env_var}"}
        return {"available": False, "path": str(found), "source": f"env:{env_var}"}
    for name in names:
        hit = shutil.which(name)
        if hit:
            return {"available": True, "path": hit, "source": "PATH"}
    return {"available": False, "path": "", "source": "missing"}


def collect_report() -> dict[str, Any]:
    static = static_backend_status()
    engines = {
        "ida": static["ida"],
        "ghidra": static["ghidra"],
        "ilspycmd": _probe_binary("ILSPYCMD_COMMAND", ["ilspycmd", "ilspycmd.exe"]),
        "tshark": _probe_binary("TSHARK_COMMAND", ["tshark", "tshark.exe"]),
        "capinfos": _probe_binary("CAPINFOS_COMMAND", ["capinfos", "capinfos.exe"]),
        "wasm_objdump": _probe_binary("WASM_OBJDUMP", ["wasm-objdump", "wasm-objdump.exe"]),
        "wasm2wat": _probe_binary("WASM2WAT", ["wasm2wat", "wasm2wat.exe"]),
    }
    return {
        "default_static_backend": static["default_backend"],
        "auto_order": static["auto_order"],
        "engines": engines,
        "available_count": sum(1 for item in engines.values() if item.get("available")),
        "total_count": len(engines),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    report = collect_report()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"ReverseLab engine availability ({report['available_count']}/{report['total_count']}) "
            f"[default_static_backend={report['default_static_backend']}]"
        )
        for name, info in report["engines"].items():
            mark = "OK  " if info.get("available") else "MISS"
            detail = info.get("executable") or info.get("path") or "(optional, not installed)"
            print(f"  [{mark}] {name:<14} {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
