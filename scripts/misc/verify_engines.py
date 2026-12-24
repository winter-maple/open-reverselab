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
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_mcp.tools.static_analysis import static_backend_status  # noqa: E402

_JAVA_VERSION_RE = re.compile(r'version\s+"(\d+)(?:\.(\d+))?|openjdk\s+(\d+)', re.I)


def _parse_java_major(version_text: str) -> int | None:
    match = _JAVA_VERSION_RE.search(version_text or "")
    if not match:
        return None
    if match.group(3):
        return int(match.group(3))
    major = int(match.group(1))
    if major == 1 and match.group(2):
        return int(match.group(2))
    return major


def _detect_java_major() -> int | None:
    java_exe: str | None = None
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        cand = Path(java_home).expanduser() / "bin" / ("java.exe" if os.name == "nt" else "java")
        if cand.is_file():
            java_exe = str(cand)
    if not java_exe:
        java_exe = shutil.which("java")
    if not java_exe:
        return None
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "timeout": 5,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run([java_exe, "-version"], **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        return None
    combined = ((proc.stdout or b"") + b"\n" + (proc.stderr or b"")).decode("utf-8", errors="replace")
    return _parse_java_major(combined)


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
    ghidra_entry = dict(static["ghidra"])
    java_min_raw = str(ghidra_entry.get("java_min") or "").strip()
    if ghidra_entry.get("available") and java_min_raw.isdigit():
        host_java = _detect_java_major()
        ghidra_entry["host_java_major"] = host_java
        ghidra_entry["java_compatible"] = (host_java >= int(java_min_raw)) if host_java is not None else None
    engines = {
        "ida": static["ida"],
        "ghidra": ghidra_entry,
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
            if name == "ghidra" and info.get("available") and info.get("java_min"):
                if info.get("java_compatible") is False:
                    mark = "WARN"
                    detail = f"{detail} (requires JDK >= {info['java_min']}, host JDK {info.get('host_java_major')})"
                elif info.get("java_compatible") is True:
                    detail = f"{detail} (JDK {info.get('host_java_major')} >= {info['java_min']})"
            print(f"  [{mark}] {name:<14} {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
