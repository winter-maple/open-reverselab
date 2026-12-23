#!/usr/bin/env python3
"""Go Binary Inspector CLI wrapper (core logic lives in reverselab_core.adapters.go)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.adapters.go import (  # noqa: E402, F401
    BUILDINFO_MAGIC,
    MODULE_END,
    MODULE_START,
    PCLNTAB_MAGICS,
    classify_functions,
    inspect_go_binary,
    parse_go_buildinfo,
    parse_module_text,
    parse_pclntab_functions,
    read_uleb128,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Go binary static triage")
    parser.add_argument("binary", help="Path to Go executable")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    parser.add_argument("--max-funcs", type=int, default=100, help="Max user functions to display")
    args = parser.parse_args()

    res = inspect_go_binary(args.binary, max_user_funcs=args.max_funcs)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if not res.get("is_go"):
            print(f"[!] {res.get('file')}: Not a Go binary or symbols stripped.")
            return

        print(f"[*] Target: {res.get('file')} ({res.get('format')}/{res.get('architecture')})")
        print(f"[*] Go Version: {res.get('compiler_version') or 'Unknown'}")
        if res.get("module_path"):
            print(f"[*] Module Path: {res.get('module_path')}")
        deps = res.get("dependencies", [])
        if deps:
            print(f"[*] Dependencies ({len(deps)} modules):")
            for d in deps[:10]:
                print(f"    - {d.get('path')} @ {d.get('version')}")
        settings = res.get("build_settings", {})
        if settings:
            print("[*] Key Build Settings:")
            for k in ("GOOS", "GOARCH", "CGO_ENABLED", "-compiler", "-buildmode"):
                if k in settings:
                    print(f"    {k} = {settings[k]}")
        stats = res.get("function_statistics", {})
        print(f"[*] Functions: Total {stats.get('total_extracted')}, User/App {stats.get('user_functions_count')}")
        user_fn = res.get("user_functions", [])
        if user_fn:
            print(f"[*] Sample User Functions (showing {len(user_fn)}):")
            for fn in user_fn[:15]:
                print(f"    -> {fn}")


if __name__ == "__main__":
    main()
