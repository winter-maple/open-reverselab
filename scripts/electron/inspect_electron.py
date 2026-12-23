#!/usr/bin/env python3
"""Electron Application / ASAR Static Inspector CLI wrapper (core in reverselab_core.adapters.electron)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.adapters.electron import (  # noqa: E402, F401
    AsarArchive,
    ElectronScanner,
    inspect_electron_app,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Electron application / ASAR static inspector")
    parser.add_argument("target", help="Path to .asar archive or extracted Electron app directory")
    parser.add_argument("--extract-to", help="Directory to unpack ASAR files into", default=None)
    parser.add_argument("--json", action="store_true", help="Output JSON result")
    args = parser.parse_args()

    res = inspect_electron_app(args.target, extract_to=args.extract_to)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[*] Target: {res.get('target')} ({res.get('target_type')})")
        meta = res.get("metadata", {})
        if meta:
            print(f"[*] App: {meta.get('name')} v{meta.get('version')} (Main: {meta.get('main_entry')})")
        print(f"[*] Scanned Files: {res.get('scanned_code_files')} / {res.get('total_files')}")

        findings = res.get("security_findings", [])
        if findings:
            print(f"[!] Security Findings ({len(findings)}):")
            for f in findings:
                print(f"    [{f['severity']}] {f['setting']}: {f['description']} (in {f['file']})")
        else:
            print("[+] No high-risk BrowserWindow settings detected.")

        bridges = res.get("context_bridge_apis", [])
        if bridges:
            print(f"[*] ContextBridge APIs ({len(bridges)}):")
            for b in bridges:
                print(f"    - Window.{b['api_name']} (in {b['file']})")

        channels = res.get("ipc_channels", [])
        if channels:
            print(f"[*] IPC Channels ({len(channels)}):")
            for c in channels[:20]:
                flag = " [UNPAIRED]" if c["is_unpaired"] else ""
                print(
                    f"    - {c['channel']}{flag} "
                    f"(Main: {len(c['main_handlers'])}, Renderer: {len(c['renderer_invocations'])})"
                )


if __name__ == "__main__":
    main()
