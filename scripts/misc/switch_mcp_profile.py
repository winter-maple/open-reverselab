#!/usr/bin/env python3
"""Switch or inspect the active tool profile in .mcp.json for reverse_lab_tools.

Usage:
    python scripts/misc/switch_mcp_profile.py --list
    python scripts/misc/switch_mcp_profile.py --profile pe
    python scripts/misc/switch_mcp_profile.py --profile all
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MCP_JSON = ROOT / ".mcp.json"
MCP_PKG = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"

VALID_PROFILES = ("core", "minimal", "pe", "pe-reverse", "windows", "android", "apk", "apk-reverse", "ctf", "web", "ctf-website", "all", "full")


def _load_profile_summary() -> dict:
    sys.path.insert(0, str(MCP_PKG))
    from reverselab_mcp.registry import profile_summary

    return profile_summary()

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list available profiles and tool counts")
    parser.add_argument("--profile", default="", help="set REVERSELAB_MCP_PROFILE in .mcp.json (core|pe|android|ctf|all)")
    args = parser.parse_args()

    if args.list or not args.profile:
        summary = _load_profile_summary()
        compact = {
            "active_profile": summary["active_profile"],
            "total_tool_count": summary["total_tool_count"],
            "profiles": {
                k: {"tool_count": v["tool_count"], "reduction_pct": v["reduction_pct"]}
                for k, v in summary["profiles"].items()
            },
        }
        print(json.dumps(compact, ensure_ascii=False, indent=2))
        return 0

    profile = args.profile.strip().lower()
    if profile not in VALID_PROFILES:
        print(json.dumps({"error": f"unknown profile: {profile!r}", "valid": list(VALID_PROFILES)}), file=sys.stderr)
        return 2

    data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
    srv = data.setdefault("mcpServers", {}).setdefault("reverse_lab_tools", {})
    env = srv.setdefault("env", {})
    if profile in ("all", "full"):
        env.pop("REVERSELAB_MCP_PROFILE", None)
    else:
        env["REVERSELAB_MCP_PROFILE"] = profile

    MCP_JSON.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "profile": profile, "mcp_json": str(MCP_JSON.relative_to(ROOT))}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
