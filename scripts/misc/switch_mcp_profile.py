#!/usr/bin/env python3
"""Switch or inspect the active tool profile for reverse_lab_tools without dirtying tracked .mcp.json.

By default, writes the active profile into gitignored `.reverselab-local/mcp-profile`,
which `reverselab_mcp.registry._active_profile()` reads across Claude Code, Codex, and Desktop.
Pass `--write-mcp-json` only if you explicitly want to mutate `.mcp.json` env vars as well.

Usage:
    python scripts/misc/switch_mcp_profile.py --list
    python scripts/misc/switch_mcp_profile.py --profile pe
    python scripts/misc/switch_mcp_profile.py --profile android
    python scripts/misc/switch_mcp_profile.py --profile general
    python scripts/misc/switch_mcp_profile.py --profile ctf
    python scripts/misc/switch_mcp_profile.py --profile core
    python scripts/misc/switch_mcp_profile.py --profile all
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MCP_JSON = ROOT / ".mcp.json"
LOCAL_PROFILE_FILE = ROOT / ".reverselab-local" / "mcp-profile"
MCP_PKG = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"

VALID_PROFILES = (
    "core",
    "minimal",
    "pe",
    "pe-reverse",
    "windows",
    "android",
    "apk",
    "apk-reverse",
    "general",
    "ctf",
    "web",
    "ctf-website",
    "all",
    "full",
)


def _load_profile_summary() -> dict:
    if str(MCP_PKG) not in sys.path:
        sys.path.insert(0, str(MCP_PKG))
    from reverselab_mcp.registry import profile_summary

    return profile_summary()


def _configured_mcp_json_profile() -> str:
    if not MCP_JSON.is_file():
        return ""
    try:
        data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        env = data.get("mcpServers", {}).get("reverse_lab_tools", {}).get("env", {})
        return str(env.get("REVERSELAB_MCP_PROFILE", "")).strip().lower()
    except Exception:
        return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list available profiles and tool counts")
    parser.add_argument(
        "--profile",
        default="",
        help="set active reverse_lab_tools profile (core|pe|android|general|ctf|all)",
    )
    parser.add_argument(
        "--write-mcp-json",
        action="store_true",
        help="also write REVERSELAB_MCP_PROFILE into .mcp.json (mutates tracked file)",
    )
    args = parser.parse_args()

    if args.list or not args.profile:
        summary = _load_profile_summary()
        mcp_json_prof = _configured_mcp_json_profile()
        active = mcp_json_prof or summary["active_profile"]
        compact = {
            "active_profile": active,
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

    if profile in ("all", "full"):
        LOCAL_PROFILE_FILE.unlink(missing_ok=True)
    else:
        LOCAL_PROFILE_FILE.parent.mkdir(parents=True, exist_ok=True)
        LOCAL_PROFILE_FILE.write_text(profile + "\n", encoding="utf-8")

    result: dict[str, object] = {
        "ok": True,
        "profile": "all" if profile in ("all", "full") else profile,
        "profile_file": str(LOCAL_PROFILE_FILE.relative_to(ROOT)).replace("\\", "/"),
    }

    if args.write_mcp_json and MCP_JSON.is_file():
        data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        srv = data.setdefault("mcpServers", {}).setdefault("reverse_lab_tools", {})
        env = srv.setdefault("env", {})
        if profile in ("all", "full"):
            env.pop("REVERSELAB_MCP_PROFILE", None)
        else:
            env["REVERSELAB_MCP_PROFILE"] = profile
        MCP_JSON.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        result["mcp_json"] = str(MCP_JSON.relative_to(ROOT)).replace("\\", "/")

    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
