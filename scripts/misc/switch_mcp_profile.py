#!/usr/bin/env python3
"""Switch or inspect the active tool profile for reverse_lab_tools without dirtying tracked .mcp.json.

By default, writes the active profile into gitignored `.reverselab-local/mcp-profile`,
which `reverselab_mcp.registry._active_profile()` reads across Claude Code and Codex.
Pass `--write-mcp-json` only if you explicitly want to mutate `.mcp.json` env vars as well.

Usage:
    python scripts/misc/switch_mcp_profile.py --list
    python scripts/misc/switch_mcp_profile.py --profile core
    python scripts/misc/switch_mcp_profile.py --profile ctf
    python scripts/misc/switch_mcp_profile.py --profile ops
    python scripts/misc/switch_mcp_profile.py --profile general
    python scripts/misc/switch_mcp_profile.py --profile android
    python scripts/misc/switch_mcp_profile.py --profile pe
    python scripts/misc/switch_mcp_profile.py --profile pe-full
    python scripts/misc/switch_mcp_profile.py --profile android-full
    python scripts/misc/switch_mcp_profile.py --profile all
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MCP_JSON = ROOT / ".mcp.json"
LOCAL_PROFILE_FILE = ROOT / ".reverselab-local" / "mcp-profile"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_mcp.profiles import PROFILE_ALIASES, normalize_profile  # noqa: E402

VALID_PROFILES = tuple(k for k in PROFILE_ALIASES if k)


def _load_profile_summary() -> dict:
    from reverselab_mcp.registry import profile_summary

    return profile_summary()


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _configured_mcp_json_profile() -> str:
    if not MCP_JSON.is_file():
        return ""
    try:
        data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return ""
        mcp_servers = data.get("mcpServers")
        if not isinstance(mcp_servers, dict):
            return ""
        srv = mcp_servers.get("reverse_lab_tools")
        if not isinstance(srv, dict):
            return ""
        env = srv.get("env")
        if not isinstance(env, dict):
            return ""
        return str(env.get("REVERSELAB_MCP_PROFILE", "")).strip().lower()
    except Exception:
        return ""


def _clear_mcp_json_profile_env() -> bool:
    """Remove REVERSELAB_MCP_PROFILE from .mcp.json if present. Returns True when modified."""
    if not MCP_JSON.is_file():
        return False
    data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return False
    mcp_servers = data.get("mcpServers")
    if not isinstance(mcp_servers, dict):
        return False
    srv = mcp_servers.get("reverse_lab_tools")
    if not isinstance(srv, dict):
        return False
    env = srv.get("env")
    if isinstance(env, dict) and "REVERSELAB_MCP_PROFILE" in env:
        env.pop("REVERSELAB_MCP_PROFILE", None)
        if not env:
            srv.pop("env", None)
        _atomic_write_text(MCP_JSON, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list available profiles and tool counts")
    parser.add_argument(
        "--profile",
        default="",
        help="set active reverse_lab_tools profile (core|ctf|ops|pe|general|android|pe-full|android-full|all)",
    )
    parser.add_argument(
        "--write-mcp-json",
        action="store_true",
        help="also write REVERSELAB_MCP_PROFILE into .mcp.json (mutates tracked file)",
    )
    parser.add_argument(
        "--clear-mcp-json-env",
        action="store_true",
        help="remove REVERSELAB_MCP_PROFILE from .mcp.json so .reverselab-local/mcp-profile takes effect",
    )
    args = parser.parse_args()

    if args.clear_mcp_json_env and not args.profile and not args.list:
        cleared = _clear_mcp_json_profile_env()
        print(
            json.dumps(
                {
                    "ok": True,
                    "cleared_mcp_json_env": cleared,
                    "mcp_json": str(MCP_JSON.relative_to(ROOT)).replace("\\", "/"),
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.list or not args.profile:
        summary = _load_profile_summary()
        mcp_json_prof = _configured_mcp_json_profile()
        active = mcp_json_prof or summary["active_profile"]
        compact: dict[str, object] = {
            "active_profile": active,
            "total_tool_count": summary["total_tool_count"],
            "profiles": {
                k: {
                    "tool_count": v["tool_count"],
                    "reduction_pct": v["reduction_pct"],
                    "description": v.get("description", ""),
                }
                for k, v in summary["profiles"].items()
            },
        }
        if mcp_json_prof:
            compact["mcp_json_env_profile"] = mcp_json_prof
        print(json.dumps(compact, ensure_ascii=False, indent=2))
        return 0

    raw_profile = args.profile.strip().lower()
    if raw_profile not in VALID_PROFILES:
        print(json.dumps({"error": f"unknown profile: {raw_profile!r}", "valid": list(VALID_PROFILES)}), file=sys.stderr)
        return 2
    profile = normalize_profile(raw_profile)

    if profile == "all":
        LOCAL_PROFILE_FILE.unlink(missing_ok=True)
    else:
        _atomic_write_text(LOCAL_PROFILE_FILE, profile + "\n")

    result: dict[str, object] = {
        "ok": True,
        "profile": profile,
        "profile_file": str(LOCAL_PROFILE_FILE.relative_to(ROOT)).replace("\\", "/"),
    }

    if args.clear_mcp_json_env:
        result["cleared_mcp_json_env"] = _clear_mcp_json_profile_env()

    if args.write_mcp_json and MCP_JSON.is_file():
        data = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
        mcp_servers = data.get("mcpServers")
        if not isinstance(mcp_servers, dict):
            mcp_servers = {}
            data["mcpServers"] = mcp_servers
        srv = mcp_servers.get("reverse_lab_tools")
        if not isinstance(srv, dict):
            srv = {}
            mcp_servers["reverse_lab_tools"] = srv
        env = srv.get("env")
        if not isinstance(env, dict):
            env = {}
            srv["env"] = env
        if profile == "all":
            env.pop("REVERSELAB_MCP_PROFILE", None)
            if not env:
                srv.pop("env", None)
        else:
            env["REVERSELAB_MCP_PROFILE"] = profile
        _atomic_write_text(MCP_JSON, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        result["mcp_json"] = str(MCP_JSON.relative_to(ROOT)).replace("\\", "/")
    else:
        shadow_prof = _configured_mcp_json_profile()
        if shadow_prof:
            warn_msg = (
                f".mcp.json sets REVERSELAB_MCP_PROFILE={shadow_prof!r}, which shadows "
                f".reverselab-local/mcp-profile ({profile!r}). "
                "Re-run with --clear-mcp-json-env (or --write-mcp-json) to resolve."
            )
            result["shadowed_by_mcp_json"] = shadow_prof
            result["warning"] = warn_msg
            print(f"[WARN] {warn_msg}", file=sys.stderr)

    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
