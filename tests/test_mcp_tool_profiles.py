"""声明式 MCP profile 表必须与注册工具严格一致。"""

from __future__ import annotations

from pathlib import Path

import pytest

from reverselab_mcp.effects import registered_tool_defs
from reverselab_mcp.profiles import (
    TOOL_PROFILES,
    VALID_PROFILES,
    is_tool_in_profile,
)
from reverselab_mcp.registry import profile_summary


ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP" / "reverselab_mcp" / "tools"


def test_tool_profiles_keys_match_registered_tools_exactly():
    registered = {tool for tool, _mod, _fn, _node in registered_tool_defs(TOOLS_DIR)}
    declared = set(TOOL_PROFILES)

    assert registered, "AST 未扫描到任何 @_tool() 工具"
    assert registered == declared, (
        f"未声明 profile 的工具: {sorted(registered - declared)}\n"
        f"profiles.py 里的幽灵条目: {sorted(declared - registered)}"
    )


def test_tool_profiles_values_are_known_and_core_implies_all():
    for name, profiles in TOOL_PROFILES.items():
        assert profiles, f"{name} 的 profile 集合为空"
        unknown = set(profiles) - VALID_PROFILES
        assert not unknown, f"{name} 声明了未知 profile: {sorted(unknown)}"
        if "core" in profiles:
            assert profiles == VALID_PROFILES, (
                f"{name} 属于 core 但未包含全部领域 profile: {sorted(VALID_PROFILES - profiles)}"
            )


def test_unknown_tool_raises_instead_of_leaking_into_core():
    with pytest.raises(KeyError):
        is_tool_in_profile("undeclared_tool_xyz", "core")
    with pytest.raises(KeyError):
        is_tool_in_profile("undeclared_tool_xyz", "all")


def test_profile_aliases_and_counts():
    summary = profile_summary()
    profiles = summary["profiles"]
    assert profiles["core"]["tool_count"] < profiles["ctf"]["tool_count"]
    assert profiles["ctf"]["tool_count"] < profiles["general"]["tool_count"]
    assert profiles["general"]["tool_count"] < profiles["pe"]["tool_count"]
    assert profiles["pe"]["tool_count"] < profiles["android"]["tool_count"]
    assert profiles["android"]["tool_count"] < profiles["all"]["tool_count"]

    all_tools = set(TOOL_PROFILES)
    alias_pairs = [
        ("minimal", "core"),
        ("apk", "android"),
        ("apk-reverse", "android"),
        ("windows", "pe"),
        ("pe-reverse", "pe"),
        ("web", "ctf"),
        ("ctf-website", "ctf"),
        ("full", "all"),
    ]
    for alias, canonical in alias_pairs:
        assert {t for t in all_tools if is_tool_in_profile(t, alias)} == {
            t for t in all_tools if is_tool_in_profile(t, canonical)
        }
