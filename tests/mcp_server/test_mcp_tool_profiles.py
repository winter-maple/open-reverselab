"""声明式 MCP profile 表必须与注册工具严格一致，并守住瘦身边界。"""

from __future__ import annotations

from pathlib import Path

import pytest

from reverselab_mcp.effects import registered_tool_defs
from reverselab_mcp.profiles import (
    PROFILE_DESCRIPTIONS,
    TOOL_PROFILES,
    VALID_PROFILES,
    is_tool_in_profile,
)
from reverselab_mcp.registry import profile_summary


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "reverselab_mcp" / "tools"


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


def test_profile_slimming_boundaries_and_ops_isolation():
    """核心底座保持精简，运维/写删工具收口进 ops，Android 主力与底层 ADB 分层。"""
    all_tools = set(TOOL_PROFILES)
    core_tools = {t for t in all_tools if is_tool_in_profile(t, "core")}
    ops_tools = {t for t in all_tools if is_tool_in_profile(t, "ops")}
    ctf_tools = {t for t in all_tools if is_tool_in_profile(t, "ctf")}
    general_tools = {t for t in all_tools if is_tool_in_profile(t, "general")}
    android_tools = {t for t in all_tools if is_tool_in_profile(t, "android")}
    android_full_tools = {t for t in all_tools if is_tool_in_profile(t, "android-full")}
    pe_tools = {t for t in all_tools if is_tool_in_profile(t, "pe")}
    pe_full_tools = {t for t in all_tools if is_tool_in_profile(t, "pe-full")}

    # core 保留 60k spill 续读入口与通用路由/取证底座，但绝不再混入运维写删
    assert len(core_tools) <= 12
    assert {"kb_router", "hash_file", "import_sample", "list_samples", "workspace_read_text", "mcp_tool_graph"} <= core_tools

    ops_only_sample = {
        "workspace_write_text",
        "workspace_delete_artifact",
        "delete_sample",
        "rename_sample",
        "python_re_tool_install",
        "toolbox_launch",
        "mcp_update_audit",
    }
    assert ops_only_sample <= ops_tools
    for domain_name, domain_set in (
        ("core", core_tools),
        ("ctf", ctf_tools),
        ("general", general_tools),
        ("android", android_tools),
        ("pe", pe_tools),
        ("pe-full", pe_full_tools),
    ):
        leaked = ops_only_sample & domain_set
        assert not leaked, f"运维工具泄漏进 {domain_name} profile: {sorted(leaked)}"

    # android 主力聚焦高层 recipe/Frida/JNI 静态（含 Frida 异步安装状态轮询闭环）；
    # 底层原始 ADB 包装收口进 android-full
    assert {
        "android_app_baseline",
        "android_crypto_unpack_recipe",
        "android_frida_ensure_server",
        "android_frida_install_status",
        "android_frida_run_script",
        "static_headless_analyze",
    } <= android_tools
    assert android_tools < android_full_tools
    raw_adb_sample = {"android_install_apk", "android_push_file", "android_capture_screenshot"}
    assert raw_adb_sample <= android_full_tools
    assert not (raw_adb_sample & android_tools)

    # pe 主力聚焦日常 PE/恶意样本静态、混淆字符串、原生 Diff、IOC/YARA/Sigma、计划与工作流；
    # 底层二进制/PE 补丁与宿主机实时 Procmon 抓取三件套收口进 pe-full
    assert {
        "triage_pe",
        "static_headless_analyze",
        "extract_obfuscated_strings",
        "diff_binary_artifacts",
        "extract_iocs_from_summary",
        "make_yara_stub",
        "make_sigma_stub",
        "sample_full_workup",
    } <= pe_tools
    assert pe_tools < pe_full_tools
    pe_full_only_sample = {
        "patch_pe_bytes",
        "pe_address_to_offset",
        "patch_bytes",
        "procmon_start_capture",
        "procmon_stop_capture",
        "procmon_export_csv",
    }
    assert pe_full_only_sample <= pe_full_tools
    assert not (pe_full_only_sample & pe_tools)


def test_profile_aliases_descriptions_and_counts():
    summary = profile_summary()
    profiles = summary["profiles"]

    for name in (*VALID_PROFILES, "all"):
        assert name in profiles
        assert PROFILE_DESCRIPTIONS.get(name), f"{name} missing description"
        assert profiles[name]["description"] == PROFILE_DESCRIPTIONS[name]

    assert profiles["core"]["tool_count"] < profiles["ctf"]["tool_count"]
    assert profiles["ctf"]["tool_count"] < profiles["ops"]["tool_count"]
    assert profiles["ops"]["tool_count"] < profiles["pe"]["tool_count"]
    assert profiles["pe"]["tool_count"] < profiles["general"]["tool_count"]
    assert profiles["general"]["tool_count"] < profiles["android"]["tool_count"]
    assert profiles["android"]["tool_count"] < profiles["pe-full"]["tool_count"]
    assert profiles["pe-full"]["tool_count"] < profiles["android-full"]["tool_count"]
    assert profiles["android-full"]["tool_count"] < profiles["all"]["tool_count"]

    # 每个日常领域 profile 相比 all 至少裁剪一半以上工具面
    for slim in ("core", "ctf", "ops", "pe", "general", "android"):
        assert profiles[slim]["reduction_pct"] >= 50.0, f"{slim} reduction_pct too low: {profiles[slim]}"

    all_tools = set(TOOL_PROFILES)
    alias_pairs = [
        ("minimal", "core"),
        ("admin", "ops"),
        ("housekeeping", "ops"),
        ("maintenance", "ops"),
        ("apk", "android"),
        ("apk-reverse", "android"),
        ("apk-full", "android-full"),
        ("windows", "pe"),
        ("pe-reverse", "pe"),
        ("pe-full", "pe-full"),
        ("pe-reverse-full", "pe-full"),
        ("windows-full", "pe-full"),
        ("web", "ctf"),
        ("ctf-website", "ctf"),
        ("full", "all"),
    ]
    for alias, canonical in alias_pairs:
        assert {t for t in all_tools if is_tool_in_profile(t, alias)} == {
            t for t in all_tools if is_tool_in_profile(t, canonical)
        }


def test_build_mcp_filters_dynamically_by_profile():
    """@_tool() 不在 import 期丢工具；build_mcp(profile=...) 可在同一进程内按 profile 构造实例。"""
    pytest.importorskip("mcp.server.fastmcp", reason="mcp SDK not installed in this interpreter")
    from reverselab_mcp import server  # noqa: F401 - 确保所有工具模块完成注册
    from reverselab_mcp.registry import build_mcp

    core_srv = build_mcp(profile="core")
    ops_srv = build_mcp(profile="ops")
    all_srv = build_mcp(profile="all")

    core_tools = set(core_srv._tool_manager._tools)
    ops_tools = set(ops_srv._tool_manager._tools)
    all_tools = set(all_srv._tool_manager._tools)

    assert core_tools == {t for t in TOOL_PROFILES if is_tool_in_profile(t, "core")}
    assert ops_tools == {t for t in TOOL_PROFILES if is_tool_in_profile(t, "ops")}
    assert all_tools == set(TOOL_PROFILES)


def test_mcp_tool_graph_filters_by_profile():
    from reverselab_mcp.tools.mcp_update import mcp_tool_graph

    full = mcp_tool_graph()
    core = mcp_tool_graph(profile="core")
    pe = mcp_tool_graph(profile="pe")
    android = mcp_tool_graph(profile="android")

    assert full["counts"]["edges"] >= pe["counts"]["edges"] >= core["counts"]["edges"]
    for prof_name, graph in (("core", core), ("pe", pe), ("android", android)):
        for edge in graph["edges"]:
            assert is_tool_in_profile(edge["from"], prof_name)
            assert is_tool_in_profile(edge["to"], prof_name)


def test_async_paired_tools_are_co_located_in_profiles():
    """异步启动类工具与配套状态轮询/停止工具必须在同一 profile 中同时可达。"""
    async_pairs = (
        ("android_frida_ensure_server", "android_frida_install_status"),
        ("procmon_start_capture", "procmon_stop_capture"),
        ("procmon_start_capture", "procmon_export_csv"),
    )
    for profile_name in VALID_PROFILES:
        for starter, companion in async_pairs:
            if is_tool_in_profile(starter, profile_name):
                assert is_tool_in_profile(companion, profile_name), (
                    f"profile {profile_name!r} 暴露了 {starter} 却缺少配套工具 {companion}"
                )

    # 明确锁定 android 精简 profile 闭环
    assert is_tool_in_profile("android_frida_ensure_server", "android")
    assert is_tool_in_profile("android_frida_install_status", "android")
