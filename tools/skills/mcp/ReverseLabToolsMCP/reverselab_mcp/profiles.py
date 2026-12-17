"""MCP 工具 profile 归属表 —— 单一事实来源。

2026-11-26 重构（Phase 2）：此前 `registry._is_tool_in_profile()` 靠工具名前缀元组
（`_ANDROID_PREFIXES` / `_PE_ONLY_PREFIXES` 等）做隐式归类，未命中任何前缀的工具会静默
落入 `core`（全 profile 加载）。现在与 `effects.py` 采用同一套显式声明式设计：

  - 每个已注册工具必须在此表声明所属 profile 集合
  - 缺条目在 `profiles_for()` / `is_tool_in_profile()` 处直接 `KeyError`，不兜底
  - `tests/test_mcp_tool_profiles.py` 强制键集合与 `@_tool()` 注册表完全相等
"""

from __future__ import annotations

import sys

_WARNED_UNKNOWN_PROFILES: set[str] = set()

VALID_PROFILES: frozenset[str] = frozenset({"core", "pe", "android", "ctf", "general"})

# ── profile 组合预设 ────────────────────────────────────────────────
COMMON: frozenset[str] = VALID_PROFILES
SHARED_BINARY_CRYPTO: frozenset[str] = frozenset({"pe", "android", "general"})
PE_AND_GENERAL: frozenset[str] = frozenset({"pe", "general"})
CTF_AND_GENERAL: frozenset[str] = frozenset({"ctf", "general"})
PE_ONLY: frozenset[str] = frozenset({"pe"})
ANDROID_ONLY: frozenset[str] = frozenset({"android"})
CTF_ONLY: frozenset[str] = frozenset({"ctf"})

PROFILE_ALIASES: dict[str, str] = {
    "": "all",
    "all": "all",
    "full": "all",
    "minimal": "core",
    "core": "core",
    "android": "android",
    "apk": "android",
    "apk-reverse": "android",
    "pe": "pe",
    "pe-reverse": "pe",
    "windows": "pe",
    "general": "general",
    "ctf": "ctf",
    "web": "ctf",
    "ctf-website": "ctf",
}


# ── 逐工具 profile 声明（与 tools 包 @_tool() 严格 1:1）─────────────
TOOL_PROFILES: dict[str, frozenset[str]] = {
    # ── COMMON (30): core + 全部专精 profile ──
    # mcp_update
    "mcp_update_audit": COMMON,
    "mcp_tool_graph": COMMON,
    "project_skills_status": COMMON,
    # mutations (通用产物管理)
    "list_generated_artifacts": COMMON,
    "delete_generated_artifact": COMMON,
    "mutation_audit_tail": COMMON,
    # python_re_tools
    "python_re_tool_status": COMMON,
    "python_re_tool_install": COMMON,
    "python_re_tool_version": COMMON,
    # rea_bridge (通用视图/证据)
    "inspect_analysis_view": COMMON,
    "list_evidence_records": COMMON,
    # sample_crud
    "import_sample": COMMON,
    "list_samples": COMMON,
    "rename_sample": COMMON,
    "copy_sample": COMMON,
    "move_sample": COMMON,
    "quarantine_sample": COMMON,
    "delete_sample": COMMON,
    # toolbox (通用工具查询与启动)
    "toolbox_list": COMMON,
    "toolbox_version": COMMON,
    "toolbox_launch": COMMON,
    # triage (通用哈希)
    "hash_file": COMMON,
    # web_ctf (全板块共享 KB 入口)
    "kb_router": COMMON,
    "kb_read_file": COMMON,
    "kb_catalog": COMMON,
    # workspace_crud
    "workspace_read_text": COMMON,
    "workspace_write_text": COMMON,
    "workspace_copy_artifact": COMMON,
    "workspace_move_artifact": COMMON,
    "workspace_delete_artifact": COMMON,

    # ── SHARED_BINARY_CRYPTO (28): pe + android + general ──
    # ghidra_headless
    "ghidra_headless_analyze": SHARED_BINARY_CRYPTO,
    # ghidra_summary
    "ghidra_summary_list": SHARED_BINARY_CRYPTO,
    "ghidra_summary_overview": SHARED_BINARY_CRYPTO,
    "ghidra_summary_function_detail": SHARED_BINARY_CRYPTO,
    "ghidra_summary_functions": SHARED_BINARY_CRYPTO,
    "ghidra_summary_imports": SHARED_BINARY_CRYPTO,
    "ghidra_summary_strings": SHARED_BINARY_CRYPTO,
    "ghidra_summary_call_focus": SHARED_BINARY_CRYPTO,
    # mutations (字节级/pattern 补丁)
    "copy_sample_to_patches": SHARED_BINARY_CRYPTO,
    "patch_bytes": SHARED_BINARY_CRYPTO,
    "search_pattern": SHARED_BINARY_CRYPTO,
    "patch_pattern": SHARED_BINARY_CRYPTO,
    # patch_reports
    "generate_patch_report": SHARED_BINARY_CRYPTO,
    # rea_bridge (跨平台二进制检查)
    "inspect_go_binary": SHARED_BINARY_CRYPTO,
    "analyze_electron_app": SHARED_BINARY_CRYPTO,
    # rizin_write
    "rizin_write_bytes": SHARED_BINARY_CRYPTO,
    "rizin_assemble_bytes": SHARED_BINARY_CRYPTO,
    "rizin_assemble_patch": SHARED_BINARY_CRYPTO,
    # triage (通用二进制初筛)
    "die_scan": SHARED_BINARY_CRYPTO,
    "rizin_bin_info": SHARED_BINARY_CRYPTO,
    "rizin_sections": SHARED_BINARY_CRYPTO,
    "rizin_imports": SHARED_BINARY_CRYPTO,
    "rizin_strings": SHARED_BINARY_CRYPTO,
    # unpack_intake (通用解包/Frida 密码证据)
    "carve_payloads_from_dump": SHARED_BINARY_CRYPTO,
    "extract_frida_buffers": SHARED_BINARY_CRYPTO,
    "solve_crypto_from_evidence": SHARED_BINARY_CRYPTO,
    "postprocess_frida_crypto_result": SHARED_BINARY_CRYPTO,
    "make_crypto_replay_scaffold": SHARED_BINARY_CRYPTO,

    # ── PE_ONLY (16): pe ──
    # analysis_notes
    "triage_to_notes": PE_ONLY,
    # crypto_unpack
    "make_pe_crypto_unpack_plan": PE_ONLY,
    # debug_scripts
    "make_x64dbg_breakpoint_script": PE_ONLY,
    # ioc_extract
    "extract_iocs_from_summary": PE_ONLY,
    "refine_ioc_sources": PE_ONLY,
    # mutations (PE RVA/VA)
    "pe_address_to_offset": PE_ONLY,
    "patch_pe_bytes": PE_ONLY,
    # procmon_filters
    "make_procmon_filters": PE_ONLY,
    # sigma_stub
    "make_sigma_stub": PE_ONLY,
    # toolbox (Procmon)
    "procmon_start_capture": PE_ONLY,
    "procmon_stop_capture": PE_ONLY,
    "procmon_export_csv": PE_ONLY,
    # triage
    "triage_pe": PE_ONLY,
    # workflow
    "sample_full_workup": PE_ONLY,
    "sample_autopilot_round": PE_ONLY,
    # yara_stub
    "make_yara_stub": PE_ONLY,

    # ── ANDROID_ONLY (32): android ──
    "android_app_baseline": ANDROID_ONLY,
    "android_device_info": ANDROID_ONLY,
    "android_list_packages": ANDROID_ONLY,
    "android_install_apk": ANDROID_ONLY,
    "android_mumu_instance_info": ANDROID_ONLY,
    "android_adb_connect": ANDROID_ONLY,
    "android_uninstall_package": ANDROID_ONLY,
    "android_pull_artifact_recipe": ANDROID_ONLY,
    "android_start_package": ANDROID_ONLY,
    "android_adb_devices": ANDROID_ONLY,
    "android_push_file": ANDROID_ONLY,
    "android_package_fs_recipe": ANDROID_ONLY,
    "android_force_stop": ANDROID_ONLY,
    "android_pull_file": ANDROID_ONLY,
    "android_logcat_dump": ANDROID_ONLY,
    "android_frida_ensure_server": ANDROID_ONLY,
    "android_clear_logcat": ANDROID_ONLY,
    "android_runtime_file_watch_recipe": ANDROID_ONLY,
    "android_current_activity": ANDROID_ONLY,
    "android_frida_install_status": ANDROID_ONLY,
    "android_package_paths": ANDROID_ONLY,
    "android_pull_package_apk": ANDROID_ONLY,
    "android_http_observation_recipe": ANDROID_ONLY,
    "android_frida_status": ANDROID_ONLY,
    "android_frida_processes": ANDROID_ONLY,
    "android_capture_screenshot": ANDROID_ONLY,
    "android_frida_run_script": ANDROID_ONLY,
    "android_package_info": ANDROID_ONLY,
    "android_crypto_unpack_recipe": ANDROID_ONLY,
    "android_frida_template_library": ANDROID_ONLY,
    "android_frida_render_template": ANDROID_ONLY,
    # unpack_intake (Android 专项解析)
    "parse_android_crypto_unpack_result": ANDROID_ONLY,

    # ── CTF_ONLY (9): ctf ──
    "http_probe": CTF_ONLY,
    "ctf_new_challenge": CTF_ONLY,
    "ctf_autopilot_round": CTF_ONLY,
    "run_ctf_tool": CTF_ONLY,
    "ctf_tool_status": CTF_ONLY,
    "ctf_save_request": CTF_ONLY,
    "run_sqlmap_request": CTF_ONLY,
    "burp_status": CTF_ONLY,
    "burp_launch": CTF_ONLY,

    # ── PE_AND_GENERAL (6): IDA-first 静态分析与 .NET 适配器 ──
    "static_backend_status": PE_AND_GENERAL,
    "ida_headless_analyze": PE_AND_GENERAL,
    "static_headless_analyze": PE_AND_GENERAL,
    "dotnet_metadata": PE_AND_GENERAL,
    "dotnet_list_types": PE_AND_GENERAL,
    "dotnet_decompile_type": PE_AND_GENERAL,

    # ── CTF_AND_GENERAL (3): PCAP 与 WASM 原生适配器 ──
    "pcap_summary": CTF_AND_GENERAL,
    "pcap_extract_http": CTF_AND_GENERAL,
    "wasm_info": CTF_AND_GENERAL,
}


def normalize_profile(profile: str) -> str:
    key = profile.strip().lower()
    return PROFILE_ALIASES.get(key, key)


def profiles_for(tool_name: str) -> frozenset[str]:
    """返回工具声明的 profile 集合；未登记的工具直接抛 KeyError。"""
    return TOOL_PROFILES[tool_name]


def is_tool_in_profile(tool_name: str, profile: str) -> bool:
    """判断工具是否属于指定 profile；未知工具直接 KeyError，防止静默泄漏进 core。"""
    declared = profiles_for(tool_name)
    canonical = normalize_profile(profile)
    if canonical == "all":
        return True
    if canonical not in VALID_PROFILES:
        if canonical not in _WARNED_UNKNOWN_PROFILES:
            _WARNED_UNKNOWN_PROFILES.add(canonical)
            print(
                f"[reverse_lab_tools] WARNING: unknown MCP profile {profile!r}; "
                f"falling back to 'all'. Valid: {', '.join(sorted(VALID_PROFILES))}, all",
                file=sys.stderr,
                flush=True,
            )
        return True
    return canonical in declared
