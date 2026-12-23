"""MCP 工具 profile 归属表 —— 单一事实来源。

2026-11-26 重构（Phase 2）：此前 `registry._is_tool_in_profile()` 靠工具名前缀元组
（`_ANDROID_PREFIXES` / `_PE_ONLY_PREFIXES` 等）做隐式归类，未命中任何前缀的工具会静默
落入 `core`（全 profile 加载）。现在与 `effects.py` 采用同一套显式声明式设计：

  - 每个已注册工具必须在此表声明所属 profile 集合
  - 缺条目在 `profiles_for()` / `is_tool_in_profile()` 处直接 `KeyError`，不兜底
  - `tests/test_mcp_tool_profiles.py` 强制键集合与 `@_tool()` 注册表完全相等

2026-12-17 Profile 瘦身：
  - `core`（`COMMON`）从 30 个压到 10 个，仅保留跨领域必需的只读路由/取证底座与 `import_sample`
  - 新增 `ops` profile 承接工作区写操作、样本库运维、Python 逆向库安装、工具箱与自省工具
  - `android` 收口为精简主力（MuMu + 6 个高层 recipe + Frida + JNI 静态/密码），
    原始细粒度 ADB 原子命令与二进制补丁工具归入 `android-full`
"""

from __future__ import annotations

import sys

_WARNED_UNKNOWN_PROFILES: set[str] = set()

VALID_PROFILES: frozenset[str] = frozenset(
    {"core", "ops", "ctf", "general", "pe", "android", "android-full"}
)

PROFILE_DESCRIPTIONS: dict[str, str] = {
    "core": "Minimal universal base: KB routing, file hashing, sample intake/list, evidence view, spill reader, tool graph",
    "ops": "Workspace/sample housekeeping, Python RE deps, toolbox launcher, and MCP self-audit",
    "ctf": "Web CTF, HTTP/SQLMap/Burp, plus PCAP and WASM native inspection",
    "general": "Cross-platform ELF/Go/Electron/.NET/PCAP/WASM/crypto analysis and binary patching",
    "android": "Slim Android APK/JNI/Frida workflow: MuMu, 6 high-level recipes, Frida core, and native static/crypto",
    "pe": "Windows PE/malware triage, IDA/Ghidra static analysis, IOC/YARA/Sigma, Procmon, patching, and workup",
    "android-full": "Full Android workflow including low-level raw ADB atomic wrappers and binary patching",
    "all": "All registered reverse_lab_tools without profile filtering",
}

# ── profile 组合预设 ────────────────────────────────────────────────
COMMON: frozenset[str] = VALID_PROFILES
OPS_ONLY: frozenset[str] = frozenset({"ops"})
INVESTIGATION_PROFILES: frozenset[str] = frozenset({"ctf", "general", "pe", "android", "android-full"})
SHARED_BINARY_ANALYSIS: frozenset[str] = frozenset({"pe", "general", "android", "android-full"})
SHARED_PATCHING: frozenset[str] = frozenset({"pe", "general", "android-full"})
PE_AND_GENERAL: frozenset[str] = frozenset({"pe", "general"})
PE_GENERAL_CTF: frozenset[str] = frozenset({"pe", "general", "ctf"})
CTF_AND_GENERAL: frozenset[str] = frozenset({"ctf", "general"})
GENERAL_AND_ANDROID: frozenset[str] = frozenset({"general", "android", "android-full"})
PE_ONLY: frozenset[str] = frozenset({"pe"})
ANDROID_CORE: frozenset[str] = frozenset({"android", "android-full"})
ANDROID_FULL_ONLY: frozenset[str] = frozenset({"android-full"})
CTF_ONLY: frozenset[str] = frozenset({"ctf"})

PROFILE_ALIASES: dict[str, str] = {
    "": "all",
    "all": "all",
    "full": "all",
    "minimal": "core",
    "core": "core",
    "ops": "ops",
    "admin": "ops",
    "housekeeping": "ops",
    "maintenance": "ops",
    "android": "android",
    "apk": "android",
    "apk-reverse": "android",
    "android-full": "android-full",
    "apk-full": "android-full",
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
    # ── COMMON (10): core + 全部专精 profile 的精简底座 ──
    # web_ctf (全板块共享 KB 入口)
    "kb_router": COMMON,
    "kb_read_file": COMMON,
    "kb_catalog": COMMON,
    # triage / sample_crud (通用哈希与样本入库/列举)
    "hash_file": COMMON,
    "import_sample": COMMON,
    "list_samples": COMMON,
    # rea_bridge (通用视图切片与证据账本)
    "inspect_analysis_view": COMMON,
    "list_evidence_records": COMMON,
    # workspace_crud (只读 spill 续读入口 —— 60k 截断契约强依赖)
    "workspace_read_text": COMMON,
    # mcp_update (只读接线图自省)
    "mcp_tool_graph": COMMON,

    # ── OPS_ONLY (20): 运维 / 样本整理 / 工作区写删 / 依赖安装 / GUI 工具箱 ──
    # mcp_update
    "mcp_update_audit": OPS_ONLY,
    "project_skills_status": OPS_ONLY,
    # mutations (产物清理与审计日志)
    "list_generated_artifacts": OPS_ONLY,
    "delete_generated_artifact": OPS_ONLY,
    "mutation_audit_tail": OPS_ONLY,
    # python_re_tools
    "python_re_tool_status": OPS_ONLY,
    "python_re_tool_install": OPS_ONLY,
    "python_re_tool_version": OPS_ONLY,
    # sample_crud (样本库整理与清理)
    "rename_sample": OPS_ONLY,
    "copy_sample": OPS_ONLY,
    "move_sample": OPS_ONLY,
    "quarantine_sample": OPS_ONLY,
    "delete_sample": OPS_ONLY,
    # toolbox (通用工具查询与 GUI 启动)
    "toolbox_list": OPS_ONLY,
    "toolbox_version": OPS_ONLY,
    "toolbox_launch": OPS_ONLY,
    # workspace_crud (与现代宿主 Agent 文件写删工具重叠，收口至 ops)
    "workspace_write_text": OPS_ONLY,
    "workspace_copy_artifact": OPS_ONLY,
    "workspace_move_artifact": OPS_ONLY,
    "workspace_delete_artifact": OPS_ONLY,

    # ── SHARED_BINARY_ANALYSIS (21): pe + general + android + android-full ──
    # static_analysis / ida_headless / ghidra_headless (原生 PE/ELF/.so 静态后端)
    "static_backend_status": SHARED_BINARY_ANALYSIS,
    "ida_headless_analyze": SHARED_BINARY_ANALYSIS,
    "static_headless_analyze": SHARED_BINARY_ANALYSIS,
    "ghidra_headless_analyze": SHARED_BINARY_ANALYSIS,
    # ghidra_summary (IDA 与 Ghidra 同构摘要查询)
    "ghidra_summary_list": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_overview": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_function_detail": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_functions": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_imports": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_strings": SHARED_BINARY_ANALYSIS,
    "ghidra_summary_call_focus": SHARED_BINARY_ANALYSIS,
    # triage (通用二进制只读初筛)
    "die_scan": SHARED_BINARY_ANALYSIS,
    "rizin_bin_info": SHARED_BINARY_ANALYSIS,
    "rizin_sections": SHARED_BINARY_ANALYSIS,
    "rizin_imports": SHARED_BINARY_ANALYSIS,
    "rizin_strings": SHARED_BINARY_ANALYSIS,
    # unpack_intake (通用解包/Frida 密码证据)
    "carve_payloads_from_dump": SHARED_BINARY_ANALYSIS,
    "extract_frida_buffers": SHARED_BINARY_ANALYSIS,
    "solve_crypto_from_evidence": SHARED_BINARY_ANALYSIS,
    "postprocess_frida_crypto_result": SHARED_BINARY_ANALYSIS,
    "make_crypto_replay_scaffold": SHARED_BINARY_ANALYSIS,

    # ── SHARED_PATCHING (8): pe + general + android-full ──
    # mutations (字节级/pattern 补丁)
    "copy_sample_to_patches": SHARED_PATCHING,
    "patch_bytes": SHARED_PATCHING,
    "search_pattern": SHARED_PATCHING,
    "patch_pattern": SHARED_PATCHING,
    # patch_reports
    "generate_patch_report": SHARED_PATCHING,
    # rizin_write
    "rizin_write_bytes": SHARED_PATCHING,
    "rizin_assemble_bytes": SHARED_PATCHING,
    "rizin_assemble_patch": SHARED_PATCHING,

    # ── PE_AND_GENERAL (5): 桌面/跨平台专项静态适配器 ──
    # dotnet
    "dotnet_metadata": PE_AND_GENERAL,
    "dotnet_list_types": PE_AND_GENERAL,
    "dotnet_decompile_type": PE_AND_GENERAL,
    # rea_bridge (Go / Electron 桌面应用)
    "inspect_go_binary": PE_AND_GENERAL,
    "analyze_electron_app": PE_AND_GENERAL,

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

    # ── ANDROID_CORE (19): android + android-full（高层 recipe、MuMu、Frida 核心）──
    # MuMu / ADB 连接就绪
    "android_mumu_instance_info": ANDROID_CORE,
    "android_adb_connect": ANDROID_CORE,
    "android_adb_devices": ANDROID_CORE,
    # 6 个高层取证与动态观察 recipe
    "android_app_baseline": ANDROID_CORE,
    "android_pull_artifact_recipe": ANDROID_CORE,
    "android_package_fs_recipe": ANDROID_CORE,
    "android_runtime_file_watch_recipe": ANDROID_CORE,
    "android_http_observation_recipe": ANDROID_CORE,
    "android_crypto_unpack_recipe": ANDROID_CORE,
    # Frida 运行时与模板库（含异步安装状态轮询闭环）
    "android_frida_ensure_server": ANDROID_CORE,
    "android_frida_install_status": ANDROID_CORE,
    "android_frida_status": ANDROID_CORE,
    "android_frida_processes": ANDROID_CORE,
    "android_frida_run_script": ANDROID_CORE,
    "android_frida_template_library": ANDROID_CORE,
    "android_frida_render_template": ANDROID_CORE,
    # 高频取证辅助
    "android_pull_package_apk": ANDROID_CORE,
    "android_logcat_dump": ANDROID_CORE,
    # unpack_intake (Android 专项解析)
    "parse_android_crypto_unpack_result": ANDROID_CORE,

    # ── ANDROID_FULL_ONLY (13): android-full（底层原始 ADB 原子包装）──
    "android_device_info": ANDROID_FULL_ONLY,
    "android_list_packages": ANDROID_FULL_ONLY,
    "android_install_apk": ANDROID_FULL_ONLY,
    "android_uninstall_package": ANDROID_FULL_ONLY,
    "android_start_package": ANDROID_FULL_ONLY,
    "android_force_stop": ANDROID_FULL_ONLY,
    "android_clear_logcat": ANDROID_FULL_ONLY,
    "android_push_file": ANDROID_FULL_ONLY,
    "android_pull_file": ANDROID_FULL_ONLY,
    "android_current_activity": ANDROID_FULL_ONLY,
    "android_package_paths": ANDROID_FULL_ONLY,
    "android_capture_screenshot": ANDROID_FULL_ONLY,
    "android_package_info": ANDROID_FULL_ONLY,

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

    # ── CTF_AND_GENERAL (3): PCAP 与 WASM 原生适配器 ──
    "pcap_summary": CTF_AND_GENERAL,
    "pcap_extract_http": CTF_AND_GENERAL,
    "wasm_info": CTF_AND_GENERAL,

    # ── INVESTIGATION_PROFILES (4): Case 证据与假设账本（全分析板块共享，保持 core 精简） ──
    "case_state": INVESTIGATION_PROFILES,
    "case_attach_evidence": INVESTIGATION_PROFILES,
    "case_record_claim": INVESTIGATION_PROFILES,
    "case_export_report": INVESTIGATION_PROFILES,

    # ── 零依赖原生格式适配器、自治闭环与跨版本差分 (8) ──
    "triage_apk": ANDROID_CORE,
    "triage_elf": CTF_AND_GENERAL,
    "inspect_python_bundle": PE_GENERAL_CTF,
    "diff_static_summaries": SHARED_BINARY_ANALYSIS,
    "triage_macho": CTF_AND_GENERAL,
    "inspect_rust_binary": SHARED_BINARY_ANALYSIS,
    "inspect_firmware_image": GENERAL_AND_ANDROID,
    "re_autopilot_run": SHARED_BINARY_ANALYSIS,
}


def normalize_profile(profile: str) -> str:
    key = profile.strip().lower()
    return PROFILE_ALIASES.get(key, key)


_INLINE_PROFILES: dict[str, frozenset[str]] = {}


def register_inline_profiles(tool_name: str, profiles: frozenset[str]) -> None:
    """Register inline profile memberships supplied directly on `@_tool(profiles=...)`."""
    _INLINE_PROFILES[tool_name] = frozenset(profiles)


def profiles_for(tool_name: str) -> frozenset[str]:
    """返回工具声明的 profile 集合；未登记的工具直接抛 KeyError。"""
    if tool_name in _INLINE_PROFILES:
        return _INLINE_PROFILES[tool_name]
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
                f"falling back to 'core' (fail-closed). Valid: {', '.join(sorted(VALID_PROFILES))}, all",
                file=sys.stderr,
                flush=True,
            )
        return "core" in declared
    return canonical in declared
