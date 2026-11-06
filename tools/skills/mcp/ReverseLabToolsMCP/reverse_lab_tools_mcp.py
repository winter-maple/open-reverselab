# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "mcp>=1.2.0,<2",
#     "pycryptodome>=3.20.0,<4",
# ]
# ///

from __future__ import annotations

import argparse
import json
import sys

from reverselab_mcp.config import REVERSE_ROOT, SERVER_NAME, linked_worktree_notice
from reverselab_mcp.paths import resolve_file
from reverselab_mcp.registry import _safe_call, build_mcp, profile_summary

# import 各工具模块：模块级 @_tool() 装饰器在 import 时完成注册。
# 广告契约（签名/docstring/返回类型）与实现在同一处，见 reverselab_mcp/registry.py。
from reverselab_mcp.tools import (  # noqa: F401 - import 即注册
    analysis_notes,
    android_mumu,
    crypto_unpack,
    debug_scripts,
    ghidra_headless,
    ghidra_summary,
    ioc_extract,
    mcp_update,
    mutations,
    patch_reports,
    procmon_filters,
    python_re_tools,
    rea_bridge,
    rizin_write,
    sample_crud,
    sigma_stub,
    toolbox,
    triage,
    unpack_intake,
    web_ctf,
    workflow,
    workspace_crud,
    yara_stub,
)

# 实例化：把各工具模块记录的注册落成 FastMCP 工具（见 reverselab_mcp/registry.py）。
mcp = build_mcp()


def _self_test(path: str) -> int:
    target = str(resolve_file(path))
    checks = {
        "hash_file": _safe_call(triage.hash_file, target),
        "die_scan": _safe_call(triage.die_scan, target),
        "rizin_bin_info": _safe_call(triage.rizin_bin_info, target),
        "rizin_sections": _safe_call(triage.rizin_sections, target),
        "rizin_imports": _safe_call(triage.rizin_imports, target, limit=10),
        "rizin_strings": _safe_call(triage.rizin_strings, target, limit=10),
        "triage_pe": _safe_call(triage.triage_pe, target, write_markdown=True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _headless_test(path: str) -> int:
    target = str(resolve_file(path))
    result = _safe_call(ghidra_headless.ghidra_headless_analyze, 
        target,
        project_name="mcp_headless_smoke",
        overwrite=True,
        analysis_timeout_seconds=600,
        process_timeout_seconds=1800,
        function_limit=30,
        string_limit=30,
        import_limit=30,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("returncode") == 0 and result.get("summary") else 1


def _summary_test(summary_path: str = "") -> int:
    checks = {
        "ghidra_summary_list": _safe_call(ghidra_summary.ghidra_summary_list, ),
        "ghidra_summary_overview": _safe_call(ghidra_summary.ghidra_summary_overview, summary_path),
        "ghidra_summary_functions": _safe_call(ghidra_summary.ghidra_summary_functions, summary_path, query="entry", limit=5),
        "ghidra_summary_imports": _safe_call(ghidra_summary.ghidra_summary_imports, summary_path, query="Create", limit=5),
        "ghidra_summary_strings": _safe_call(ghidra_summary.ghidra_summary_strings, summary_path, query="dll", limit=5),
        "ghidra_summary_call_focus": _safe_call(ghidra_summary.ghidra_summary_call_focus, summary_path, query="Create\nhttp", behavior="network", limit=5),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _mutation_test(path: str) -> int:
    target = str(resolve_file(path))
    copied = _safe_call(mutations.copy_sample_to_patches, target, case_name="mcp_mutation_smoke", output_name="notepad_copy.exe", overwrite=True)
    patched = _safe_call(mutations.patch_bytes, target, offset=0, new_bytes_hex="5A", case_name="mcp_mutation_smoke", overwrite=True)
    delete_copy = _safe_call(mutations.copy_sample_to_patches, target, case_name="mcp_mutation_delete_smoke", output_name="delete_me.exe", overwrite=True)
    dry_delete = _safe_call(mutations.delete_generated_artifact, delete_copy.get("destination_path", ""), dry_run=True)
    real_delete = _safe_call(mutations.delete_generated_artifact, delete_copy.get("destination_path", ""), dry_run=False)
    checks = {
        "copy_sample_to_patches": copied,
        "patch_bytes": patched,
        "delete_generated_artifact_dry_run": dry_delete,
        "delete_generated_artifact": real_delete,
        "list_generated_artifacts": _safe_call(mutations.list_generated_artifacts, "patches", limit=10),
        "mutation_audit_tail": _safe_call(mutations.mutation_audit_tail, limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _pe_patch_test(path: str) -> int:
    target = str(resolve_file(path))
    rva_mapping = _safe_call(mutations.pe_address_to_offset, target, "0x0", address_type="rva")
    image_base = rva_mapping.get("image_base", 0)
    va_mapping = _safe_call(mutations.pe_address_to_offset, target, f"0x{image_base:X}", address_type="va")
    patched = _safe_call(mutations.patch_pe_bytes, 
        target,
        address="0x0",
        new_bytes_hex="5A",
        address_type="rva",
        case_name="mcp_pe_patch_smoke",
        overwrite=True,
    )
    checks = {
        "pe_address_to_offset_rva0": rva_mapping,
        "pe_address_to_offset_image_base": va_mapping,
        "patch_pe_bytes": patched,
        "mutation_audit_tail": _safe_call(mutations.mutation_audit_tail, limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _pattern_test(path: str) -> int:
    target = str(resolve_file(path))
    search = _safe_call(mutations.search_pattern, target, "4D 5A ?? 00 03 00 00 00", max_matches=3)
    patched = _safe_call(mutations.patch_pattern, 
        target,
        pattern="4D 5A ?? 00 03 00 00 00",
        new_bytes_hex="5A 5A 90 00 03 00 00 00",
        occurrence=0,
        require_unique=True,
        case_name="mcp_pattern_patch_smoke",
        overwrite=True,
    )
    report = _safe_call(patch_reports.generate_patch_report, source_contains="notepad.exe", limit=20)
    checks = {
        "search_pattern": search,
        "patch_pattern": patched,
        "generate_patch_report": report,
        "mutation_audit_tail": _safe_call(mutations.mutation_audit_tail, limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _toolbox_test() -> int:
    listed = _safe_call(toolbox.toolbox_list, )
    checks = {
        "toolbox_list": listed,
        "toolbox_version_rz_bin": _safe_call(toolbox.toolbox_version, "rz_bin"),
        "toolbox_version_rz_hash": _safe_call(toolbox.toolbox_version, "rz_hash"),
        "toolbox_version_die_cli": _safe_call(toolbox.toolbox_version, "die_cli"),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _debug_script_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(debug_scripts.make_x64dbg_breakpoint_script, 
        sample_path=target,
        summary_path=summary_path,
        presets="loader,file,registry,network,crypto,antidebug",
        function_query="FUN_140001",
        function_limit=3,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _procmon_filter_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(procmon_filters.make_procmon_filters, 
        sample_path=target,
        summary_path=summary_path,
        presets="file,registry,process,network,image",
        include_noise_excludes=True,
        max_path_hints=6,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") and result.get("csv_path") else 1


def _triage_note_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    output = str((analysis_notes.NOTES_DIR / "notepad_generated_analysis.md").resolve()) if hasattr(analysis_notes, "NOTES_DIR") else ""
    result = _safe_call(analysis_notes.triage_to_notes, 
        sample_path=target,
        summary_path=summary_path,
        output_path=output,
        overwrite=True,
        max_functions=8,
        max_imports=12,
        max_strings=12,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _ioc_extract_test(path: str, summary_path: str = "", note_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(ioc_extract.extract_iocs_from_summary, summary_path, target, note_path, "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("json_path") and result.get("markdown_path") else 1


def _yara_stub_test(path: str, summary_path: str = "", ioc_json_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(yara_stub.make_yara_stub, 
        sample_path=target,
        summary_path=summary_path,
        ioc_json_path=ioc_json_path,
        rule_name="notepad_auto",
        max_strings=8,
        max_imports=4,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("rule_path") and result.get("manifest_path") else 1


def _pe_crypto_unpack_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(crypto_unpack.make_pe_crypto_unpack_plan, 
        sample_path=target,
        summary_path=summary_path,
        mode="both",
        include_frida=True,
        focus_limit=8,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("plan_path") and result.get("x64dbg_script_path") else 1


def _carve_payloads_test(path: str) -> int:
    target = str(resolve_file(path))
    result = _safe_call(unpack_intake.carve_payloads_from_dump, target, "cli", True, 5, 128, False)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _android_crypto_parse_test(path: str) -> int:
    result = _safe_call(unpack_intake.parse_android_crypto_unpack_result, path, "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _frida_buffer_extract_test(path: str) -> int:
    result = _safe_call(unpack_intake.extract_frida_buffers, path, "cli", True, True, 10)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _crypto_replay_scaffold_test(path: str) -> int:
    result = _safe_call(unpack_intake.make_crypto_replay_scaffold, path, "", "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("script_path") else 1


def _crypto_solve_test(path: str) -> int:
    result = _safe_call(unpack_intake.solve_crypto_from_evidence, path, "cli", "", True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _frida_crypto_postprocess_test(path: str) -> int:
    result = _safe_call(unpack_intake.postprocess_frida_crypto_result, path, "cli", "", True, True, True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _sigma_stub_test(path: str, summary_path: str = "", ioc_json_path: str = "") -> int:
    target = str(resolve_file(path))
    result = _safe_call(sigma_stub.make_sigma_stub, 
        sample_path=target,
        summary_path=summary_path,
        ioc_json_path=ioc_json_path,
        rule_name="notepad_auto",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("yaml_path") and result.get("manifest_path") else 1


def _procmon_export_test(pml_path: str, config_path: str = "") -> int:
    result = _safe_call(toolbox.procmon_export_csv, 
        pml_path=pml_path,
        output_path="",
        load_config_path=config_path,
        apply_filter=False,
        terminate_when_done=True,
        wait_timeout=20,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _ioc_refine_test(ioc_json_path: str) -> int:
    result = _safe_call(ioc_extract.refine_ioc_sources, ioc_json_path=ioc_json_path, output_path="")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("json_path") and result.get("markdown_path") else 1


def _workspace_crud_test() -> int:
    test_dir = REVERSE_ROOT
    base = str(test_dir / "notes" / "mcp_workspace_crud_test.md")
    copy_path = str(test_dir / "reports" / "mcp_workspace_crud_test_copy.md")
    moved_path = str(test_dir / "reports" / "mcp_workspace_crud_test_moved.md")
    checks = {
        "workspace_write_text_create": _safe_call(workspace_crud.workspace_write_text, base, "# CRUD Test\n", mode="replace", create_dirs=True, overwrite=True),
        "workspace_write_text_append": _safe_call(workspace_crud.workspace_write_text, base, "append line\n", mode="append", create_dirs=True, overwrite=True),
        "workspace_read_text": _safe_call(workspace_crud.workspace_read_text, base, max_chars=2000),
        "workspace_copy_artifact": _safe_call(workspace_crud.workspace_copy_artifact, base, copy_path, overwrite=True),
        "workspace_move_artifact": _safe_call(workspace_crud.workspace_move_artifact, copy_path, moved_path, overwrite=True),
        "workspace_delete_artifact_dry_run": _safe_call(workspace_crud.workspace_delete_artifact, moved_path, dry_run=True),
        "workspace_delete_artifact": _safe_call(workspace_crud.workspace_delete_artifact, moved_path, dry_run=False),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _sample_crud_test(path: str) -> int:
    imported = _safe_call(sample_crud.import_sample, path, destination_name="notepad_sample.exe", destination_subdir="smoke", overwrite=True, move_source=False)
    sample_path = imported.get("destination_path", "")
    checks = {
        "import_sample": imported,
        "list_samples": _safe_call(sample_crud.list_samples, limit=20, subdir="smoke"),
        "copy_sample": _safe_call(sample_crud.copy_sample, sample_path, destination_name="notepad_copy.exe", destination_subdir="smoke\\copies", overwrite=True),
        "rename_sample": _safe_call(sample_crud.rename_sample, sample_path, new_name="notepad_renamed.exe", overwrite=True),
    }
    renamed_path = checks["rename_sample"].get("destination_path", "")
    checks["move_sample"] = _safe_call(sample_crud.move_sample, renamed_path, destination_name="notepad_moved.exe", destination_subdir="smoke\\moved", overwrite=True)
    moved_path = checks["move_sample"].get("destination_path", "")
    checks["quarantine_sample"] = _safe_call(sample_crud.quarantine_sample, moved_path, overwrite=True)
    quarantined_path = checks["quarantine_sample"].get("destination_path", "")
    checks["delete_sample_dry_run"] = _safe_call(sample_crud.delete_sample, quarantined_path, dry_run=True)
    checks["delete_sample"] = _safe_call(sample_crud.delete_sample, quarantined_path, dry_run=False)
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _rizin_write_test(path: str) -> int:
    target = str(resolve_file(path))
    checks = {
        "rizin_assemble_bytes": _safe_call(rizin_write.rizin_assemble_bytes, "nop; ret", arch="x86", bits=64),
        "rizin_write_bytes": _safe_call(rizin_write.rizin_write_bytes, target, offset=0, new_bytes_hex="5A 5A", case_name="mcp_rizin_write_smoke", overwrite=True),
        "rizin_assemble_patch": _safe_call(rizin_write.rizin_assemble_patch, target, offset=0, assembly="nop", arch="x86", bits=64, case_name="mcp_rizin_asm_smoke", overwrite=True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _python_re_tools_test() -> int:
    checks = {
        "python_re_tool_status": _safe_call(python_re_tools.python_re_tool_status, ),
        "python_re_tool_version_lief": _safe_call(python_re_tools.python_re_tool_version, "lief"),
        "python_re_tool_version_frida": _safe_call(python_re_tools.python_re_tool_version, "frida"),
        "python_re_tool_version_angr": _safe_call(python_re_tools.python_re_tool_version, "angr"),
        "python_re_tool_version_capstone": _safe_call(python_re_tools.python_re_tool_version, "capstone"),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _mcp_update_audit_test() -> int:
    checks = {
        "mcp_update_audit": _safe_call(mcp_update.mcp_update_audit, True, True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if "error" not in checks["mcp_update_audit"] else 1


def _sample_full_workup_test(path: str, summary_path: str = "", run_ghidra: bool = False) -> int:
    result = _safe_call(workflow.sample_full_workup, path, summary_path, run_ghidra, True, True, "", 1800)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("error_count", 0) == 0 else 1


def _sample_autopilot_round_test(manifest_path: str = "", execute: bool = False) -> int:
    result = _safe_call(workflow.sample_autopilot_round, manifest_path, 4, execute)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result else 1


def _android_mumu_test() -> int:
    checks = {
        "android_mumu_instance_info": _safe_call(android_mumu.android_mumu_instance_info, ""),
        "android_adb_connect": _safe_call(android_mumu.android_adb_connect, ""),
        "android_adb_devices": _safe_call(android_mumu.android_adb_devices, ),
        "android_device_info": _safe_call(android_mumu.android_device_info, ""),
        "android_list_packages_nemu": _safe_call(android_mumu.android_list_packages, "", "nemu", 20),
        "android_current_activity": _safe_call(android_mumu.android_current_activity, ""),
        "android_package_paths_systemui": _safe_call(android_mumu.android_package_paths, "com.android.systemui", ""),
        "android_capture_screenshot": _safe_call(android_mumu.android_capture_screenshot, 
            "",
            str(android_mumu._app_output_path("com.android.systemui", "screenshots", "mumu-screenshot", ".png")),
        ),
        "android_package_info_systemui": _safe_call(android_mumu.android_package_info, 
            "com.android.systemui",
            "",
            str(android_mumu._app_output_path("com.android.systemui", "package-info", "package-info-com.android.systemui", ".txt")),
        ),
        "android_frida_status": _safe_call(android_mumu.android_frida_status, ""),
        "android_frida_template_library": _safe_call(android_mumu.android_frida_template_library, ),
        "android_frida_render_template": _safe_call(android_mumu.android_frida_render_template, 
            "native_export_log",
            '{"library_name":"libandroid_runtime.so","export_name":"_ZN7android14AndroidRuntime5startEPKcS1_b"}',
        ),
        "android_app_baseline_systemui": _safe_call(android_mumu.android_app_baseline, 
            package_name="com.android.systemui",
            apk_path="",
            serial="",
            reinstall=False,
            grant_permissions=False,
            launch=False,
            clear_logcat_first=False,
            logcat_lines=120,
            output_path="",
        ),
        "android_pull_artifact_recipe_systemui": _safe_call(android_mumu.android_pull_artifact_recipe, 
            "com.android.systemui",
            "",
            False,
            True,
            True,
            True,
            120,
            "",
        ),
        "android_package_fs_recipe_systemui": _safe_call(android_mumu.android_package_fs_recipe, 
            "com.android.systemui",
            "",
            True,
            "shared_prefs,files",
            2,
            80,
            "",
        ),
        "android_runtime_file_watch_recipe_lawnchair": _safe_call(android_mumu.android_runtime_file_watch_recipe, 
            "app.lawnchair",
            "",
            True,
            2,
            "shared_prefs,files",
            2,
            80,
            "",
        ),
        "android_http_observation_recipe_systemui": _safe_call(android_mumu.android_http_observation_recipe, 
            "com.android.systemui",
            "",
            "",
            False,
            2,
            False,
            120,
            "okhttp_newcall,okhttp_response",
            "",
        ),
        "android_crypto_unpack_templates": {
            template_id: _safe_call(android_mumu.android_frida_render_template, template_id, "")
            for template_id in android_mumu.ANDROID_CRYPTO_UNPACK_TEMPLATES.split(",")
        },
        "android_logcat_dump": _safe_call(android_mumu.android_logcat_dump, 
            "",
            str(android_mumu._app_output_path("com.android.systemui", "logs", "mumu-logcat", ".txt")),
            clear_before=False,
            max_lines=200,
        ),
    }
    frida_status_result = checks["android_frida_status"]
    if (
        "error" not in frida_status_result
        and frida_status_result.get("matched_device")
        and frida_status_result.get("frida_server_running")
    ):
        checks["android_frida_processes_systemui"] = _safe_call(android_mumu.android_frida_processes, "", "systemui", 20)
        checks["android_frida_run_script_systemui"] = _safe_call(android_mumu.android_frida_run_script, 
            "com.android.systemui",
            "send({event: 'hello', pid: Process.id});",
            "",
            "attach",
            2,
            str(android_mumu._app_output_path("com.android.systemui", "frida", "frida-run-com.android.systemui", ".json")),
        )
    else:
        checks["android_frida_processes_systemui"] = {"skipped": True, "reason": "Frida bridge or frida-server unavailable"}
        checks["android_frida_run_script_systemui"] = {"skipped": True, "reason": "Frida bridge or frida-server unavailable"}
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="ReverseLab local tools MCP server")
    parser.add_argument("--profile", default="all", help="tool profile to register (all, android, pe, ctf, minimal)")
    parser.add_argument("--self-test", metavar="FILE", help="run tool self-test against a file and exit")
    parser.add_argument("--headless-test", metavar="FILE", help="run Ghidra headless smoke test against a file and exit")
    parser.add_argument("--summary-test", nargs="?", const="", metavar="SUMMARY_JSON", help="run Ghidra summary query smoke test and exit")
    parser.add_argument("--mutation-test", metavar="FILE", help="run safe mutation smoke test against a file and exit")
    parser.add_argument("--pe-patch-test", metavar="FILE", help="run PE RVA/VA patch smoke test against a file and exit")
    parser.add_argument("--pattern-test", metavar="FILE", help="run pattern patch/report smoke test against a file and exit")
    parser.add_argument("--toolbox-test", action="store_true", help="run toolbox list/version smoke test and exit")
    parser.add_argument("--debug-script-test", metavar="FILE", help="run x64dbg script generation smoke test against a file and exit")
    parser.add_argument("--debug-script-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --debug-script-test")
    parser.add_argument("--procmon-filter-test", metavar="FILE", help="run Procmon filter generation smoke test against a file and exit")
    parser.add_argument("--procmon-filter-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --procmon-filter-test")
    parser.add_argument("--triage-note-test", metavar="FILE", help="run triage-to-notes generation smoke test against a file and exit")
    parser.add_argument("--triage-note-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --triage-note-test")
    parser.add_argument("--ioc-extract-test", metavar="FILE", help="run IOC extraction smoke test against a file and exit")
    parser.add_argument("--ioc-extract-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --ioc-extract-test")
    parser.add_argument("--ioc-extract-note", metavar="NOTE_MD", default="", help="optional note for --ioc-extract-test")
    parser.add_argument("--yara-stub-test", metavar="FILE", help="run YARA stub generation smoke test against a file and exit")
    parser.add_argument("--yara-stub-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --yara-stub-test")
    parser.add_argument("--yara-stub-ioc", metavar="IOC_JSON", default="", help="optional IOC JSON for --yara-stub-test")
    parser.add_argument("--pe-crypto-unpack-test", metavar="FILE", help="run PE crypto/unpack plan generation against a file and exit")
    parser.add_argument("--pe-crypto-unpack-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --pe-crypto-unpack-test")
    parser.add_argument("--carve-payloads-test", metavar="FILE", help="run PE/DEX dump carving against a file and exit")
    parser.add_argument("--android-crypto-parse-test", metavar="JSON", help="parse Android crypto/unpack Frida JSON and exit")
    parser.add_argument("--frida-buffer-extract-test", metavar="JSON", help="extract binary data_hex buffers from Frida JSON and exit")
    parser.add_argument("--crypto-replay-scaffold-test", metavar="JSON", help="generate crypto replay scaffold from Frida JSON and exit")
    parser.add_argument("--crypto-solve-test", metavar="JSON", help="solve crypto transforms from Frida key/IV/input/output evidence and exit")
    parser.add_argument("--frida-crypto-postprocess-test", metavar="JSON", help="run full Frida crypto parse/solve/replay/extract pipeline and exit")
    parser.add_argument("--sigma-stub-test", metavar="FILE", help="run Sigma stub generation smoke test against a file and exit")
    parser.add_argument("--sigma-stub-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --sigma-stub-test")
    parser.add_argument("--sigma-stub-ioc", metavar="IOC_JSON", default="", help="optional IOC JSON for --sigma-stub-test")
    parser.add_argument("--procmon-export-test", metavar="PML", help="run Procmon CSV export smoke test against a PML file and exit")
    parser.add_argument("--procmon-export-config", metavar="PMC", default="", help="optional Procmon config for --procmon-export-test")
    parser.add_argument("--ioc-refine-test", metavar="IOC_JSON", help="run IOC source refinement smoke test against an IOC JSON and exit")
    parser.add_argument("--workspace-crud-test", action="store_true", help="run workspace CRUD smoke test and exit")
    parser.add_argument("--sample-crud-test", metavar="FILE", help="run sample CRUD smoke test against a file and exit")
    parser.add_argument("--rizin-write-test", metavar="FILE", help="run Rizin write/assemble patch smoke test against a file and exit")
    parser.add_argument("--python-re-tools-test", action="store_true", help="run Python reverse-engineering library status/version test and exit")
    parser.add_argument("--mcp-update-audit-test", action="store_true", help="run MCP update/deprecation audit and exit")
    parser.add_argument("--sample-full-workup-test", metavar="FILE", help="run automated sample full workup against a file and exit")
    parser.add_argument("--sample-full-workup-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --sample-full-workup-test")
    parser.add_argument("--sample-full-workup-ghidra", action="store_true", help="run Ghidra headless during --sample-full-workup-test")
    parser.add_argument("--sample-autopilot-round-test", nargs="?", const="", metavar="MANIFEST_JSON", help="plan next automated reverse-engineering round from a battleplan manifest and exit")
    parser.add_argument("--sample-autopilot-execute", action="store_true", help="execute planned actions for --sample-autopilot-round-test")
    parser.add_argument("--android-mumu-test", action="store_true", help="run MuMu ADB/Frida smoke test and exit")
    parser.add_argument("--list-profiles", action="store_true", help="print tool counts and lists per profile as JSON and exit")
    args = parser.parse_args()

    if args.list_profiles:
        print(json.dumps(profile_summary(), ensure_ascii=False, indent=2))
        raise SystemExit(0)

    if args.self_test:
        raise SystemExit(_self_test(args.self_test))
    if args.headless_test:
        raise SystemExit(_headless_test(args.headless_test))
    if args.summary_test is not None:
        raise SystemExit(_summary_test(args.summary_test))
    if args.mutation_test:
        raise SystemExit(_mutation_test(args.mutation_test))
    if args.pe_patch_test:
        raise SystemExit(_pe_patch_test(args.pe_patch_test))
    if args.pattern_test:
        raise SystemExit(_pattern_test(args.pattern_test))
    if args.toolbox_test:
        raise SystemExit(_toolbox_test())
    if args.debug_script_test:
        raise SystemExit(_debug_script_test(args.debug_script_test, args.debug_script_summary))
    if args.procmon_filter_test:
        raise SystemExit(_procmon_filter_test(args.procmon_filter_test, args.procmon_filter_summary))
    if args.triage_note_test:
        raise SystemExit(_triage_note_test(args.triage_note_test, args.triage_note_summary))
    if args.ioc_extract_test:
        raise SystemExit(_ioc_extract_test(args.ioc_extract_test, args.ioc_extract_summary, args.ioc_extract_note))
    if args.yara_stub_test:
        raise SystemExit(_yara_stub_test(args.yara_stub_test, args.yara_stub_summary, args.yara_stub_ioc))
    if args.pe_crypto_unpack_test:
        raise SystemExit(_pe_crypto_unpack_test(args.pe_crypto_unpack_test, args.pe_crypto_unpack_summary))
    if args.carve_payloads_test:
        raise SystemExit(_carve_payloads_test(args.carve_payloads_test))
    if args.android_crypto_parse_test:
        raise SystemExit(_android_crypto_parse_test(args.android_crypto_parse_test))
    if args.frida_buffer_extract_test:
        raise SystemExit(_frida_buffer_extract_test(args.frida_buffer_extract_test))
    if args.crypto_replay_scaffold_test:
        raise SystemExit(_crypto_replay_scaffold_test(args.crypto_replay_scaffold_test))
    if args.crypto_solve_test:
        raise SystemExit(_crypto_solve_test(args.crypto_solve_test))
    if args.frida_crypto_postprocess_test:
        raise SystemExit(_frida_crypto_postprocess_test(args.frida_crypto_postprocess_test))
    if args.sigma_stub_test:
        raise SystemExit(_sigma_stub_test(args.sigma_stub_test, args.sigma_stub_summary, args.sigma_stub_ioc))
    if args.procmon_export_test:
        raise SystemExit(_procmon_export_test(args.procmon_export_test, args.procmon_export_config))
    if args.ioc_refine_test:
        raise SystemExit(_ioc_refine_test(args.ioc_refine_test))
    if args.workspace_crud_test:
        raise SystemExit(_workspace_crud_test())
    if args.sample_crud_test:
        raise SystemExit(_sample_crud_test(args.sample_crud_test))
    if args.rizin_write_test:
        raise SystemExit(_rizin_write_test(args.rizin_write_test))
    if args.python_re_tools_test:
        raise SystemExit(_python_re_tools_test())
    if args.mcp_update_audit_test:
        raise SystemExit(_mcp_update_audit_test())
    if args.sample_full_workup_test:
        raise SystemExit(_sample_full_workup_test(args.sample_full_workup_test, args.sample_full_workup_summary, args.sample_full_workup_ghidra))
    if args.sample_autopilot_round_test is not None:
        raise SystemExit(_sample_autopilot_round_test(args.sample_autopilot_round_test, args.sample_autopilot_execute))
    if args.android_mumu_test:
        raise SystemExit(_android_mumu_test())

    notice = linked_worktree_notice()
    if notice:
        print(f"[{SERVER_NAME}] WARNING: {notice}", file=sys.stderr, flush=True)

    mcp.run()


if __name__ == "__main__":
    main()
