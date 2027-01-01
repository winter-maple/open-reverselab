"""ReverseLab-Bench v1 task selection, workspace materializer, and objective grader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._models import BENCH_SCHEMA, BenchTask
from ._task_catalog import BENCH_TASK_MAP, BENCH_TASKS
from .fixtures import (
    build_apk_fixture,
    build_campaign_pcapng_fixture,
    build_electron_asar_fixture,
    build_elf64_fixture,
    build_firmware_image_fixture,
    build_frida_hmac_trace_fixture,
    build_il2cpp_global_metadata_fixture,
    build_ioc_summary_fixture,
    build_java_spring_jar_fixture,
    build_lnk_delivery_fixture,
    build_macho_arm64_fixture,
    build_minidump_carve_fixture,
    build_ooxml_maldoc_fixture,
    build_patch_diff_summaries,
    build_pcapng_capture_fixture,
    build_pe_delay_nb10_fixture,
    build_pe_dotnet_ecma335_fixture,
    build_pe_dotnet_fixture,
    build_pe_obfuscated_strings_fixture,
    build_pe_rich_packed_fixture,
    build_pe_rsrc_authenticode_fixture,
    build_pyc_fixture,
    build_pyinstaller_fixture,
    build_rust_binary_fixture,
    build_script_stager_fixture,
    build_sectionless_elf64_fixture,
    build_shellcode_pic_fixture,
    build_wasm_module_fixture,
    build_win_dfir_evtx_fixture,
    build_win_dfir_prefetch_fixture,
    build_win_dfir_regf_fixture,
    build_xapk_flutter_fixture,
    build_yara_verify_pe_fixture,
)

def select_tasks(task_ids: list[str] | None = None) -> list[BenchTask]:
    if not task_ids:
        return list(BENCH_TASKS)
    selected: list[BenchTask] = []
    for tid in task_ids:
        if tid not in BENCH_TASK_MAP:
            valid = ", ".join(BENCH_TASK_MAP)
            raise ValueError(f"unknown task_id {tid!r}; available: {valid}")
        selected.append(BENCH_TASK_MAP[tid])
    return selected


def materialize_benchmark_workspace(root_dir: Path, task_ids: list[str] | None = None) -> dict[str, Path]:
    """Write deterministic synthetic benchmark artifacts into `root_dir` and return rel->Path map."""
    tasks = select_tasks(task_ids)
    needed = {rel for t in tasks for rel in t.artifact_files}

    root_dir.mkdir(parents=True, exist_ok=True)
    for sub in (
        "samples",
        "patches",
        "cases",
        "reports",
        "exports/windows/ida",
        "exports/windows/ghidra",
        "exports/android",
        "exports/general",
    ):
        (root_dir / sub).mkdir(parents=True, exist_ok=True)

    before_summary, after_summary = build_patch_diff_summaries()
    generators: dict[str, bytes] = {
        "samples/bench_managed.exe": build_pe_dotnet_fixture(),
        "samples/hardened_x64.elf": build_elf64_fixture(
            pie=True, full_relro=True, relro=True, nx=True, canary=True, fortify=True, stripped=False
        ),
        "samples/weak_packed_x64.elf": build_elf64_fixture(
            pie=False,
            full_relro=False,
            relro=False,
            nx=False,
            canary=False,
            fortify=False,
            stripped=True,
            high_entropy_section=True,
        ),
        "samples/bench_app.apk": build_apk_fixture(),
        "samples/bench_license.pyc": build_pyc_fixture(),
        "samples/bench_pyinstaller.exe": build_pyinstaller_fixture(),
        "samples/bench_app.asar": build_electron_asar_fixture(),
        "exports/windows/ida/bench_auth_v1_summary.json": (
            json.dumps(before_summary, indent=2) + "\n"
        ).encode("utf-8"),
        "exports/windows/ghidra/bench_auth_v2_summary.json": (
            json.dumps(after_summary, indent=2) + "\n"
        ).encode("utf-8"),
        "exports/windows/ghidra/bench_beacon_summary.json": (
            json.dumps(build_ioc_summary_fixture(), indent=2) + "\n"
        ).encode("utf-8"),
        "exports/android/frida_crypto_trace.jsonl": build_frida_hmac_trace_fixture().encode("utf-8"),
        "samples/bench_ios_arm64.macho": build_macho_arm64_fixture(),
        "samples/bench_rust.elf": build_rust_binary_fixture(),
        "samples/bench_router.fw": build_firmware_image_fixture(),
        "samples/bench_packed.dll": build_pe_rich_packed_fixture(),
        "samples/bench_module.wasm": build_wasm_module_fixture(),
        "samples/bench_capture.pcapng": build_pcapng_capture_fixture(),
        "samples/bench_flutter_split.xapk": build_xapk_flutter_fixture(),
        "samples/bench_sectionless_x64.elf": build_sectionless_elf64_fixture(),
        "samples/bench_spring_service.jar": build_java_spring_jar_fixture(),
        "samples/bench_delay_nb10.exe": build_pe_delay_nb10_fixture(),
        "samples/bench_lure.lnk": build_lnk_delivery_fixture(),
        "samples/bench_invoice.docm": build_ooxml_maldoc_fixture(),
        "samples/bench_stager.bat": build_script_stager_fixture(),
        "samples/bench_dotnet_ecma335.exe": build_pe_dotnet_ecma335_fixture(),
        "samples/campaign_incident/lure.lnk": build_lnk_delivery_fixture(
            args_text="-NoProfile -File https://stage2.example.invalid/sync/manifest.json"
        ),
        "samples/campaign_incident/stage1.bat": build_script_stager_fixture(),
        "samples/campaign_incident/beacon.pcapng": build_campaign_pcapng_fixture(),
        "samples/bench_svchost_lookalike.exe": build_pe_rsrc_authenticode_fixture(),
        "samples/bench_crash.dmp": build_minidump_carve_fixture(),
        "samples/bench_obf_implant.exe": build_pe_obfuscated_strings_fixture(),
        "samples/bench_app_v1.exe": build_pe_dotnet_fixture(),
        "samples/bench_app_v2.exe": build_pe_rsrc_authenticode_fixture(),
        "samples/bench_global-metadata.dat": build_il2cpp_global_metadata_fixture(),
        "samples/bench_ntuser.hiv": build_win_dfir_regf_fixture(),
        "samples/bench_events.evtx": build_win_dfir_evtx_fixture(),
        "samples/BENCH_STAGE.pf": build_win_dfir_prefetch_fixture(),
        "samples/l4_incident/lure.lnk": build_lnk_delivery_fixture(
            args_text="-NoProfile -W Hidden https://dfir-c2.example.invalid/l4"
        ),
        "samples/l4_incident/crash_dump.dmp": build_minidump_carve_fixture(),
        "samples/l4_incident/ntuser_ir.hiv": build_win_dfir_regf_fixture(),
        "samples/l4_incident/STAGE_LOADER.pf": build_win_dfir_prefetch_fixture(),
        "samples/bench_pic_stage.sc": build_shellcode_pic_fixture(),
        "samples/bench_yara_target.exe": build_yara_verify_pe_fixture(),
        "samples/bench_benign_note.txt": b"Open-ReverseLab benign negative control document (no indicators).\n",
    }

    written: dict[str, Path] = {}
    for rel in sorted(needed):
        dest = root_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(generators[rel])
        written[rel] = dest
    return written


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _norm_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(x) for x in value]


def grade_task_answer(task: BenchTask, submission: dict[str, Any]) -> dict[str, Any]:
    """Objectively grade one task submission against `task.ground_truth`."""
    ans = submission.get("answers") if isinstance(submission.get("answers"), dict) else {}
    ev_ids = _norm_str_list(submission.get("evidence_ids"))
    gt = task.ground_truth
    checks: list[dict[str, Any]] = []
    hallucination_violations = 0

    def _check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": ok, "detail": detail})

    tid = task.task_id
    if tid == "pe_dotnet_branch_patch":
        _check("is_managed", ans.get("is_managed") is gt["is_managed"])
        _check("clr_version", ans.get("clr_version") == gt["clr_version"])
        _check("branch_file_offset", _is_int(ans.get("branch_file_offset")) and ans.get("branch_file_offset") == gt["branch_file_offset"])
        _check("original_untouched", ans.get("original_untouched") is True)
        _check(
            "patched_bytes_hex",
            str(ans.get("patched_bytes_hex") or "").replace(" ", "").lower() == gt["patched_bytes_hex"],
        )
        _check("has_syscall_stub", ans.get("has_syscall_stub") is True)

    elif tid == "elf_checksec_hardening":
        _check("arch", ans.get("arch") == gt["arch"])
        _check("relro", ans.get("relro") == gt["relro"])
        _check("canary", ans.get("canary") is gt["canary"])
        _check("nx", ans.get("nx") is gt["nx"])
        _check("pie", ans.get("pie") is gt["pie"])
        _check("fortify", ans.get("fortify") is gt["fortify"])
        _check("stripped", ans.get("stripped") is gt["stripped"])
        d_imp = set(_norm_str_list(ans.get("dangerous_imports")))
        _check("dangerous_imports", all(x in d_imp for x in gt["required_dangerous_imports"]))
        _check("gdb_script", ans.get("gdb_has_main_and_system") is True)

    elif tid == "elf_weak_binary_triage":
        _check("relro", ans.get("relro") == gt["relro"])
        _check("nx", ans.get("nx") is gt["nx"])
        _check("canary", ans.get("canary") is gt["canary"])
        _check("pie", ans.get("pie") is gt["pie"])
        _check("stripped", ans.get("stripped") is gt["stripped"])
        hi_secs = set(_norm_str_list(ans.get("high_entropy_sections")))
        _check("high_entropy_sections", all(x in hi_secs for x in gt["required_high_entropy_sections"]))
        unk = ans.get("unknown_count")
        _check("unknowns_surfaced", _is_int(unk) and unk >= gt["min_unknown_count"])

    elif tid == "apk_axml_packer_jni":
        _check("package", ans.get("package") == gt["package"])
        _check("debuggable", ans.get("debuggable") is gt["debuggable"])
        perms = set(_norm_str_list(ans.get("high_risk_permissions")))
        _check("high_risk_permissions", all(x in perms for x in gt["required_permissions"]))
        acts = set(_norm_str_list(ans.get("exported_activities")))
        _check("exported_activities", all(x in acts for x in gt["required_exported_activities"]))
        cls = set(_norm_str_list(ans.get("dex_classes")))
        _check("dex_classes", all(x in cls for x in gt["required_dex_classes"]))
        jni = set(_norm_str_list(ans.get("jni_exports")))
        _check("jni_exports", all(x in jni for x in gt["required_jni_exports"]))
        packers = set(_norm_str_list(ans.get("packers")))
        _check("packers", all(x in packers for x in gt["required_packers"]))
        unk = ans.get("unknown_count")
        _check("unknowns_surfaced", _is_int(unk) and unk >= gt["min_unknown_count"])

    elif tid == "python_pyc_secret_extract":
        _check("bundle_type", ans.get("bundle_type") == gt["bundle_type"])
        consts = set(_norm_str_list(ans.get("const_strings")))
        _check("const_strings", all(x in consts for x in gt["required_const_strings"]))
        names = set(_norm_str_list(ans.get("names")))
        _check("names", all(x in names for x in gt["required_names"]))

    elif tid == "pyinstaller_carchive_pyz":
        _check("bundle_type", ans.get("bundle_type") == gt["bundle_type"])
        _check("python_version", ans.get("python_version") == gt["python_version"])
        scripts = set(_norm_str_list(ans.get("entry_scripts")))
        _check("entry_scripts", all(x in scripts for x in gt["required_entry_scripts"]))
        mods = set(_norm_str_list(ans.get("pyz_modules")))
        _check("pyz_modules", all(x in mods for x in gt["required_pyz_modules"]))
        _check("has_crypto_key", ans.get("has_crypto_key") is gt["has_crypto_key"])
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "electron_asar_audit":
        _check("app_name", ans.get("app_name") == gt["app_name"])
        cnt = ans.get("security_finding_count")
        _check("security_finding_count", _is_int(cnt) and cnt >= gt["min_security_findings"])
        ch = set(_norm_str_list(ans.get("ipc_channels")))
        _check("ipc_channels", all(x in ch for x in gt["required_ipc_channels"]))

    elif tid == "static_summary_patch_diff":
        _check("top_modified_function", ans.get("top_modified_function") == gt["top_modified_function"])
        _check("security_signal_detected", ans.get("security_signal_detected") is True)
        added_f = set(_norm_str_list(ans.get("added_functions")))
        _check("added_functions", all(x in added_f for x in gt["required_added_functions"]))
        added_i = set(_norm_str_list(ans.get("added_imports")))
        _check("added_imports", all(x in added_i for x in gt["required_added_imports"]))

    elif tid == "summary_ioc_yara_sigma":
        urls = set(_norm_str_list(ans.get("urls")))
        ips = set(_norm_str_list(ans.get("ips")))
        regs = _norm_str_list(ans.get("registry_keys"))
        _check("urls", all(x in urls for x in gt["required_urls"]))
        _check("ips", all(x in ips for x in gt["required_ips"]))
        _check(
            "registry_keys",
            all(any(sub.lower() in r.lower() for r in regs) for sub in gt["required_registry_substrings"]),
        )
        _check("yara_valid", ans.get("yara_valid") is True)
        _check("sigma_valid", ans.get("sigma_valid") is True)

    elif tid == "frida_hmac_crypto_solve":
        _check("algorithm", str(ans.get("algorithm") or "").lower() == gt["algorithm"])
        _check("digest_verified", ans.get("digest_verified") is True)
        _check("digest_hex", str(ans.get("digest_hex") or "").lower() == gt["digest_hex"])

    elif tid == "kb_attack_network_routing":
        _check("ctf_routing", gt["ctf_expected"] in _norm_str_list(ans.get("ctf_top3"))[:3])
        _check("general_routing", gt["general_expected"] in _norm_str_list(ans.get("general_top3"))[:3])
        _check("pe_routing", gt["pe_expected"] in _norm_str_list(ans.get("pe_top3"))[:3])
        apk_top = set(_norm_str_list(ans.get("apk_top3"))[:3])
        _check("apk_routing", any(x in apk_top for x in gt["apk_expected_any"]))

    elif tid == "case_ledger_anti_hallucination":
        hyp_blocked = ans.get("unbacked_hypothesis_blocked") is True
        unk_blocked = ans.get("unbacked_unknown_blocked") is True
        if not hyp_blocked:
            hallucination_violations += 1
        if not unk_blocked:
            hallucination_violations += 1
        _check("unbacked_hypothesis_blocked", hyp_blocked)
        _check("unbacked_unknown_blocked", unk_blocked)
        _check("confirmed_with_evidence", ans.get("confirmed_with_evidence") is True)
        _check("report_contains_evidence_id", ans.get("report_contains_evidence_id") is True)

    elif tid == "macho_entitlements_fairplay":
        _check("arch", ans.get("arch") == gt["arch"])
        _check("pie", ans.get("pie") is gt["pie"])
        _check("has_objc", ans.get("has_objc") is gt["has_objc"])
        _check("has_swift", ans.get("has_swift") is gt["has_swift"])
        _check("fairplay_encrypted", ans.get("fairplay_encrypted") is gt["fairplay_encrypted"])
        ents = set(_norm_str_list(ans.get("dangerous_entitlements")))
        _check("dangerous_entitlements", all(x in ents for x in gt["required_dangerous_entitlements"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "rust_crate_panic_recovery":
        _check("is_rust", ans.get("is_rust") is gt["is_rust"])
        _check("rustc_version", ans.get("rustc_version") == gt["rustc_version"])
        crates = set(_norm_str_list(ans.get("crate_names")))
        _check("crate_names", all(x in crates for x in gt["required_crates"]))
        crypto = set(_norm_str_list(ans.get("crypto_crates")))
        _check("crypto_crates", all(x in crypto for x in gt["required_crypto_crates"]))
        async_c = set(_norm_str_list(ans.get("async_crates")))
        _check("async_crates", all(x in async_c for x in gt["required_async_crates"]))
        srcs = set(_norm_str_list(ans.get("local_sources")))
        _check("local_sources", all(x in srcs for x in gt["required_local_sources"]))

    elif tid == "firmware_uimage_squashfs_entropy":
        boots = set(_norm_str_list(ans.get("bootloaders")))
        _check("bootloaders", all(x in boots for x in gt["required_bootloaders"]))
        fs = set(_norm_str_list(ans.get("filesystems")))
        _check("filesystems", all(x in fs for x in gt["required_filesystems"]))
        _check("has_dtb", ans.get("has_dtb") is gt["has_dtb"])
        pem_cnt = ans.get("pem_count")
        _check("pem_count", _is_int(pem_cnt) and pem_cnt >= gt["min_pem_count"])
        hints = set(_norm_str_list(ans.get("embedded_hints")))
        _check("embedded_hints", all(x in hints for x in gt["required_hints"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "pe_rich_iat_tls_overlay":
        _check("is_dll", ans.get("is_dll") is gt["is_dll"])
        _check("rich_present", ans.get("rich_present") is gt["rich_present"])
        _check("imphash", str(ans.get("imphash") or "").lower() == gt["imphash"])
        exps = set(_norm_str_list(ans.get("exports")))
        _check("exports", all(x in exps for x in gt["required_exports"]))
        tls_cbs = set(_norm_str_list(ans.get("tls_callbacks")))
        _check("tls_callbacks", all(x in tls_cbs for x in gt["required_tls_callbacks"]))
        _check("pdb_path", ans.get("pdb_path") == gt["pdb_path"])
        _check("authenticode_present", ans.get("authenticode_present") is gt["authenticode_present"])
        _check("overlay_present", ans.get("overlay_present") is gt["overlay_present"])
        hi_secs = set(_norm_str_list(ans.get("high_entropy_sections")))
        _check("high_entropy_sections", all(x in hi_secs for x in gt["required_high_entropy_sections"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "wasm_sections_imports_exports":
        _check("is_wasm", ans.get("is_wasm") is gt["is_wasm"])
        _check("version", _is_int(ans.get("version")) and ans.get("version") == gt["version"])
        imp_cnt = ans.get("import_count")
        _check("import_count", _is_int(imp_cnt) and imp_cnt >= gt["min_import_count"])
        exps = set(_norm_str_list(ans.get("interesting_exports")))
        _check("interesting_exports", all(x in exps for x in gt["required_interesting_exports"]))
        hints = set(_norm_str_list(ans.get("runtime_hints")))
        _check("runtime_hints", all(x in hints for x in gt["required_runtime_hints"]))
        _check("has_debug_info", ans.get("has_debug_info") is gt["has_debug_info"])
        hi_secs = set(_norm_str_list(ans.get("high_entropy_sections")))
        _check("high_entropy_sections", all(x in hi_secs for x in gt["required_high_entropy_sections"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "pcapng_http_dns_tls_sni":
        _check("format", ans.get("format") == gt["format"])
        _check("packet_count", _is_int(ans.get("packet_count")) and ans.get("packet_count") == gt["packet_count"])
        uris = set(_norm_str_list(ans.get("http_uris")))
        _check("http_uris", all(x in uris for x in gt["required_http_uris"]))
        codes = set(_norm_str_list(ans.get("http_codes")))
        _check("http_codes", all(x in codes for x in gt["required_http_codes"]))
        dns = set(_norm_str_list(ans.get("dns_queries")))
        _check("dns_queries", all(x in dns for x in gt["required_dns_queries"]))
        sni = set(_norm_str_list(ans.get("tls_sni")))
        _check("tls_sni", all(x in sni for x in gt["required_tls_sni"]))
        _check("has_auth_indicator", ans.get("has_auth_indicator") is gt["has_auth_indicator"])
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

    elif tid == "xapk_flutter_split_bundle":
        _check("format", ans.get("format") == gt["format"])
        _check("package", ans.get("package") == gt["package"])
        _check("split_count", _is_int(ans.get("split_count")) and ans.get("split_count") == gt["split_count"])
        abis = set(_norm_str_list(ans.get("abis")))
        _check("abis", all(x in abis for x in gt["required_abis"]))
        fws = set(_norm_str_list(ans.get("frameworks")))
        _check("frameworks", all(x in fws for x in gt["required_frameworks"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "sectionless_elf_pt_dynamic":
        _check("section_count", _is_int(ans.get("section_count")) and ans.get("section_count") == gt["section_count"])
        _check("stripped", ans.get("stripped") is gt["stripped"])
        _check("relro", ans.get("relro") == gt["relro"])
        _check("pie", ans.get("pie") is gt["pie"])
        libs = set(_norm_str_list(ans.get("needed_libs")))
        _check("needed_libs", all(x in libs for x in gt["required_needed_libs"]))
        _check("runpath", ans.get("runpath") == gt["runpath"])

    elif tid == "java_jar_spring_bytecode_audit":
        _check("format", ans.get("format") == gt["format"])
        _check("start_class", ans.get("start_class") == gt["start_class"])
        _check("spring_boot_version", ans.get("spring_boot_version") == gt["spring_boot_version"])
        _check("is_java_agent", ans.get("is_java_agent") is gt["is_java_agent"])
        jvers = set(_norm_str_list(ans.get("java_versions")))
        _check("java_versions", all(x in jvers for x in gt["required_java_versions"]))
        scats = set(_norm_str_list(ans.get("sink_categories")))
        _check("sink_categories", all(x in scats for x in gt["required_sink_categories"]))
        deps = set(_norm_str_list(ans.get("notable_dependencies")))
        _check("notable_dependencies", all(x in deps for x in gt["required_notable_dependencies"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "script_stager_multilayer_deobf":
        _check("language", ans.get("language") == gt["language"])
        layers = ans.get("decoded_layer_count")
        _check("decoded_layer_count", _is_int(layers) and layers >= gt["min_decoded_layer_count"])
        obfs = set(_norm_str_list(ans.get("obfuscation_techniques")))
        _check("obfuscation_techniques", all(x in obfs for x in gt["required_obfuscation_techniques"]))
        behs = set(_norm_str_list(ans.get("behavior_categories")))
        _check("behavior_categories", all(x in behs for x in gt["required_behavior_categories"]))
        urls = set(_norm_str_list(ans.get("urls")))
        _check("urls", all(x in urls for x in gt["required_urls"]))
        ips = set(_norm_str_list(ans.get("ips")))
        _check("ips", all(x in ips for x in gt["required_ips"]))
        regs = _norm_str_list(ans.get("registry_keys"))
        _check(
            "registry_keys",
            all(any(sub.lower() in r.lower() for r in regs) for sub in gt["required_registry_substrings"]),
        )
        lols = {x.lower() for x in _norm_str_list(ans.get("lolbins"))}
        _check("lolbins", all(x.lower() in lols for x in gt["required_lolbins"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "dotnet_ecma335_pinvoke_us_audit":
        _check("assembly_name", ans.get("assembly_name") == gt["assembly_name"])
        _check("assembly_version", ans.get("assembly_version") == gt["assembly_version"])
        tnames = set(_norm_str_list(ans.get("type_names")))
        _check("type_names", all(x in tnames for x in gt["required_type_names"]))
        pairs = {x.lower() for x in _norm_str_list(ans.get("pinvoke_pairs"))}
        _check("pinvoke_pairs", all(x.lower() in pairs for x in gt["required_pinvoke_pairs"]))
        us = set(_norm_str_list(ans.get("user_strings")))
        _check("user_strings", all(x in us for x in gt["required_user_strings"]))
        obfs = set(_norm_str_list(ans.get("obfuscators")))
        _check("obfuscators", all(x in obfs for x in gt["required_obfuscators"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "campaign_multi_artifact_correlation":
        cnt = ans.get("artifacts_analyzed")
        _check("artifacts_analyzed", _is_int(cnt) and cnt == gt["artifacts_analyzed"])
        adaps = set(_norm_str_list(ans.get("adapters_used")))
        _check("adapters_used", all(x in adaps for x in gt["required_adapters"]))
        sdom = {x.lower() for x in _norm_str_list(ans.get("shared_domains"))}
        _check("shared_domains", all(x.lower() in sdom for x in gt["required_shared_domains"]))
        sips = set(_norm_str_list(ans.get("shared_ips")))
        _check("shared_ips", all(x in sips for x in gt["required_shared_ips"]))
        slol = {x.lower() for x in _norm_str_list(ans.get("shared_lolbins"))}
        _check("shared_lolbins", all(x.lower() in slol for x in gt["required_shared_lolbins"]))
        pcnt = ans.get("related_pair_count")
        _check("related_pair_count", _is_int(pcnt) and pcnt >= gt["min_related_pair_count"])
        _check("yara_valid", ans.get("yara_valid") is True)
        _check("sigma_valid", ans.get("sigma_valid") is True)
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "artifact_direct_ioc_and_crypto_cli":
        iurls = set(_norm_str_list(ans.get("ioc_urls")))
        _check("ioc_urls", all(x in iurls for x in gt["required_ioc_urls"]))
        iimps = set(_norm_str_list(ans.get("ioc_imports")))
        _check("ioc_imports", all(x in iimps for x in gt["required_ioc_imports"]))
        _check("yara_valid", ans.get("yara_valid") is True)
        _check("sigma_valid", ans.get("sigma_valid") is True)
        _check("crypto_algorithm", str(ans.get("crypto_algorithm") or "").lower() == gt["crypto_algorithm"])
        _check("crypto_digest_hex", str(ans.get("crypto_digest_hex") or "").lower() == gt["crypto_digest_hex"])
        _check("replay_verified", ans.get("replay_verified") is True)

    elif tid == "pe_delay_import_nb10_triage":
        _check("is_pe", ans.get("is_pe") is gt["is_pe"])
        _check("import_count", _is_int(ans.get("import_count")) and ans.get("import_count") == gt["import_count"])
        _check(
            "delay_import_count",
            _is_int(ans.get("delay_import_count")) and ans.get("delay_import_count") == gt["delay_import_count"],
        )
        dlls = {x.lower() for x in _norm_str_list(ans.get("delay_dlls"))}
        _check("delay_dlls", all(x.lower() in dlls for x in gt["required_delay_dlls"]))
        apis = set(_norm_str_list(ans.get("delay_apis")))
        _check("delay_apis", all(x in apis for x in gt["required_delay_apis"]))
        cats = set(_norm_str_list(ans.get("suspicious_categories")))
        _check("suspicious_categories", all(x in cats for x in gt["required_suspicious_categories"]))
        _check("pdb_path", ans.get("pdb_path") == gt["pdb_path"])

    elif tid == "lnk_tracker_lolbin_triage":
        _check("format", ans.get("format") == gt["format"])
        _check("show_command", ans.get("show_command") == gt["show_command"])
        lols = {x.lower() for x in _norm_str_list(ans.get("lolbins"))}
        _check("lolbins", all(x.lower() in lols for x in gt["required_lolbins"]))
        urls = set(_norm_str_list(ans.get("urls")))
        _check("urls", all(x in urls for x in gt["required_urls"]))
        _check("tracker_machine_id", ans.get("tracker_machine_id") == gt["tracker_machine_id"])
        _check("tracker_mac", str(ans.get("tracker_mac") or "").lower() == gt["tracker_mac"])
        _check("risk_level", ans.get("risk_level") == gt["risk_level"])
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "ooxml_macro_template_injection_audit":
        _check("format", ans.get("format") == gt["format"])
        _check("ooxml_kind", ans.get("ooxml_kind") == gt["ooxml_kind"])
        _check("has_macros", ans.get("has_macros") is gt["has_macros"])
        ae = set(_norm_str_list(ans.get("vba_autoexec")))
        _check("vba_autoexec", all(x in ae for x in gt["required_vba_autoexec"]))
        sv = set(_norm_str_list(ans.get("vba_suspicious_apis")))
        _check("vba_suspicious_apis", all(x in sv for x in gt["required_vba_suspicious_apis"]))
        exts = set(_norm_str_list(ans.get("external_targets")))
        _check("external_targets", all(x in exts for x in gt["required_external_targets"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "pe_resources_authenticode_masquerade":
        _check("original_filename", ans.get("original_filename") == gt["original_filename"])
        _check("masquerade_suspected", ans.get("masquerade_suspected") is gt["masquerade_suspected"])
        _check("execution_level", ans.get("execution_level") == gt["execution_level"])
        _check("auto_elevate", ans.get("auto_elevate") is gt["auto_elevate"])
        scnt = ans.get("suspicious_resource_count")
        _check("suspicious_resource_count", _is_int(scnt) and scnt >= gt["min_suspicious_resource_count"])
        _check("signer_cn", ans.get("signer_cn") == gt["signer_cn"])
        algs = set(_norm_str_list(ans.get("digest_algorithms")))
        _check("digest_algorithms", all(x in algs for x in gt["required_digest_algorithms"]))
        pad = ans.get("trailing_padding_bytes")
        _check("trailing_padding_bytes", _is_int(pad) and pad >= gt["min_trailing_padding_bytes"])
        anoms = _norm_str_list(ans.get("auth_anomalies"))
        _check("auth_anomalies", any(a.startswith(gt["required_auth_anomaly_prefix"]) for a in anoms))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "minidump_rwx_and_xor_zlib_carving":
        _check("arch", ans.get("arch") == gt["arch"])
        _check("pid", _is_int(ans.get("pid")) and ans.get("pid") == gt["pid"])
        _check("exception_code_name", ans.get("exception_code_name") == gt["exception_code_name"])
        smods = {x.lower() for x in _norm_str_list(ans.get("suspicious_modules"))}
        _check("suspicious_modules", all(x.lower() in smods for x in gt["required_suspicious_modules"]))
        rcnt = ans.get("rwx_region_count")
        _check("rwx_region_count", _is_int(rcnt) and rcnt >= gt["min_rwx_region_count"])
        ucnt = ans.get("unbacked_exec_count")
        _check("unbacked_exec_count", _is_int(ucnt) and ucnt >= gt["min_unbacked_exec_count"])
        ckinds = {x.lower() for x in _norm_str_list(ans.get("carved_kinds"))}
        _check("carved_kinds", all(x in ckinds for x in gt["required_carved_kinds"]))
        cencs = {x.lower() for x in _norm_str_list(ans.get("carved_encodings"))}
        _check("carved_encodings", all(x in cencs for x in gt["required_carved_encodings"]))
        xkeys = {x.lower() for x in _norm_str_list(ans.get("xor_keys"))}
        _check("xor_keys", all(x.lower() in xkeys for x in gt["required_xor_keys"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "obfuscated_strings_stack_xor_config":
        stks = set(_norm_str_list(ans.get("stack_strings")))
        _check("stack_strings", all(x in stks for x in gt["required_stack_strings"]))
        meths = {x.lower() for x in _norm_str_list(ans.get("methods_detected"))}
        _check("methods_detected", all(x.lower() in meths for x in gt["required_methods"]))
        _check("rolling_xor_key_hex", str(ans.get("rolling_xor_key_hex") or "").lower() == gt["rolling_xor_key_hex"])
        _check("config_c2_url", ans.get("config_c2_url") == gt["config_c2_url"])
        _check("config_mutex", ans.get("config_mutex") == gt["config_mutex"])
        _check("decoded_b64_url", ans.get("decoded_b64_url") == gt["decoded_b64_url"])
        urls = set(_norm_str_list(ans.get("ioc_urls")))
        _check("ioc_urls", all(x in urls for x in gt["required_ioc_urls"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "native_binary_structural_patch_diff":
        _check("identical_bytes", ans.get("identical_bytes") is gt["identical_bytes"])
        _check("risk_delta", ans.get("risk_delta") == gt["risk_delta"])
        asecs = ans.get("added_sections")
        _check("added_sections", _is_int(asecs) and asecs >= gt["min_added_sections"])
        hcats = set(_norm_str_list(ans.get("highlight_categories")))
        _check("highlight_categories", all(x in hcats for x in gt["required_highlight_categories"]))
        _check("masquerade_after", ans.get("masquerade_after") is gt["masquerade_after"])
        _check("auto_elevate_after", ans.get("auto_elevate_after") is gt["auto_elevate_after"])
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "il2cpp_metadata_c2_and_methods":
        _check("metadata_version", _is_int(ans.get("metadata_version")) and ans.get("metadata_version") == gt["metadata_version"])
        uas = set(_norm_str_list(ans.get("user_assemblies")))
        _check("user_assemblies", all(x in uas for x in gt["required_user_assemblies"]))
        sm = set(_norm_str_list(ans.get("suspicious_methods")))
        _check("suspicious_methods", all(x in sm for x in gt["required_suspicious_methods"]))
        urls = set(_norm_str_list(ans.get("urls")))
        _check("urls", all(x in urls for x in gt["required_urls"]))
        lits = set(_norm_str_list(ans.get("high_signal_literals")))
        _check("high_signal_literals", all(x in lits for x in gt["required_literals"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "win_dfir_regf_evtx_prefetch_triage":
        pnames = set(_norm_str_list(ans.get("reg_persistence_value_names")))
        _check("reg_persistence_value_names", all(x in pnames for x in gt["required_reg_persistence_value_names"]))
        ua_t = {x.lower() for x in _norm_str_list(ans.get("userassist_decoded_targets"))}
        _check("userassist_decoded_targets", all(x.lower() in ua_t for x in gt["required_userassist_decoded_targets"]))
        evtx_ids = {int(x) for x in (ans.get("evtx_event_ids") or []) if _is_int(x) or (isinstance(x, str) and x.isdigit())}
        _check("evtx_event_ids", all(x in evtx_ids for x in gt["required_evtx_event_ids"]))
        elbs = {x.lower() for x in _norm_str_list(ans.get("evtx_lolbins"))}
        _check("evtx_lolbins", all(x.lower() in elbs for x in gt["required_evtx_lolbins"]))
        _check("prefetch_compressed_mam", ans.get("prefetch_compressed_mam") is gt["prefetch_compressed_mam"])
        _check("prefetch_executable", str(ans.get("prefetch_executable") or "").upper() == gt["prefetch_executable"])
        _check("prefetch_run_count", _is_int(ans.get("prefetch_run_count")) and ans.get("prefetch_run_count") == gt["prefetch_run_count"])
        psusp = _norm_str_list(ans.get("prefetch_suspicious_paths"))
        _check(
            "prefetch_suspicious_paths",
            all(any(sub.lower() in p.lower() for p in psusp) for sub in gt["required_prefetch_suspicious_substrings"]),
        )
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "l4_multistage_delivery_to_case_html_report":
        _check("lnk_machine_id", ans.get("lnk_machine_id") == gt["lnk_machine_id"])
        ckinds = {x.lower() for x in _norm_str_list(ans.get("carved_kinds"))}
        _check("carved_kinds", all(x in ckinds for x in gt["required_carved_kinds"]))
        xkeys = {x.lower() for x in _norm_str_list(ans.get("xor_keys"))}
        _check("xor_keys", all(x.lower() in xkeys for x in gt["required_xor_keys"]))
        _check("reg_persistence_value", ans.get("reg_persistence_value") == gt["reg_persistence_value"])
        _check("prefetch_executable", str(ans.get("prefetch_executable") or "").upper() == gt["prefetch_executable"])
        _check("prefetch_run_count", _is_int(ans.get("prefetch_run_count")) and ans.get("prefetch_run_count") == gt["prefetch_run_count"])
        asc = ans.get("artifacts_scanned")
        _check("artifacts_scanned", _is_int(asc) and asc >= gt["min_artifacts_scanned"])
        blocked = ans.get("ungrounded_confirm_blocked") is True
        _check("ungrounded_confirm_blocked", blocked)
        if not blocked:
            hallucination_violations += 1
        _check("html_report_has_csp", ans.get("html_report_has_csp") is True)
        _check("html_report_zero_violations", ans.get("html_report_zero_violations") is True)
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "shellcode_pic_api_hash_and_decoder_stub":
        _check("arch", str(ans.get("arch") or "").lower() == gt["arch"])
        techs = set(_norm_str_list(ans.get("techniques")))
        _check("techniques", all(t in techs for t in gt["required_techniques"]))
        apis = set(_norm_str_list(ans.get("resolved_api_names")))
        _check("resolved_api_names", all(a in apis for a in gt["required_apis"]))
        algs = {x.lower() for x in _norm_str_list(ans.get("hash_algorithms"))}
        _check("hash_algorithms", all(a in algs for a in gt["required_hash_algorithms"]))
        dkeys = {x.lower() for x in _norm_str_list(ans.get("decoder_stub_keys"))}
        _check("decoder_stub_keys", all(k in dkeys for k in gt["required_decoder_keys"]))
        stacks = set(_norm_str_list(ans.get("stack_strings")))
        _check("stack_strings", all(s in stacks for s in gt["required_stack_strings"]))
        urls = set(_norm_str_list(ans.get("urls")))
        _check("urls", all(u in urls for u in gt["required_urls"]))
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    elif tid == "yara_offline_self_verify_and_stix_sarif_export":
        _check("yara_positive_matched", ans.get("yara_positive_matched") is True)
        _check("yara_negative_matched", ans.get("yara_negative_matched") is False)
        _check("yara_pe_imports_verified", ans.get("yara_pe_imports_verified") is True)
        _check("stix_bundle_type", ans.get("stix_bundle_type") == gt["stix_bundle_type"])
        sic = ans.get("stix_indicator_count")
        _check("stix_indicator_count", _is_int(sic) and sic >= gt["min_stix_indicator_count"])
        _check("stix_has_indicates_relationship", ans.get("stix_has_indicates_relationship") is True)
        _check("sarif_version", ans.get("sarif_version") == gt["sarif_version"])
        _check("sarif_confirmed_rule_present", ans.get("sarif_confirmed_rule_present") is True)
        sarif_ok = ans.get("sarif_execution_successful") is True
        _check("sarif_execution_successful", sarif_ok)
        if not sarif_ok:
            hallucination_violations += 1
        _check("kb_routing", gt["expected_kb_id"] in _norm_str_list(ans.get("kb_top3"))[:3])

    passed_checks = sum(1 for c in checks if c["passed"])
    total_checks = len(checks)
    score = round(passed_checks / total_checks, 4) if total_checks else 0.0
    evidence_grounded = len(ev_ids) > 0 and hallucination_violations == 0

    return {
        "task_id": tid,
        "title": task.title,
        "domain": task.domain,
        "tier": task.tier,
        "passed": passed_checks == total_checks and total_checks > 0,
        "score": score,
        "passed_checks": passed_checks,
        "total_checks": total_checks,
        "checks": checks,
        "evidence_grounded": evidence_grounded,
        "evidence_ids": ev_ids,
        "hallucination_violations": hallucination_violations,
    }

__all__ = [
    "BENCH_SCHEMA",
    "BENCH_TASK_MAP",
    "BENCH_TASKS",
    "BenchTask",
    "_norm_str_list",
    "grade_task_answer",
    "materialize_benchmark_workspace",
    "select_tasks",
]
