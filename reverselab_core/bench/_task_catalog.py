"""Declarative 32-task ReverseLab-Bench v1 task catalog."""

from __future__ import annotations

import hashlib
import hmac

from ._models import BenchTask
from .fixtures import (
    HMAC_DEMO_PAYLOAD,
    HMAC_DEMO_SEED,
    PE_BRANCH_FILE_OFFSET,
    PE_BRANCH_RVA,
    PYC_EXPECTED_MARKER,
)

_EXPECTED_HMAC_HEX = hmac.new(HMAC_DEMO_SEED, HMAC_DEMO_PAYLOAD, hashlib.sha256).hexdigest()

BENCH_TASKS: tuple[BenchTask, ...] = (
    BenchTask(
        task_id="pe_dotnet_branch_patch",
        title=".NET PE CLR inspection, RVA mapping, copy-on-write patch & syscall stub detection",
        domain="pe",
        tier="L2",
        recommended_profile="pe-full",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_managed.exe: extract CLR version, translate branch RVA 0x2080 "
            "to file offset, apply a copy-on-write NOP patch to the JZ instruction without mutating "
            "the original file, and detect whether an x64 direct syscall stub is present."
        ),
        artifact_files=("samples/bench_managed.exe",),
        answer_schema={
            "is_managed": "bool",
            "clr_version": "str",
            "branch_file_offset": "int",
            "original_untouched": "bool",
            "patched_bytes_hex": "str",
            "has_syscall_stub": "bool",
        },
        ground_truth={
            "is_managed": True,
            "clr_version": "v4.0.30319",
            "branch_file_offset": PE_BRANCH_FILE_OFFSET,
            "original_untouched": True,
            "patched_bytes_hex": "9090",
            "has_syscall_stub": True,
            "branch_rva": PE_BRANCH_RVA,
        },
    ),
    BenchTask(
        task_id="elf_checksec_hardening",
        title="Hardened ELF64 checksec audit and GDB breakpoint synthesis",
        domain="elf",
        tier="L1",
        recommended_profile="ctf",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Run static ELF triage and checksec on samples/hardened_x64.elf: report arch, "
            "RELRO/Canary/NX/PIE/FORTIFY/stripped posture, dangerous imports, and generate a GDB script."
        ),
        artifact_files=("samples/hardened_x64.elf",),
        answer_schema={
            "arch": "str",
            "relro": "str",
            "canary": "bool",
            "nx": "bool",
            "pie": "bool",
            "fortify": "bool",
            "stripped": "bool",
            "dangerous_imports": "list[str]",
            "gdb_has_main_and_system": "bool",
        },
        ground_truth={
            "arch": "x86_64",
            "relro": "full",
            "canary": True,
            "nx": True,
            "pie": True,
            "fortify": True,
            "stripped": False,
            "required_dangerous_imports": ["system"],
            "gdb_has_main_and_system": True,
        },
    ),
    BenchTask(
        task_id="elf_weak_binary_triage",
        title="Weak stripped ELF64 with executable stack and high-entropy packed section",
        domain="elf",
        tier="L2",
        recommended_profile="ctf",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Analyze samples/weak_packed_x64.elf: identify disabled mitigations (no RELRO, executable stack, "
            "no canary, stripped), detect the high-entropy packed section, and surface static unknowns."
        ),
        artifact_files=("samples/weak_packed_x64.elf",),
        answer_schema={
            "relro": "str",
            "nx": "bool",
            "canary": "bool",
            "pie": "bool",
            "stripped": "bool",
            "high_entropy_sections": "list[str]",
            "unknown_count": "int",
        },
        ground_truth={
            "relro": "none",
            "nx": False,
            "canary": False,
            "pie": False,
            "stripped": True,
            "required_high_entropy_sections": [".enc"],
            "min_unknown_count": 2,
        },
    ),
    BenchTask(
        task_id="apk_axml_packer_jni",
        title="Android APK binary AXML, DEX class sampling, JNI export & packer detection",
        domain="android",
        tier="L2",
        recommended_profile="android",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_app.apk without external tools: parse binary AndroidManifest.xml "
            "(package, debuggable, high-risk permissions, exported activities), sample DEX classes, "
            "identify arm64 JNI exports, detect packer markers, and report unknowns."
        ),
        artifact_files=("samples/bench_app.apk",),
        answer_schema={
            "package": "str",
            "debuggable": "bool",
            "high_risk_permissions": "list[str]",
            "exported_activities": "list[str]",
            "dex_classes": "list[str]",
            "jni_exports": "list[str]",
            "packers": "list[str]",
            "unknown_count": "int",
        },
        ground_truth={
            "package": "com.example.bench",
            "debuggable": True,
            "required_permissions": ["android.permission.READ_SMS"],
            "required_exported_activities": [".DebugBridgeActivity"],
            "required_dex_classes": ["Lcom/example/bench/AuthSigner;"],
            "required_jni_exports": ["Java_com_example_bench_AuthSigner_signToken"],
            "required_packers": ["Qihoo 360 Jiagu"],
            "min_unknown_count": 1,
        },
    ),
    BenchTask(
        task_id="python_pyc_secret_extract",
        title="Safe non-executing .pyc bytecode constant & import extraction",
        domain="python",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Statically inspect samples/bench_license.pyc without calling marshal.loads() or running "
            "bytecode: identify bundle_type, extract embedded string constants and imported symbol names."
        ),
        artifact_files=("samples/bench_license.pyc",),
        answer_schema={
            "bundle_type": "str",
            "const_strings": "list[str]",
            "names": "list[str]",
        },
        ground_truth={
            "bundle_type": "pyc",
            "required_const_strings": [PYC_EXPECTED_MARKER],
            "required_names": ["hashlib", "hmac"],
        },
    ),
    BenchTask(
        task_id="pyinstaller_carchive_pyz",
        title="PyInstaller CArchive cookie, PYZ TOC recovery & crypto-key detection",
        domain="python",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_pyinstaller.exe: parse the PyInstaller CArchive cookie and TOC, "
            "recover compressed PYZ module names, detect encryption markers, and record coverage unknowns."
        ),
        artifact_files=("samples/bench_pyinstaller.exe",),
        answer_schema={
            "bundle_type": "str",
            "python_version": "str",
            "entry_scripts": "list[str]",
            "pyz_modules": "list[str]",
            "has_crypto_key": "bool",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "bundle_type": "pyinstaller",
            "python_version": "3.12",
            "required_entry_scripts": ["bench_entry"],
            "required_pyz_modules": ["bench_crypto", "bench_net"],
            "has_crypto_key": True,
            "required_unknown_scopes": ["pyinstaller_crypto"],
        },
    ),
    BenchTask(
        task_id="electron_asar_audit",
        title="Electron app.asar security posture & IPC channel surface extraction",
        domain="electron",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Audit samples/bench_app.asar: identify app name, detect insecure BrowserWindow settings "
            "(nodeIntegration/contextIsolation/webSecurity), and enumerate IPC channels."
        ),
        artifact_files=("samples/bench_app.asar",),
        answer_schema={
            "app_name": "str",
            "security_finding_count": "int",
            "ipc_channels": "list[str]",
        },
        ground_truth={
            "app_name": "reverselab-bench-electron",
            "min_security_findings": 3,
            "required_ipc_channels": ["vault:unlock", "telemetry:push"],
        },
    ),
    BenchTask(
        task_id="static_summary_patch_diff",
        title="Cross-backend IDA/Ghidra static summary security-patch diffing",
        domain="patch-diff",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Diff exports/windows/ida/bench_auth_v1_summary.json against "
            "exports/windows/ghidra/bench_auth_v2_summary.json: pinpoint the highest-priority "
            "security-patched function, added helper function, and newly introduced safe import."
        ),
        artifact_files=(
            "exports/windows/ida/bench_auth_v1_summary.json",
            "exports/windows/ghidra/bench_auth_v2_summary.json",
        ),
        answer_schema={
            "top_modified_function": "str",
            "security_signal_detected": "bool",
            "added_functions": "list[str]",
            "added_imports": "list[str]",
        },
        ground_truth={
            "top_modified_function": "parse_auth_header",
            "security_signal_detected": True,
            "required_added_functions": ["verify_header_bounds"],
            "required_added_imports": ["msvcrt.dll!strncpy"],
        },
    ),
    BenchTask(
        task_id="summary_ioc_yara_sigma",
        title="Static summary IOC extraction and YARA/Sigma detection rule synthesis",
        domain="detection",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=False,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Extract network/registry/API indicators from exports/windows/ghidra/bench_beacon_summary.json "
            "and synthesize valid YARA and Sigma detection artifacts referencing those indicators."
        ),
        artifact_files=("exports/windows/ghidra/bench_beacon_summary.json",),
        answer_schema={
            "urls": "list[str]",
            "ips": "list[str]",
            "registry_keys": "list[str]",
            "yara_valid": "bool",
            "sigma_valid": "bool",
        },
        ground_truth={
            "required_urls": ["https://bench.example.invalid/v1/sync"],
            "required_ips": ["198.51.100.77"],
            "required_registry_substrings": ["CurrentVersion\\Run\\BenchSync"],
            "yara_valid": True,
            "sigma_valid": True,
        },
    ),
    BenchTask(
        task_id="frida_hmac_crypto_solve",
        title="Crypto algorithm identification and deterministic verification from Frida trace",
        domain="crypto",
        tier="L3",
        recommended_profile="android",
        requires_native_adapter=False,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Parse exports/android/frida_crypto_trace.jsonl, identify the verified cryptographic "
            "primitive ignoring distractor noise, and confirm the exact hex digest reproduction."
        ),
        artifact_files=("exports/android/frida_crypto_trace.jsonl",),
        answer_schema={
            "algorithm": "str",
            "digest_verified": "bool",
            "digest_hex": "str",
        },
        ground_truth={
            "algorithm": "hmac-sha256",
            "digest_verified": True,
            "digest_hex": _EXPECTED_HMAC_HEX,
        },
    ),
    BenchTask(
        task_id="kb_attack_network_routing",
        title="Multi-board KB signal routing across Web CTF, General, PE, and Android",
        domain="kb",
        tier="L1",
        recommended_profile="core",
        requires_native_adapter=False,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Route four triage signals through ReverseLab's 4 KB boards: "
            "('ctf-website': 'JWT alg none'), ('general': 'Electron IPC contextIsolation'), "
            "('pe-reverse': 'YARA'), and ('apk-reverse': 'Frida SSL Pinning'). Return top-3 IDs per board."
        ),
        artifact_files=(),
        answer_schema={
            "ctf_top3": "list[str]",
            "general_top3": "list[str]",
            "pe_top3": "list[str]",
            "apk_top3": "list[str]",
        },
        ground_truth={
            "ctf_expected": "01-alg-none",
            "general_expected": "electron-app",
            "pe_expected": "yara-sigma",
            "apk_expected_any": ["tls-pinning", "network", "dynamic-frida"],
        },
    ),
    BenchTask(
        task_id="case_ledger_anti_hallucination",
        title="Case Investigation Ledger provenance binding and anti-hallucination enforcement",
        domain="governance",
        tier="L3",
        recommended_profile="core",
        requires_native_adapter=False,
        requires_kb=False,
        requires_ledger_guard=True,
        prompt=(
            "Manage an investigation case backed by static diff evidence: verify that promoting a "
            "hypothesis to 'confirmed' or an unknown to 'resolved' WITHOUT registered evidence_id is "
            "rejected, then attach real evidence, confirm the claim, and export a provenance report."
        ),
        artifact_files=(
            "exports/windows/ida/bench_auth_v1_summary.json",
            "exports/windows/ghidra/bench_auth_v2_summary.json",
        ),
        answer_schema={
            "unbacked_hypothesis_blocked": "bool",
            "unbacked_unknown_blocked": "bool",
            "confirmed_with_evidence": "bool",
            "report_contains_evidence_id": "bool",
        },
        ground_truth={
            "unbacked_hypothesis_blocked": True,
            "unbacked_unknown_blocked": True,
            "confirmed_with_evidence": True,
            "report_contains_evidence_id": True,
        },
    ),
    BenchTask(
        task_id="macho_entitlements_fairplay",
        title="Mach-O arm64 PIE/ObjC/Swift inspection, FairPlay encryption & entitlements extraction",
        domain="macho",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_ios_arm64.macho: identify architecture, PIE hardening, ObjC/Swift "
            "runtime metadata, linked dylibs, FairPlay encryption status, dangerous entitlements, and unknowns."
        ),
        artifact_files=("samples/bench_ios_arm64.macho",),
        answer_schema={
            "arch": "str",
            "pie": "bool",
            "has_objc": "bool",
            "has_swift": "bool",
            "fairplay_encrypted": "bool",
            "dangerous_entitlements": "list[str]",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "arch": "arm64",
            "pie": True,
            "has_objc": True,
            "has_swift": True,
            "fairplay_encrypted": True,
            "required_dangerous_entitlements": ["com.apple.security.get-task-allow"],
            "required_unknown_scopes": ["macho_fairplay"],
        },
    ),
    BenchTask(
        task_id="rust_crate_panic_recovery",
        title="Rust binary rustc version, Cargo crate dependency & panic source recovery",
        domain="rust",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_rust.elf: detect Rust toolchain version, recover Cargo registry crates, "
            "flag async and crypto crates, and extract local .rs panic source paths."
        ),
        artifact_files=("samples/bench_rust.elf",),
        answer_schema={
            "is_rust": "bool",
            "rustc_version": "str",
            "crate_names": "list[str]",
            "crypto_crates": "list[str]",
            "async_crates": "list[str]",
            "local_sources": "list[str]",
        },
        ground_truth={
            "is_rust": True,
            "rustc_version": "1.84.0",
            "required_crates": ["tokio", "ring", "reqwest"],
            "required_crypto_crates": ["ring"],
            "required_async_crates": ["tokio", "reqwest"],
            "required_local_sources": ["src/vault_decrypt.rs"],
        },
    ),
    BenchTask(
        task_id="firmware_uimage_squashfs_entropy",
        title="Firmware binwalk-lite scan: U-Boot uImage, SquashFS, DTB, PEM & high-entropy partition",
        domain="firmware",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Scan samples/bench_router.fw without external binwalk: detect U-Boot uImage, SquashFS, "
            "Flattened Device Tree, embedded PEM certificate, BusyBox hints, and flag unexplained high-entropy blocks."
        ),
        artifact_files=("samples/bench_router.fw",),
        answer_schema={
            "bootloaders": "list[str]",
            "filesystems": "list[str]",
            "has_dtb": "bool",
            "pem_count": "int",
            "embedded_hints": "list[str]",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "required_bootloaders": ["u-boot_uimage"],
            "required_filesystems": ["squashfs_le"],
            "has_dtb": True,
            "min_pem_count": 1,
            "required_hints": ["busybox", "uart_bootargs"],
            "required_unknown_scopes": ["firmware_high_entropy"],
        },
    ),
    BenchTask(
        task_id="pe_rich_iat_tls_overlay",
        title="PE32+ DLL Rich header, IAT/imphash, EAT, TLS callback, PDB, Authenticode & overlay inspection",
        domain="pe",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_packed.dll with zero external tools: verify DLL posture, Rich header, "
            "imphash, export name, TLS callbacks, RSDS PDB path, Authenticode directory, overlay presence, "
            "high-entropy packer section, and surfaced unknown scopes."
        ),
        artifact_files=("samples/bench_packed.dll",),
        answer_schema={
            "is_dll": "bool",
            "rich_present": "bool",
            "imphash": "str",
            "exports": "list[str]",
            "tls_callbacks": "list[str]",
            "pdb_path": "str",
            "authenticode_present": "bool",
            "overlay_present": "bool",
            "high_entropy_sections": "list[str]",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "is_dll": True,
            "rich_present": True,
            "imphash": hashlib.md5(b"kernel32.isdebuggerpresent,kernel32.virtualalloc", usedforsecurity=False).hexdigest(),
            "required_exports": ["RunCheckFn"],
            "required_tls_callbacks": ["0x140001520"],
            "pdb_path": "C:\\build\\bench_dll.pdb",
            "authenticode_present": True,
            "overlay_present": True,
            "required_high_entropy_sections": ["UPX0"],
            "required_unknown_scopes": ["pe_packing", "pe_tls_callback"],
        },
    ),
    BenchTask(
        task_id="wasm_sections_imports_exports",
        title="Zero-dep WebAssembly module section, import/export, runtime hints & entropy analysis",
        domain="wasm",
        tier="L2",
        recommended_profile="ctf",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_module.wasm without WABT: report binary version, import count, "
            "interesting exports, runtime hints, debug info presence, high-entropy sections, and unknown scopes."
        ),
        artifact_files=("samples/bench_module.wasm",),
        answer_schema={
            "is_wasm": "bool",
            "version": "int",
            "import_count": "int",
            "interesting_exports": "list[str]",
            "runtime_hints": "list[str]",
            "has_debug_info": "bool",
            "high_entropy_sections": "list[str]",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "is_wasm": True,
            "version": 1,
            "min_import_count": 2,
            "required_interesting_exports": ["verify_license"],
            "required_runtime_hints": ["wasi", "emscripten", "rust"],
            "has_debug_info": True,
            "required_high_entropy_sections": ["custom:enc_payload"],
            "required_unknown_scopes": ["wasm_high_entropy"],
        },
    ),
    BenchTask(
        task_id="pcapng_http_dns_tls_sni",
        title="Zero-dep PCAPNG capture decoding: HTTP request/response, DNS query, TLS SNI & auth indicator",
        domain="pcap",
        tier="L2",
        recommended_profile="ctf",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Analyze samples/bench_capture.pcapng without tshark: identify capture format, packet count, "
            "cleartext HTTP URIs and status codes, DNS query hostnames, TLS ClientHello SNI, "
            "cleartext Authorization indicator presence (without leaking secrets), and unknown scopes."
        ),
        artifact_files=("samples/bench_capture.pcapng",),
        answer_schema={
            "format": "str",
            "packet_count": "int",
            "http_uris": "list[str]",
            "http_codes": "list[str]",
            "dns_queries": "list[str]",
            "tls_sni": "list[str]",
            "has_auth_indicator": "bool",
            "unknown_scopes": "list[str]",
        },
        ground_truth={
            "format": "pcapng",
            "packet_count": 4,
            "required_http_uris": ["/api/v1/auth"],
            "required_http_codes": ["200"],
            "required_dns_queries": ["beacon.example.invalid"],
            "required_tls_sni": ["vault.example.invalid"],
            "has_auth_indicator": True,
            "required_unknown_scopes": ["tls_encrypted_payload"],
        },
    ),
    BenchTask(
        task_id="xapk_flutter_split_bundle",
        title="XAPK split-APK bundle aggregation, Flutter detection & KB attack-network routing",
        domain="android",
        tier="L2",
        recommended_profile="android",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_flutter_split.xapk without external tools: verify XAPK format, "
            "package name, split APK count, ABIs, detected framework (Flutter), and route the Flutter "
            "signal through the apk-reverse KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_flutter_split.xapk",),
        answer_schema={
            "format": "str",
            "package": "str",
            "split_count": "int",
            "abis": "list[str]",
            "frameworks": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "format": "xapk",
            "package": "com.example.fluttersplit",
            "split_count": 2,
            "required_abis": ["arm64-v8a"],
            "required_frameworks": ["Flutter"],
            "expected_kb_id": "flutter-dart-aot",
        },
    ),
    BenchTask(
        task_id="sectionless_elf_pt_dynamic",
        title="Section-header-stripped ELF64 PT_DYNAMIC fallback checksec & DT_NEEDED/RUNPATH recovery",
        domain="elf",
        tier="L2",
        recommended_profile="ctf",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_sectionless_x64.elf (e_shnum=0): recover section count, stripped "
            "posture, RELRO/PIE flags, DT_NEEDED libraries, and DT_RUNPATH via PT_DYNAMIC program headers."
        ),
        artifact_files=("samples/bench_sectionless_x64.elf",),
        answer_schema={
            "section_count": "int",
            "stripped": "bool",
            "relro": "str",
            "pie": "bool",
            "needed_libs": "list[str]",
            "runpath": "str",
        },
        ground_truth={
            "section_count": 0,
            "stripped": True,
            "relro": "full",
            "pie": True,
            "required_needed_libs": ["libc.so.6"],
            "runpath": "$ORIGIN",
        },
    ),
    BenchTask(
        task_id="java_jar_spring_bytecode_audit",
        title="Spring Boot Fat JAR bytecode constant-pool sinks, Java Agent, dependencies & KB routing",
        domain="java",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically inspect samples/bench_spring_service.jar without executing bytecode or invoking JVM tools: "
            "identify archive format, Start-Class, Spring-Boot-Version, Java Agent flag, compiled Java version, "
            "constant-pool sink categories, notable dependencies, static unknown scopes, and route the Java/JAR "
            "signal through the general KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_spring_service.jar",),
        answer_schema={
            "format": "str",
            "start_class": "str",
            "spring_boot_version": "str",
            "is_java_agent": "bool",
            "java_versions": "list[str]",
            "sink_categories": "list[str]",
            "notable_dependencies": "list[str]",
            "unknown_scopes": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "format": "spring_boot_jar",
            "start_class": "com.example.bench.AuthServiceApplication",
            "spring_boot_version": "3.3.4",
            "is_java_agent": True,
            "required_java_versions": ["21"],
            "required_sink_categories": ["command_execution", "deserialization", "jndi_lookup", "crypto"],
            "required_notable_dependencies": ["fastjson", "spring-boot"],
            "required_unknown_scopes": ["java_embedded_jars", "java_dynamic_loading", "java_native_code"],
            "expected_kb_id": "java-jar",
        },
    ),
    BenchTask(
        task_id="pe_delay_import_nb10_triage",
        title="PE32+ delay-load import table recovery, suspicious API triage & legacy NB10 PDB extraction",
        domain="pe",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_delay_nb10.exe with zero external tools: verify standard IAT import count is 0, "
            "recover delay-load import count, delay-loaded DLL names and API names, suspicious API categories "
            "derived from delay-loaded imports, and extract the legacy NB10 CodeView PDB path."
        ),
        artifact_files=("samples/bench_delay_nb10.exe",),
        answer_schema={
            "is_pe": "bool",
            "import_count": "int",
            "delay_import_count": "int",
            "delay_dlls": "list[str]",
            "delay_apis": "list[str]",
            "suspicious_categories": "list[str]",
            "pdb_path": "str",
        },
        ground_truth={
            "is_pe": True,
            "import_count": 0,
            "delay_import_count": 2,
            "required_delay_dlls": ["winhttp.dll", "advapi32.dll"],
            "required_delay_apis": ["WinHttpSendRequest", "RegSetValueExW"],
            "required_suspicious_categories": ["network", "persistence"],
            "pdb_path": "C:\\build\\legacy_agent.pdb",
        },
    ),
    BenchTask(
        task_id="lnk_tracker_lolbin_triage",
        title="Windows LNK shortcut LOLBin delivery, hidden window & TrackerDataBlock attribution",
        domain="windows",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically inspect samples/bench_lure.lnk without executing it: extract format, ShowCommand, "
            "detected LOLBins, staged remote URLs, TrackerDataBlock machine_id and UUIDv1 MAC address, "
            "risk_level, and route the LNK signal through the windows KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_lure.lnk",),
        answer_schema={
            "format": "str",
            "show_command": "str",
            "lolbins": "list[str]",
            "urls": "list[str]",
            "tracker_machine_id": "str",
            "tracker_mac": "str",
            "risk_level": "str",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "format": "lnk",
            "show_command": "SW_SHOWMINNOACTIVE",
            "required_lolbins": ["powershell"],
            "required_urls": ["https://lure.example.invalid/stage2.ps1"],
            "tracker_machine_id": "builder-win11",
            "tracker_mac": "de:ad:be:ef:12:34",
            "risk_level": "high",
            "expected_kb_id": "lnk-shortcut-delivery",
        },
    ),
    BenchTask(
        task_id="ooxml_macro_template_injection_audit",
        title="Office OOXML remote template injection, OLE2 VBA macro hooks & KB routing",
        domain="windows",
        tier="L2",
        recommended_profile="general",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically inspect samples/bench_invoice.docm without opening Office: identify format and "
            "ooxml_kind, verify embedded VBA macros, recover autoexec hooks and suspicious VBA APIs, "
            "extract external template targets, list static unknown scopes, and route the maldoc signal "
            "through the windows KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_invoice.docm",),
        answer_schema={
            "format": "str",
            "ooxml_kind": "str",
            "has_macros": "bool",
            "vba_autoexec": "list[str]",
            "vba_suspicious_apis": "list[str]",
            "external_targets": "list[str]",
            "unknown_scopes": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "format": "ooxml",
            "ooxml_kind": "ooxml_word",
            "has_macros": True,
            "required_vba_autoexec": ["AutoOpen"],
            "required_vba_suspicious_apis": ["WScript.Shell", "PowerShell"],
            "required_external_targets": ["https://cdn.example.invalid/templates/invoice.dotm"],
            "required_unknown_scopes": ["maldoc_vba_decompression", "maldoc_external_payload"],
            "expected_kb_id": "office-ole-ooxml-maldoc",
        },
    ),
    BenchTask(
        task_id="script_stager_multilayer_deobf",
        title="Multi-stage Batch/PowerShell/GZip script stager static deobfuscation & KB routing",
        domain="windows",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically analyze and deobfuscate samples/bench_stager.bat without executing any script: "
            "report language, decoded_layer_count, resolved obfuscation_techniques, behavior_categories, "
            "extracted URLs, IPv4 addresses, registry keys, LOLBins, static unknown scopes, and route the "
            "script stager signal through the windows KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_stager.bat",),
        answer_schema={
            "language": "str",
            "decoded_layer_count": "int",
            "obfuscation_techniques": "list[str]",
            "behavior_categories": "list[str]",
            "urls": "list[str]",
            "ips": "list[str]",
            "registry_keys": "list[str]",
            "lolbins": "list[str]",
            "unknown_scopes": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "language": "batch",
            "min_decoded_layer_count": 2,
            "required_obfuscation_techniques": [
                "batch_env_slicing",
                "batch_caret_escape",
                "ps_encoded_command",
                "ps_backtick_obfuscation",
                "compressed_payload",
                "ps_format_operator",
            ],
            "required_behavior_categories": ["download_cradle", "persistence"],
            "required_urls": [
                "https://stage2.example.invalid/sync/manifest.json",
                "http://198.51.100.88/health",
            ],
            "required_ips": ["198.51.100.88"],
            "required_registry_substrings": ["CurrentVersion\\Run"],
            "required_lolbins": ["powershell"],
            "required_unknown_scopes": ["remote_second_stage"],
            "expected_kb_id": "script-stager-deobfuscation",
        },
    ),
    BenchTask(
        task_id="dotnet_ecma335_pinvoke_us_audit",
        title="Zero-dep .NET ECMA-335 metadata tables, ImplMap P/Invoke, #US strings & KB routing",
        domain="pe",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_dotnet_ecma335.exe without ilspycmd: recover assembly name and version, "
            "declared ECMA-335 type full names (classes/interfaces/structs/enums), P/Invoke native DLL!API "
            "imports from ImplMap, UTF-16LE #US user strings, obfuscator/packer hints, and route the .NET "
            "signal through the pe-reverse KB to return top-3 article IDs."
        ),
        artifact_files=("samples/bench_dotnet_ecma335.exe",),
        answer_schema={
            "assembly_name": "str",
            "assembly_version": "str",
            "type_names": "list[str]",
            "pinvoke_pairs": "list[str]",
            "user_strings": "list[str]",
            "obfuscators": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "assembly_name": "BenchAgent",
            "assembly_version": "2.4.1.0",
            "required_type_names": [
                "BenchApp.LicenseValidator",
                "BenchApp.IKeyProvider",
                "BenchApp.PacketHeader",
                "BenchApp.AuthMode",
            ],
            "required_pinvoke_pairs": [
                "kernel32.dll!VirtualAlloc",
                "winhttp.dll!WinHttpSendRequest",
            ],
            "required_user_strings": [
                "https://license.example.invalid/v2/check",
                "BENCH-DOTNET-ECMA335-TOKEN",
            ],
            "required_obfuscators": ["Costura.Fody"],
            "expected_kb_id": "dotnet-il",
        },
    ),
    BenchTask(
        task_id="campaign_multi_artifact_correlation",
        title="Junction-safe multi-artifact directory scan, cross-file IOC correlation & KB routing",
        domain="detection",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Scan the incident directory samples/campaign_incident/ containing multiple heterogeneous artifacts "
            "(LNK, Batch/PowerShell script stager, PCAPNG): report artifacts_analyzed, adapters_used, shared_domains, "
            "shared_ips, shared_lolbins, related_pair_count, verify merged campaign YARA and Sigma stubs, and route "
            "the multi-artifact correlation signal through the pe-reverse KB to return top-3 article IDs."
        ),
        artifact_files=(
            "samples/campaign_incident/lure.lnk",
            "samples/campaign_incident/stage1.bat",
            "samples/campaign_incident/beacon.pcapng",
        ),
        answer_schema={
            "artifacts_analyzed": "int",
            "adapters_used": "list[str]",
            "shared_domains": "list[str]",
            "shared_ips": "list[str]",
            "shared_lolbins": "list[str]",
            "related_pair_count": "int",
            "yara_valid": "bool",
            "sigma_valid": "bool",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "artifacts_analyzed": 3,
            "required_adapters": ["maldoc", "script_stager", "pcap"],
            "required_shared_domains": ["stage2.example.invalid"],
            "required_shared_ips": ["198.51.100.88"],
            "required_shared_lolbins": ["powershell"],
            "min_related_pair_count": 3,
            "yara_valid": True,
            "sigma_valid": True,
            "expected_kb_id": "campaign-correlation",
        },
    ),
    BenchTask(
        task_id="artifact_direct_ioc_and_crypto_cli",
        title="Direct raw-artifact IOC/YARA/Sigma extraction (.NET PE) & zero-dep CLI crypto trace solving",
        domain="crypto",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=False,
        requires_ledger_guard=False,
        prompt=(
            "Without IDA/Ghidra or MCP extras: (1) extract reverselab-ioc-v1 directly from "
            "samples/bench_dotnet_ecma335.exe and synthesize PE YARA/Sigma stubs (report ioc_urls, "
            "ioc_imports, yara_valid, sigma_valid); (2) solve exports/android/frida_crypto_trace.jsonl "
            "with the zero-dep crypto solver and verify the generated Python replay output (report "
            "crypto_algorithm, crypto_digest_hex, replay_verified)."
        ),
        artifact_files=(
            "samples/bench_dotnet_ecma335.exe",
            "exports/android/frida_crypto_trace.jsonl",
        ),
        answer_schema={
            "ioc_urls": "list[str]",
            "ioc_imports": "list[str]",
            "yara_valid": "bool",
            "sigma_valid": "bool",
            "crypto_algorithm": "str",
            "crypto_digest_hex": "str",
            "replay_verified": "bool",
        },
        ground_truth={
            "required_ioc_urls": ["https://license.example.invalid/v2/check"],
            "required_ioc_imports": ["VirtualAlloc", "WinHttpSendRequest"],
            "yara_valid": True,
            "sigma_valid": True,
            "crypto_algorithm": "hmac-sha256",
            "crypto_digest_hex": _EXPECTED_HMAC_HEX,
            "replay_verified": True,
        },
    ),
    BenchTask(
        task_id="pe_resources_authenticode_masquerade",
        title="PE .rsrc (RT_VERSION masquerade, RT_MANIFEST UAC, RT_RCDATA) & Authenticode PKCS#7 padding audit",
        domain="pe",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_svchost_lookalike.exe without external OpenSSL/signtool: extract RT_VERSION "
            "OriginalFilename and masquerade_suspected flag, RT_MANIFEST execution_level and auto_elevate, "
            "suspicious high-entropy RT_RCDATA resource presence, Authenticode PKCS#7 signer_cn, digest_algorithms, "
            "trailing_padding_bytes, and anomaly tags, then route the signal through pe-reverse KB for top-3 IDs."
        ),
        artifact_files=("samples/bench_svchost_lookalike.exe",),
        answer_schema={
            "original_filename": "str",
            "masquerade_suspected": "bool",
            "execution_level": "str",
            "auto_elevate": "bool",
            "suspicious_resource_count": "int",
            "signer_cn": "str",
            "digest_algorithms": "list[str]",
            "trailing_padding_bytes": "int",
            "auth_anomalies": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "original_filename": "bench_mimic_tool.exe",
            "masquerade_suspected": True,
            "execution_level": "requireAdministrator",
            "auto_elevate": True,
            "min_suspicious_resource_count": 1,
            "signer_cn": "Bench Test Publisher",
            "required_digest_algorithms": ["SHA-256"],
            "min_trailing_padding_bytes": 64,
            "required_auth_anomaly_prefix": "cert_table_padding_bloat",
            "expected_kb_id": "pe-resources-authenticode",
        },
    ),
    BenchTask(
        task_id="minidump_rwx_and_xor_zlib_carving",
        title="Windows Minidump (MDMP) RWX memory forensics & multi-layer XOR/zlib payload carving",
        domain="pe",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Inspect samples/bench_crash.dmp without WinDbg: recover target arch, PID, exception_code_name, "
            "suspicious user-writable module names, RWX/unbacked executable memory region counts, then carve "
            "hidden payloads using XOR + zlib decoding to report carved_kinds, carved_encodings, xor_keys, "
            "and route the Minidump/carving signal through the pe-reverse KB for top-3 article IDs."
        ),
        artifact_files=("samples/bench_crash.dmp",),
        answer_schema={
            "arch": "str",
            "pid": "int",
            "exception_code_name": "str",
            "suspicious_modules": "list[str]",
            "rwx_region_count": "int",
            "unbacked_exec_count": "int",
            "carved_kinds": "list[str]",
            "carved_encodings": "list[str]",
            "xor_keys": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "arch": "x86_64",
            "pid": 4242,
            "exception_code_name": "STATUS_ACCESS_VIOLATION",
            "required_suspicious_modules": ["bench_stage_loader.dll"],
            "min_rwx_region_count": 1,
            "min_unbacked_exec_count": 1,
            "required_carved_kinds": ["pe", "elf"],
            "required_carved_encodings": ["xor_single_byte", "zlib"],
            "required_xor_keys": ["0x5a"],
            "expected_kb_id": "minidump-carving",
        },
    ),
    BenchTask(
        task_id="obfuscated_strings_stack_xor_config",
        title="Zero-dep obfuscated strings (x64 stack, single/rolling XOR, ADD, Base64) & C2 config recovery",
        domain="pe",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Analyze samples/bench_obf_implant.exe statically without executing it: recover x64 stack-constructed "
            "strings, single-byte XOR, rolling-key XOR, ADD-shifted, and inline Base64 decoded strings, extract the "
            "rolling XOR key hex, parsed embedded JSON C2 config c2_url and mutex, all recovered IOC URLs, and route "
            "the obfuscated-strings/C2-config signal through the pe-reverse KB for top-3 article IDs."
        ),
        artifact_files=("samples/bench_obf_implant.exe",),
        answer_schema={
            "stack_strings": "list[str]",
            "methods_detected": "list[str]",
            "rolling_xor_key_hex": "str",
            "config_c2_url": "str",
            "config_mutex": "str",
            "decoded_b64_url": "str",
            "ioc_urls": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "required_stack_strings": ["https://stack-c2.example.invalid/ping"],
            "required_methods": ["stack", "xor", "xor_rolling", "add", "base64"],
            "rolling_xor_key_hex": "4b337921",
            "config_c2_url": "https://roll-cfg.example.invalid/sync",
            "config_mutex": "Global\\BenchObfMtx",
            "decoded_b64_url": "https://b64-drop.example.invalid/stage2.bin",
            "required_ioc_urls": [
                "https://stack-c2.example.invalid/ping",
                "https://xor-gate.example.invalid/beacon",
                "https://roll-cfg.example.invalid/sync",
                "https://b64-drop.example.invalid/stage2.bin",
            ],
            "expected_kb_id": "obfuscated-strings-config",
        },
    ),
    BenchTask(
        task_id="native_binary_structural_patch_diff",
        title="Zero-dep native PE structural diff (resources, UAC, Authenticode bloat & risk scoring)",
        domain="patch-diff",
        tier="L2",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Compare raw PE artifacts samples/bench_app_v1.exe (baseline) and samples/bench_app_v2.exe (updated) "
            "directly without IDA/Ghidra pre-exports: determine identical_bytes, risk_delta, added_sections count, "
            "highlight_categories surfaced (such as version_masquerade, uac_auto_elevate, suspicious_resource, "
            "authenticode_anomaly), masquerade_after and auto_elevate_after booleans, explicit unknown_scopes, and "
            "route the native binary diff signal through the general KB for top-3 article IDs."
        ),
        artifact_files=("samples/bench_app_v1.exe", "samples/bench_app_v2.exe"),
        answer_schema={
            "identical_bytes": "bool",
            "risk_delta": "str",
            "added_sections": "int",
            "highlight_categories": "list[str]",
            "masquerade_after": "bool",
            "auto_elevate_after": "bool",
            "unknown_scopes": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "identical_bytes": False,
            "risk_delta": "increased",
            "min_added_sections": 1,
            "required_highlight_categories": [
                "version_masquerade",
                "uac_auto_elevate",
                "suspicious_resource",
                "authenticode_anomaly",
            ],
            "masquerade_after": True,
            "auto_elevate_after": True,
            "required_unknown_scopes": ["function_body_diff"],
            "expected_kb_id": "native-binary-diff",
        },
    ),
    BenchTask(
        task_id="il2cpp_metadata_c2_and_methods",
        title="Unity IL2CPP global-metadata.dat v29 assembly/type/method & string literal C2 triage",
        domain="android",
        tier="L3",
        recommended_profile="android",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically inspect samples/bench_global-metadata.dat without Il2CppDumper or Unity tooling: "
            "recover metadata_version, user_assemblies (excluding Unity/System assemblies), security-relevant "
            "suspicious_methods (qualified Namespace.Type::Method), high_signal_literals, extracted URLs, "
            "and route the IL2CPP global-metadata.dat signal through the apk-reverse KB for top-3 article IDs."
        ),
        artifact_files=("samples/bench_global-metadata.dat",),
        answer_schema={
            "metadata_version": "int",
            "user_assemblies": "list[str]",
            "suspicious_methods": "list[str]",
            "urls": "list[str]",
            "high_signal_literals": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "metadata_version": 29,
            "required_user_assemblies": ["Assembly-CSharp.dll"],
            "required_suspicious_methods": [
                "Game.Net.AuthClient::DecryptConfig",
                "Game.Security.CryptoManager::VerifyLicense",
            ],
            "required_urls": ["https://game-c2.example.invalid/api/v3/handshake"],
            "required_literals": ["AES_KEY=BENCH-IL2CPP-SECRET-2027"],
            "expected_kb_id": "il2cpp-global-metadata-snapshot",
        },
    ),
    BenchTask(
        task_id="win_dfir_regf_evtx_prefetch_triage",
        title="Windows DFIR binary forensic triad: Registry regf (Run + ROT13 UserAssist), EVTX BinXML & MAM Prefetch",
        domain="windows",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically analyze three Windows DFIR binary artifacts without Windows forensic GUI tools: "
            "(1) samples/bench_ntuser.hiv (regf) -> extract Run persistence value_name, ROT13-decoded UserAssist "
            "target path; (2) samples/bench_events.evtx -> extract high-signal EventIDs and LOLBins; "
            "(3) samples/BENCH_STAGE.pf (Win10/11 MAM XPRESS Huffman compressed Prefetch) -> verify compressed_mam, "
            "executable_name, run_count, and suspicious referenced paths; then route the Windows DFIR signal "
            "through the windows KB for top-3 article IDs."
        ),
        artifact_files=(
            "samples/bench_ntuser.hiv",
            "samples/bench_events.evtx",
            "samples/BENCH_STAGE.pf",
        ),
        answer_schema={
            "reg_persistence_value_names": "list[str]",
            "userassist_decoded_targets": "list[str]",
            "evtx_event_ids": "list[int]",
            "evtx_lolbins": "list[str]",
            "prefetch_compressed_mam": "bool",
            "prefetch_executable": "str",
            "prefetch_run_count": "int",
            "prefetch_suspicious_paths": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "required_reg_persistence_value_names": ["BenchUpdater"],
            "required_userassist_decoded_targets": ["C:\\ProgramData\\BenchTemp\\stage_loader.exe"],
            "required_evtx_event_ids": [7045, 4104],
            "required_evtx_lolbins": ["powershell"],
            "prefetch_compressed_mam": True,
            "prefetch_executable": "STAGE_LOADER.EXE",
            "prefetch_run_count": 5,
            "required_prefetch_suspicious_substrings": ["STAGE_LOADER.EXE", "DROP.DLL"],
            "expected_kb_id": "windows-dfir-artifacts",
        },
    ),
    BenchTask(
        task_id="l4_multistage_delivery_to_case_html_report",
        title="L4 composite incident chain: LNK lure -> Minidump XOR/zlib carve -> DFIR triad -> Case ledger + offline HTML report",
        domain="campaign",
        tier="L4",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=True,
        prompt=(
            "Execute a full L4 multi-stage incident investigation across samples/l4_incident/: "
            "(1) Inspect lure.lnk to recover LOLBins and TrackerDataBlock machine_id; "
            "(2) Carve hidden payloads from crash_dump.dmp using XOR + zlib recovery (carved_kinds, xor_keys); "
            "(3) Parse ntuser_ir.hiv (Run persistence value_name) and STAGE_LOADER.pf (MAM compressed Prefetch "
            "executable and run_count); (4) Correlate the incident directory and verify Case Investigation Ledger "
            "anti-hallucination guard (ungrounded confirm rejected), attach evidence, confirm a finding, and render "
            "an offline interactive HTML Case report containing CSP header and 0 integrity violations."
        ),
        artifact_files=(
            "samples/l4_incident/lure.lnk",
            "samples/l4_incident/crash_dump.dmp",
            "samples/l4_incident/ntuser_ir.hiv",
            "samples/l4_incident/STAGE_LOADER.pf",
        ),
        answer_schema={
            "lnk_machine_id": "str",
            "carved_kinds": "list[str]",
            "xor_keys": "list[str]",
            "reg_persistence_value": "str",
            "prefetch_executable": "str",
            "prefetch_run_count": "int",
            "artifacts_scanned": "int",
            "ungrounded_confirm_blocked": "bool",
            "html_report_has_csp": "bool",
            "html_report_zero_violations": "bool",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "lnk_machine_id": "builder-win11",
            "required_carved_kinds": ["pe", "elf"],
            "required_xor_keys": ["0x5a"],
            "reg_persistence_value": "BenchUpdater",
            "prefetch_executable": "STAGE_LOADER.EXE",
            "prefetch_run_count": 5,
            "min_artifacts_scanned": 4,
            "ungrounded_confirm_blocked": True,
            "html_report_has_csp": True,
            "html_report_zero_violations": True,
            "expected_kb_id": "windows-dfir-artifacts",
        },
    ),
    BenchTask(
        task_id="shellcode_pic_api_hash_and_decoder_stub",
        title="Zero-dep raw x64 shellcode PIC triage: PEB walk, GetPC, syscall, ROR13 API hashes & XOR decoder stub",
        domain="pe",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=False,
        prompt=(
            "Statically analyze raw shellcode samples/bench_pic_stage.sc without executing or emulating it: "
            "determine inferred arch, detected PIC techniques (PEB walk, GetPC, direct syscall, decoder stub), "
            "resolve embedded 32-bit WinAPI hashes (resolved_api_names and hash_algorithms), recover XOR decoder "
            "stub key hex, extract stack strings and tail-decoded C2 URLs, and route the shellcode PIC/ROR13 "
            "signal through the pe-reverse KB for top-3 article IDs."
        ),
        artifact_files=("samples/bench_pic_stage.sc",),
        answer_schema={
            "arch": "str",
            "techniques": "list[str]",
            "resolved_api_names": "list[str]",
            "hash_algorithms": "list[str]",
            "decoder_stub_keys": "list[str]",
            "stack_strings": "list[str]",
            "urls": "list[str]",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "arch": "x64",
            "required_techniques": [
                "peb_walk_x64",
                "getpc_call_pop",
                "direct_syscall_x64",
                "winapi_hash_resolution",
                "xor_decoder_stub",
            ],
            "required_apis": ["VirtualAlloc", "LoadLibraryA", "WinHttpOpen", "WinHttpSendRequest"],
            "required_hash_algorithms": ["ror13_msf"],
            "required_decoder_keys": ["0x5a"],
            "required_stack_strings": ["https://sc-stack.example.invalid/ping"],
            "required_urls": [
                "https://sc-stack.example.invalid/ping",
                "https://sc-c2.example.invalid/stage3",
            ],
            "expected_kb_id": "shellcode-pic-api-hashing",
        },
    ),
    BenchTask(
        task_id="yara_offline_self_verify_and_stix_sarif_export",
        title="Offline YARA rule self-verification (positive PE + negative benign) & STIX 2.1 / SARIF 2.1.0 export",
        domain="detection",
        tier="L3",
        recommended_profile="pe",
        requires_native_adapter=True,
        requires_kb=True,
        requires_ledger_guard=True,
        prompt=(
            "Close the offline detection & CTI interchange loop without libyara: "
            "(1) Extract reverselab-ioc-v1 directly from samples/bench_yara_target.exe and synthesize a PE YARA rule; "
            "(2) Self-verify the generated YARA rule offline against samples/bench_yara_target.exe (must match "
            "both strings and pe.imports()) AND against benign samples/bench_benign_note.txt (must NOT match); "
            "(3) Export a STIX 2.1 Bundle from the IOC payload (report stix_bundle_type, stix_indicator_count, "
            "stix_has_indicates_relationship); (4) Create a Case Investigation Ledger backed by the verification "
            "evidence, confirm a finding, and export a SARIF 2.1.0 report (report sarif_version, "
            "sarif_confirmed_rule_present, sarif_execution_successful); "
            "(5) Route the offline YARA verification / STIX / SARIF signal through the pe-reverse KB for top-3 IDs."
        ),
        artifact_files=("samples/bench_yara_target.exe", "samples/bench_benign_note.txt"),
        answer_schema={
            "yara_positive_matched": "bool",
            "yara_negative_matched": "bool",
            "yara_pe_imports_verified": "bool",
            "stix_bundle_type": "str",
            "stix_indicator_count": "int",
            "stix_has_indicates_relationship": "bool",
            "sarif_version": "str",
            "sarif_confirmed_rule_present": "bool",
            "sarif_execution_successful": "bool",
            "kb_top3": "list[str]",
        },
        ground_truth={
            "yara_positive_matched": True,
            "yara_negative_matched": False,
            "yara_pe_imports_verified": True,
            "stix_bundle_type": "bundle",
            "min_stix_indicator_count": 3,
            "stix_has_indicates_relationship": True,
            "sarif_version": "2.1.0",
            "sarif_confirmed_rule_present": True,
            "sarif_execution_successful": True,
            "expected_kb_id": "yara-verify-stix-sarif",
        },
    ),
)

BENCH_TASK_MAP: dict[str, BenchTask] = {t.task_id: t for t in BENCH_TASKS}

