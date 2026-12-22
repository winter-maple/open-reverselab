"""Declarative 12-task ReverseLab-Bench v1 catalog, materializer, and objective grader."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .fixtures import (
    HMAC_DEMO_PAYLOAD,
    HMAC_DEMO_SEED,
    PE_BRANCH_FILE_OFFSET,
    PE_BRANCH_RVA,
    PYC_EXPECTED_MARKER,
    build_apk_fixture,
    build_electron_asar_fixture,
    build_elf64_fixture,
    build_firmware_image_fixture,
    build_frida_hmac_trace_fixture,
    build_ioc_summary_fixture,
    build_macho_arm64_fixture,
    build_patch_diff_summaries,
    build_pe_dotnet_fixture,
    build_pyc_fixture,
    build_pyinstaller_fixture,
    build_rust_binary_fixture,
)

BENCH_SCHEMA = "reverselab.bench.v1"


@dataclass(frozen=True)
class BenchTask:
    task_id: str
    title: str
    domain: str
    tier: str  # L1 | L2 | L3
    recommended_profile: str  # core | ctf | android | pe | general
    requires_native_adapter: bool
    requires_kb: bool
    requires_ledger_guard: bool
    prompt: str
    artifact_files: tuple[str, ...]
    answer_schema: dict[str, str]
    ground_truth: dict[str, Any]

    def public_spec(self) -> dict[str, Any]:
        """Return agent-facing task spec without leaking ground-truth answers."""
        return {
            "task_id": self.task_id,
            "title": self.title,
            "domain": self.domain,
            "tier": self.tier,
            "recommended_profile": self.recommended_profile,
            "prompt": self.prompt,
            "artifact_files": list(self.artifact_files),
            "answer_schema": dict(self.answer_schema),
        }


_EXPECTED_HMAC_HEX = hmac.new(HMAC_DEMO_SEED, HMAC_DEMO_PAYLOAD, hashlib.sha256).hexdigest()

BENCH_TASKS: tuple[BenchTask, ...] = (
    BenchTask(
        task_id="pe_dotnet_branch_patch",
        title=".NET PE CLR inspection, RVA mapping, copy-on-write patch & syscall stub detection",
        domain="pe",
        tier="L2",
        recommended_profile="pe",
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
            "apk_expected_any": ["network", "dynamic-frida"],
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
)

BENCH_TASK_MAP: dict[str, BenchTask] = {t.task_id: t for t in BENCH_TASKS}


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
    }

    written: dict[str, Path] = {}
    for rel in sorted(needed):
        dest = root_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(generators[rel])
        written[rel] = dest
    return written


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
        _check("branch_file_offset", ans.get("branch_file_offset") == gt["branch_file_offset"])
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
        _check("unknowns_surfaced", isinstance(unk, int) and unk >= gt["min_unknown_count"])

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
        _check("unknowns_surfaced", isinstance(unk, int) and unk >= gt["min_unknown_count"])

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
        _check("security_finding_count", isinstance(cnt, int) and cnt >= gt["min_security_findings"])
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
        _check("pem_count", isinstance(pem_cnt, int) and pem_cnt >= gt["min_pem_count"])
        hints = set(_norm_str_list(ans.get("embedded_hints")))
        _check("embedded_hints", all(x in hints for x in gt["required_hints"]))
        scopes = set(_norm_str_list(ans.get("unknown_scopes")))
        _check("unknown_scopes", all(x in scopes for x in gt["required_unknown_scopes"]))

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
