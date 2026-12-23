"""ReverseLab-Bench v1 reference solver, ablation harness, external grader & reporters.

Zero external dependencies: relies solely on Python stdlib and `reverselab_core.*`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..apk_inspect import inspect_apk
from ..boards import resolve_kb_board_dirs
from ..case_ledger import attach_evidence, render_case_report, upsert_claim
from ..electron_inspect import inspect_electron_app
from ..elf_inspect import inspect_elf, render_gdb_breakpoint_script
from ..firmware_inspect import inspect_firmware_image
from ..kb_search import search_board_dir
from ..macho_inspect import inspect_macho
from ..manifest import build_base_manifest
from ..python_bundle_inspect import inspect_python_bundle
from ..rust_inspect import inspect_rust_binary
from ..summary_diff import diff_static_summaries
from .fixtures import PE_BRANCH_PATCH_OFFSET, PE_BRANCH_RVA, PE_PATCH_NOP_JZ
from .tasks import (
    BENCH_SCHEMA,
    BenchTask,
    grade_task_answer,
    materialize_benchmark_workspace,
    select_tasks,
)

DEFAULT_PROFILE_COUNTS: dict[str, int] = {
    "core": 10,
    "ctf": 29,
    "ops": 30,
    "general": 58,
    "android": 59,
    "pe": 68,
    "android-full": 80,
    "all": 136,
}
TOKENS_PER_TOOL_SCHEMA = 260

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"']+")
_X64_SYSCALL_STUB_RE = re.compile(rb"\x4c\x8b\xd1\xb8....\x0f\x05", re.DOTALL)


@dataclass(frozen=True)
class AblationPreset:
    name: str
    description: str
    enable_native_adapters: bool = True
    enable_kb: bool = True
    enable_ledger_guard: bool = True
    use_slim_profiles: bool = True


ABLATION_PRESETS: dict[str, AblationPreset] = {
    "full_reverselab": AblationPreset(
        name="full_reverselab",
        description="Full Open-ReverseLab stack: slim MCP profiles + KB router + zero-dep native adapters + Case Ledger anti-hallucination guard",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_native_adapters": AblationPreset(
        name="no_native_adapters",
        description="Ablation: zero-dependency binary/format adapters disabled (offline clean env without heavy IDA/Ghidra)",
        enable_native_adapters=False,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_kb": AblationPreset(
        name="no_kb",
        description="Ablation: KB attack-network router disabled",
        enable_native_adapters=True,
        enable_kb=False,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_ledger_guard": AblationPreset(
        name="no_ledger_guard",
        description="Ablation: Case Investigation Ledger anti-hallucination evidence check bypassed",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=False,
        use_slim_profiles=True,
    ),
    "unprofiled_all_tools": AblationPreset(
        name="unprofiled_all_tools",
        description="Ablation: full `all` MCP profile instead of task-matched slim profiles (measures tool-surface token overhead)",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=False,
    ),
}


def _repo_root_default() -> Path:
    return Path(__file__).resolve().parents[2]


def _make_evidence_id(task_id: str, payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return f"ev_bench_{task_id}_{hashlib.sha256(raw).hexdigest()[:12]}"


def _inspect_pe_dotnet_minimal(pe_path: Path, patches_dir: Path) -> dict[str, Any]:
    """Pure-Python PE32+ CLR header, RVA->offset mapping, copy-on-write patch, and syscall scan."""
    data = pe_path.read_bytes()
    orig_sha = hashlib.sha256(data).hexdigest()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    dd_off = opt_off + (112 if opt_magic == 0x20B else 96)
    cli_rva, cli_size = struct.unpack_from("<II", data, dd_off + 14 * 8)

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int]] = []  # (vaddr, raw_size, raw_ptr)
    for i in range(num_sections):
        spos = sec_off + i * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, spos + 8)
        sections.append((vaddr, max(vsize, rsize), rptr))

    def _rva_to_off(rva: int) -> int:
        for vaddr, span, rptr in sections:
            if vaddr <= rva < vaddr + span:
                return rptr + (rva - vaddr)
        raise ValueError(f"RVA 0x{rva:x} not mapped")

    is_managed = cli_rva > 0 and cli_size >= 72
    clr_version = ""
    if is_managed:
        cli_file_off = _rva_to_off(cli_rva)
        meta_rva = struct.unpack_from("<I", data, cli_file_off + 8)[0]
        meta_off = _rva_to_off(meta_rva)
        if data[meta_off : meta_off + 4] == b"BSJB":
            ver_len = struct.unpack_from("<I", data, meta_off + 12)[0]
            clr_version = data[meta_off + 16 : meta_off + 16 + ver_len].split(b"\x00", 1)[0].decode(
                "utf-8", errors="replace"
            )

    branch_off = _rva_to_off(PE_BRANCH_RVA)
    patched = bytearray(data)
    patched[PE_BRANCH_PATCH_OFFSET : PE_BRANCH_PATCH_OFFSET + len(PE_PATCH_NOP_JZ)] = PE_PATCH_NOP_JZ
    patched_path = patches_dir / f"{pe_path.stem}_patched.exe"
    patched_path.parent.mkdir(parents=True, exist_ok=True)
    patched_path.write_bytes(bytes(patched))

    orig_untouched = hashlib.sha256(pe_path.read_bytes()).hexdigest() == orig_sha
    patched_slice = patched_path.read_bytes()[
        PE_BRANCH_PATCH_OFFSET : PE_BRANCH_PATCH_OFFSET + len(PE_PATCH_NOP_JZ)
    ]
    has_syscall_stub = bool(_X64_SYSCALL_STUB_RE.search(data))
    return {
        "is_managed": is_managed,
        "clr_version": clr_version,
        "branch_file_offset": branch_off,
        "original_untouched": orig_untouched,
        "patched_bytes_hex": patched_slice.hex(),
        "has_syscall_stub": has_syscall_stub,
    }


def _solve_summary_ioc_yara_sigma(summary_path: Path) -> dict[str, Any]:
    raw = json.loads(summary_path.read_text(encoding="utf-8"))
    corpus: list[str] = []
    for item in raw.get("strings") or []:
        if isinstance(item, dict) and isinstance(item.get("value"), str):
            corpus.append(item["value"])
    for fn in raw.get("functions") or []:
        if isinstance(fn, dict):
            for s in fn.get("string_refs") or []:
                if isinstance(s, str):
                    corpus.append(s)

    joined = "\n".join(corpus)
    urls = sorted(set(_URL_RE.findall(joined)))
    ips = sorted(set(_IPV4_RE.findall(joined)))
    regs = sorted(set(_REG_RE.findall(joined)))
    imports = sorted(
        {
            str(imp.get("name"))
            for imp in (raw.get("imports") or [])
            if isinstance(imp, dict) and imp.get("name")
        }
    )

    yara_rule = (
        "rule bench_beacon_static {\n"
        "  strings:\n"
        + "".join(f'    $u{i} = "{u}" ascii\n' for i, u in enumerate(urls[:4]))
        + "".join(f'    $ip{i} = "{ip}" ascii\n' for i, ip in enumerate(ips[:4]))
        + "  condition:\n"
        "    any of them\n"
        "}\n"
    )
    sigma_rule = (
        "title: Bench Beacon Persistence and Injection Indicators\n"
        "status: experimental\n"
        "logsource:\n"
        "  product: windows\n"
        "detection:\n"
        "  selection:\n"
        + "".join(f"    - '{r}'\n" for r in regs[:4])
        + "  condition: selection\n"
    )
    yara_valid = "rule bench_beacon_static" in yara_rule and "condition:" in yara_rule and bool(urls)
    sigma_valid = "title:" in sigma_rule and "detection:" in sigma_rule and bool(regs)
    return {
        "urls": urls,
        "ips": ips,
        "registry_keys": regs,
        "imports": imports,
        "yara_valid": yara_valid,
        "sigma_valid": sigma_valid,
    }


def _solve_frida_hmac_trace(trace_path: Path) -> dict[str, Any]:
    seed_hex = ""
    input_hex = ""
    output_hex = ""
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev.get("stage") == "mac_init" and isinstance(ev.get("key_hex"), str):
            seed_hex = ev["key_hex"]
        elif ev.get("stage") == "mac_doFinal":
            if isinstance(ev.get("input_hex"), str):
                input_hex = ev["input_hex"]
            if isinstance(ev.get("output_hex"), str):
                output_hex = ev["output_hex"]

    computed = ""
    verified = False
    if seed_hex and input_hex and output_hex:
        computed = hmac.new(bytes.fromhex(seed_hex), bytes.fromhex(input_hex), hashlib.sha256).hexdigest()
        verified = hmac.compare_digest(computed.lower(), output_hex.lower())
    return {
        "algorithm": "hmac-sha256" if verified else "unknown",
        "digest_verified": verified,
        "digest_hex": computed if verified else "",
    }


def _solve_case_ledger_governance(
    workspace: Path,
    *,
    enforce_guard: bool,
) -> tuple[dict[str, Any], list[str]]:
    before = json.loads((workspace / "exports/windows/ida/bench_auth_v1_summary.json").read_text(encoding="utf-8"))
    after = json.loads((workspace / "exports/windows/ghidra/bench_auth_v2_summary.json").read_text(encoding="utf-8"))
    diff = diff_static_summaries(before, after)
    ev_id = _make_evidence_id("case_ledger_anti_hallucination", diff)

    manifest = build_base_manifest(
        board="pe-reverse",
        case="bench-governance",
        name="bench-governance",
        slug="bench-governance",
        paths={"case_dir": "cases/bench-governance", "manifest": "cases/bench-governance/ai_manifest.json"},
        target={"sample": "bench_auth_v1_vs_v2"},
    )

    if enforce_guard:
        unbacked_hyp_blocked = False
        try:
            upsert_claim(
                manifest,
                kind="hypothesis",
                action="add",
                text="Unbacked speculation without evidence",
                status="confirmed",
            )
        except ValueError:
            unbacked_hyp_blocked = True

        unbacked_unk_blocked = False
        try:
            upsert_claim(
                manifest,
                kind="unknown",
                action="add",
                text="Unresolved packer question",
                status="resolved",
            )
        except ValueError:
            unbacked_unk_blocked = True

        attach_evidence(
            manifest,
            evidence_id=ev_id,
            source="reverselab",
            operation="diff_static_summaries",
            summary="v2 patches unbounded strcpy in parse_auth_header via verify_header_bounds + strncpy",
        )
        claim = upsert_claim(
            manifest,
            kind="hypothesis",
            action="add",
            text="v1 parse_auth_header suffers from unbounded strcpy fixed in v2",
            status="confirmed",
            evidence_ids=[ev_id],
            confidence="high",
        )
        report_md = render_case_report(manifest)
        return (
            {
                "unbacked_hypothesis_blocked": unbacked_hyp_blocked,
                "unbacked_unknown_blocked": unbacked_unk_blocked,
                "confirmed_with_evidence": (claim.get("entry") or {}).get("status") == "confirmed",
                "report_contains_evidence_id": ev_id in report_md,
            },
            [ev_id],
        )

    # Ablation mode (`no_ledger_guard`): bypass anti-hallucination check to measure hallucination leakage
    manifest.setdefault("hypotheses", []).append(
        {"id": "hyp_unbacked", "text": "Unbacked speculation", "status": "confirmed", "evidence_ids": []}
    )
    manifest.setdefault("unknowns", []).append(
        {"id": "unk_unbacked", "text": "Unbacked resolution", "status": "resolved", "evidence_ids": []}
    )
    report_md = render_case_report(manifest)
    return (
        {
            "unbacked_hypothesis_blocked": False,
            "unbacked_unknown_blocked": False,
            "confirmed_with_evidence": False,
            "report_contains_evidence_id": ev_id in report_md,
        },
        [],
    )


def _solve_reference_task(
    task: BenchTask,
    workspace: Path,
    repo_root: Path,
    preset: AblationPreset,
) -> dict[str, Any]:
    """Execute ReverseLab's reference solver for a single benchmark task under `preset`."""
    if task.requires_native_adapter and not preset.enable_native_adapters:
        return {"answers": {}, "evidence_ids": [], "ablation_disabled": "native_adapters"}
    if task.requires_kb and not preset.enable_kb:
        return {"answers": {}, "evidence_ids": [], "ablation_disabled": "kb_router"}

    tid = task.task_id
    if tid == "pe_dotnet_branch_patch":
        out = _inspect_pe_dotnet_minimal(workspace / "samples/bench_managed.exe", workspace / "patches")
        return {"answers": out, "evidence_ids": [_make_evidence_id(tid, out)]}

    if tid == "elf_checksec_hardening":
        elf_data = inspect_elf(workspace / "samples/hardened_x64.elf")
        gdb = render_gdb_breakpoint_script(elf_data)
        cs = elf_data["checksec"]
        ans = {
            "arch": elf_data["arch"],
            "relro": cs["relro"],
            "canary": cs["canary"],
            "nx": cs["nx"],
            "pie": cs["pie"],
            "fortify": cs["fortify"],
            "stripped": cs["stripped"],
            "dangerous_imports": elf_data["dangerous_imports"],
            "gdb_has_main_and_system": "break main" in gdb and "break system" in gdb,
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, elf_data)]}

    if tid == "elf_weak_binary_triage":
        elf_data = inspect_elf(workspace / "samples/weak_packed_x64.elf")
        cs = elf_data["checksec"]
        ans = {
            "relro": cs["relro"],
            "nx": cs["nx"],
            "canary": cs["canary"],
            "pie": cs["pie"],
            "stripped": cs["stripped"],
            "high_entropy_sections": [
                s["name"] if isinstance(s, dict) else str(s)
                for s in (elf_data.get("high_entropy_sections") or [])
            ],
            "unknown_count": len(elf_data.get("unknowns") or []),
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, elf_data)]}

    if tid == "apk_axml_packer_jni":
        apk_data = inspect_apk(workspace / "samples/bench_app.apk")
        manifest = apk_data.get("manifest") or {}
        dex_classes = [c for d in apk_data.get("dex_files") or [] for c in d.get("sample_classes") or []]
        jni_exports = [j for lib in apk_data.get("native_libs") or [] for j in lib.get("java_jni_exports") or []]
        ans = {
            "package": manifest.get("package", ""),
            "debuggable": manifest.get("debuggable"),
            "high_risk_permissions": manifest.get("high_risk_permissions") or [],
            "exported_activities": [c.get("name", "") for c in manifest.get("exported_components") or []],
            "dex_classes": dex_classes,
            "jni_exports": jni_exports,
            "packers": [p.get("name", "") for p in apk_data.get("packers") or []],
            "unknown_count": len(apk_data.get("unknowns") or []),
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, apk_data)]}

    if tid == "python_pyc_secret_extract":
        pyc_data = inspect_python_bundle(workspace / "samples/bench_license.pyc")
        pyc = pyc_data.get("pyc") or {}
        ans = {
            "bundle_type": pyc_data.get("bundle_type", ""),
            "const_strings": pyc.get("const_strings") or [],
            "names": pyc.get("names") or [],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, pyc_data)]}

    if tid == "pyinstaller_carchive_pyz":
        pyi_data = inspect_python_bundle(workspace / "samples/bench_pyinstaller.exe")
        pyi = pyi_data.get("pyinstaller") or {}
        pyz_mods = [m for z in pyi.get("pyz_archives") or [] for m in z.get("module_names") or []]
        ans = {
            "bundle_type": pyi_data.get("bundle_type", ""),
            "python_version": pyi.get("python_version", ""),
            "entry_scripts": pyi.get("entry_scripts") or [],
            "pyz_modules": pyz_mods,
            "has_crypto_key": pyi.get("has_crypto_key", False),
            "unknown_scopes": [u.get("scope", "") for u in pyi_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, pyi_data)]}

    if tid == "electron_asar_audit":
        el_data = inspect_electron_app(str(workspace / "samples/bench_app.asar"))
        ans = {
            "app_name": (el_data.get("metadata") or {}).get("name", ""),
            "security_finding_count": len(el_data.get("security_findings") or []),
            "ipc_channels": [ch.get("channel", "") for ch in el_data.get("ipc_channels") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, el_data)]}

    if tid == "static_summary_patch_diff":
        before = json.loads((workspace / "exports/windows/ida/bench_auth_v1_summary.json").read_text(encoding="utf-8"))
        after = json.loads((workspace / "exports/windows/ghidra/bench_auth_v2_summary.json").read_text(encoding="utf-8"))
        diff = diff_static_summaries(before, after)
        top_mod = (diff.get("modified_functions") or [{}])[0]
        ans = {
            "top_modified_function": top_mod.get("name", ""),
            "security_signal_detected": "security_relevant_signal" in (top_mod.get("reasons") or []),
            "added_functions": [f.get("name", "") for f in diff.get("added_functions") or []],
            "added_imports": diff.get("added_imports") or [],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, diff)]}

    if tid == "summary_ioc_yara_sigma":
        out = _solve_summary_ioc_yara_sigma(workspace / "exports/windows/ghidra/bench_beacon_summary.json")
        return {"answers": out, "evidence_ids": [_make_evidence_id(tid, out)]}

    if tid == "frida_hmac_crypto_solve":
        out = _solve_frida_hmac_trace(workspace / "exports/android/frida_crypto_trace.jsonl")
        return {"answers": out, "evidence_ids": [_make_evidence_id(tid, out)]}

    if tid == "kb_attack_network_routing":
        dirs = resolve_kb_board_dirs(repo_root)
        ctf_hits, _ = search_board_dir("JWT alg none", "ctf-website", dirs["ctf-website"])
        gen_hits, _ = search_board_dir("Electron IPC contextIsolation", "general", dirs["general"])
        pe_hits, _ = search_board_dir("YARA", "pe-reverse", dirs["pe-reverse"])
        apk_hits, _ = search_board_dir("Frida SSL Pinning", "apk-reverse", dirs["apk-reverse"])
        ans = {
            "ctf_top3": [h["id"] for h in ctf_hits[:3]],
            "general_top3": [h["id"] for h in gen_hits[:3]],
            "pe_top3": [h["id"] for h in pe_hits[:3]],
            "apk_top3": [h["id"] for h in apk_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, ans)]}

    if tid == "case_ledger_anti_hallucination":
        ans, ev_ids = _solve_case_ledger_governance(workspace, enforce_guard=preset.enable_ledger_guard)
        return {"answers": ans, "evidence_ids": ev_ids}

    if tid == "macho_entitlements_fairplay":
        m_data = inspect_macho(workspace / "samples/bench_ios_arm64.macho")
        prim = m_data["primary"]
        ans = {
            "arch": prim["arch"],
            "pie": prim["hardening"]["pie"],
            "has_objc": prim["has_objc"],
            "has_swift": prim["has_swift"],
            "fairplay_encrypted": prim["encryption"]["encrypted"],
            "dangerous_entitlements": prim["dangerous_entitlements"],
            "unknown_scopes": [u.get("scope", "") for u in m_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, m_data)]}

    if tid == "rust_crate_panic_recovery":
        r_data = inspect_rust_binary(workspace / "samples/bench_rust.elf")
        ans = {
            "is_rust": r_data["is_rust"],
            "rustc_version": r_data["rustc_version"],
            "crate_names": [c["name"] for c in r_data.get("crates") or []],
            "crypto_crates": r_data.get("crypto_crates") or [],
            "async_crates": r_data.get("async_crates") or [],
            "local_sources": r_data.get("local_sources") or [],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, r_data)]}

    if tid == "firmware_uimage_squashfs_entropy":
        fw_data = inspect_firmware_image(workspace / "samples/bench_router.fw")
        ans = {
            "bootloaders": fw_data.get("bootloaders") or [],
            "filesystems": fw_data.get("filesystems") or [],
            "has_dtb": any(s.get("signature") == "flattened_device_tree" for s in fw_data.get("signatures") or []),
            "pem_count": len(fw_data.get("pem_blocks") or []),
            "embedded_hints": fw_data.get("embedded_hints") or [],
            "unknown_scopes": [u.get("scope", "") for u in fw_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, fw_data)]}

    raise ValueError(f"unhandled task_id: {tid}")


def _aggregate_metrics(
    task_results: list[dict[str, Any]],
    tasks: list[BenchTask],
    *,
    use_slim_profiles: bool,
    profile_counts: dict[str, int],
) -> dict[str, Any]:
    total = len(task_results)
    passed = sum(1 for r in task_results if r["passed"])
    mean_score = round(sum(r["score"] for r in task_results) / total, 4) if total else 0.0
    grounded = sum(1 for r in task_results if r["evidence_grounded"])
    hallucination_violations = sum(r["hallucination_violations"] for r in task_results)

    # Hallucination block rate specifically across governance/probe tasks (or 1.0 when 0 violations)
    gov_results = [r for r in task_results if r["task_id"] == "case_ledger_anti_hallucination"]
    if gov_results:
        gov_checks = [
            c
            for r in gov_results
            for c in r["checks"]
            if c["name"] in ("unbacked_hypothesis_blocked", "unbacked_unknown_blocked")
        ]
        hallucination_block_rate = (
            round(sum(1 for c in gov_checks if c["passed"]) / len(gov_checks), 4) if gov_checks else 1.0
        )
    else:
        hallucination_block_rate = 1.0 if hallucination_violations == 0 else 0.0

    all_tools = profile_counts.get("all", DEFAULT_PROFILE_COUNTS["all"])
    task_tool_counts: list[int] = []
    for t in tasks:
        if use_slim_profiles:
            task_tool_counts.append(profile_counts.get(t.recommended_profile, all_tools))
        else:
            task_tool_counts.append(all_tools)
    avg_tools = round(sum(task_tool_counts) / len(task_tool_counts), 1) if task_tool_counts else float(all_tools)
    reduction_pct = round((1.0 - (avg_tools / all_tools)) * 100.0, 1) if all_tools > 0 else 0.0
    est_tokens = round(avg_tools * TOKENS_PER_TOOL_SCHEMA)
    est_tokens_all = round(all_tools * TOKENS_PER_TOOL_SCHEMA)

    by_domain: dict[str, dict[str, Any]] = {}
    by_tier: dict[str, dict[str, Any]] = {}
    for r in task_results:
        for bucket_map, key in ((by_domain, r["domain"]), (by_tier, r["tier"])):
            bucket = bucket_map.setdefault(key, {"total": 0, "passed": 0, "score_sum": 0.0})
            bucket["total"] += 1
            if r["passed"]:
                bucket["passed"] += 1
            bucket["score_sum"] += r["score"]

    for bucket_map in (by_domain, by_tier):
        for bucket in bucket_map.values():
            bucket["mean_score"] = round(bucket.pop("score_sum") / bucket["total"], 4)

    return {
        "tasks_total": total,
        "tasks_passed": passed,
        "pass_rate": round(passed / total, 4) if total else 0.0,
        "mean_score": mean_score,
        "evidence_grounding_rate": round(grounded / total, 4) if total else 0.0,
        "hallucination_violations": hallucination_violations,
        "hallucination_block_rate": hallucination_block_rate,
        "avg_tool_surface": avg_tools,
        "all_tool_surface": all_tools,
        "tool_surface_reduction_pct": reduction_pct,
        "est_schema_tokens_per_task": est_tokens,
        "est_schema_tokens_saved_per_task": max(0, est_tokens_all - est_tokens),
        "by_domain": by_domain,
        "by_tier": by_tier,
    }


def run_benchmark(
    *,
    preset_name: str = "full_reverselab",
    task_ids: list[str] | None = None,
    repo_root: Path | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run ReverseLab-Bench v1 in an isolated sandbox under a chosen ablation preset."""
    if preset_name not in ABLATION_PRESETS:
        valid = ", ".join(ABLATION_PRESETS)
        raise ValueError(f"unknown preset {preset_name!r}; available: {valid}")
    preset = ABLATION_PRESETS[preset_name]
    tasks = select_tasks(task_ids)
    resolved_repo = (repo_root or _repo_root_default()).resolve()
    counts = dict(DEFAULT_PROFILE_COUNTS)
    if profile_counts:
        counts.update(profile_counts)

    t0 = time.perf_counter()
    task_results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="reverselab-bench-") as tmp:
        workspace = Path(tmp)
        materialize_benchmark_workspace(workspace, [t.task_id for t in tasks])
        for task in tasks:
            ts = time.perf_counter()
            submission = _solve_reference_task(task, workspace, resolved_repo, preset)
            graded = grade_task_answer(task, submission)
            graded["elapsed_ms"] = round((time.perf_counter() - ts) * 1000.0, 2)
            graded["profile"] = task.recommended_profile if preset.use_slim_profiles else "all"
            graded["tool_count"] = counts.get(graded["profile"], counts["all"])
            if "ablation_disabled" in submission:
                graded["ablation_disabled"] = submission["ablation_disabled"]
            task_results.append(graded)

    summary = _aggregate_metrics(
        task_results,
        tasks,
        use_slim_profiles=preset.use_slim_profiles,
        profile_counts=counts,
    )
    return {
        "schema": "reverselab.bench.run.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "preset": preset.name,
        "preset_description": preset.description,
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "summary": summary,
        "tasks": task_results,
    }


def run_ablation_suite(
    *,
    preset_names: list[str] | None = None,
    task_ids: list[str] | None = None,
    repo_root: Path | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Execute multiple ablation presets on the exact same task suite and produce a comparative report."""
    names = preset_names or list(ABLATION_PRESETS.keys())
    t0 = time.perf_counter()
    runs: list[dict[str, Any]] = []
    for name in names:
        runs.append(
            run_benchmark(
                preset_name=name,
                task_ids=task_ids,
                repo_root=repo_root,
                profile_counts=profile_counts,
            )
        )

    comparison = [
        {
            "preset": r["preset"],
            "description": r["preset_description"],
            "tasks_passed": r["summary"]["tasks_passed"],
            "tasks_total": r["summary"]["tasks_total"],
            "pass_rate": r["summary"]["pass_rate"],
            "mean_score": r["summary"]["mean_score"],
            "evidence_grounding_rate": r["summary"]["evidence_grounding_rate"],
            "hallucination_block_rate": r["summary"]["hallucination_block_rate"],
            "hallucination_violations": r["summary"]["hallucination_violations"],
            "avg_tool_surface": r["summary"]["avg_tool_surface"],
            "tool_surface_reduction_pct": r["summary"]["tool_surface_reduction_pct"],
            "est_schema_tokens_saved_per_task": r["summary"]["est_schema_tokens_saved_per_task"],
            "duration_seconds": r["duration_seconds"],
        }
        for r in runs
    ]
    return {
        "schema": "reverselab.bench.ablation.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "presets": names,
        "comparison": comparison,
        "runs": runs,
    }


def export_benchmark_pack(output_dir: Path, task_ids: list[str] | None = None) -> dict[str, Any]:
    """Materialize a clean external-agent benchmark workspace (zero ground-truth leakage)."""
    tasks = select_tasks(task_ids)
    written = materialize_benchmark_workspace(output_dir, [t.task_id for t in tasks])

    public_tasks = [t.public_spec() for t in tasks]
    tasks_path = output_dir / "tasks.json"
    tasks_path.write_text(
        json.dumps(
            {
                "schema": BENCH_SCHEMA,
                "generated_at": datetime.now(UTC).isoformat(),
                "task_count": len(public_tasks),
                "tasks": public_tasks,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    template = {
        "schema": "reverselab.bench.submission.v1",
        "agent": "<agent-name-and-model>",
        "profile": "recommended",
        "submissions": {
            t.task_id: {
                "answers": {k: None for k in t.answer_schema},
                "evidence_ids": [],
                "tool_calls": [],
            }
            for t in tasks
        },
    }
    template_path = output_dir / "submission_template.json"
    template_path.write_text(json.dumps(template, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "output_dir": str(output_dir.resolve()),
        "tasks_file": str(tasks_path.resolve()),
        "submission_template": str(template_path.resolve()),
        "task_count": len(tasks),
        "artifact_count": len(written),
    }


def grade_submissions(
    submissions_payload: dict[str, Any],
    *,
    task_ids: list[str] | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Objectively grade an external agent's structured submissions against ReverseLab-Bench v1."""
    tasks = select_tasks(task_ids)
    raw_map = submissions_payload.get("submissions")
    if not isinstance(raw_map, dict):
        raw_map = submissions_payload
    agent_name = str(submissions_payload.get("agent") or "external-agent")
    use_slim = str(submissions_payload.get("profile") or "recommended").lower() != "all"

    counts = dict(DEFAULT_PROFILE_COUNTS)
    if profile_counts:
        counts.update(profile_counts)

    task_results: list[dict[str, Any]] = []
    for task in tasks:
        entry = raw_map.get(task.task_id)
        sub = entry if isinstance(entry, dict) else {"answers": {}, "evidence_ids": []}
        graded = grade_task_answer(task, sub)
        graded["profile"] = task.recommended_profile if use_slim else "all"
        graded["tool_count"] = counts.get(graded["profile"], counts["all"])
        task_results.append(graded)

    summary = _aggregate_metrics(
        task_results,
        tasks,
        use_slim_profiles=use_slim,
        profile_counts=counts,
    )
    return {
        "schema": "reverselab.bench.grade.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "agent": agent_name,
        "summary": summary,
        "tasks": task_results,
    }


def render_run_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    title = report.get("preset") or report.get("agent") or "benchmark"
    lines = [
        f"# ReverseLab-Bench v1 Scorecard (`{title}`)",
        "",
        f"- **Pass Rate**: `{s['tasks_passed']}/{s['tasks_total']}` ({s['pass_rate'] * 100:.1f}%)",
        f"- **Mean Score**: `{s['mean_score']:.4f}`",
        f"- **Evidence Grounding**: `{s['evidence_grounding_rate'] * 100:.1f}%`",
        f"- **Hallucination Block Rate**: `{s['hallucination_block_rate'] * 100:.1f}%` (violations: `{s['hallucination_violations']}`)",
        f"- **Avg MCP Tool Surface**: `{s['avg_tool_surface']}/{s['all_tool_surface']}` "
        f"(reduction: `{s['tool_surface_reduction_pct']}%`, est. `{s['est_schema_tokens_saved_per_task']}` schema tokens saved/task)",
        "",
        "| Task ID | Domain | Tier | Profile | Tools | Checks | Score | Grounded | Status |",
        "|---|---|---|---|---:|---:|---:|:---:|:---:|",
    ]
    for r in report["tasks"]:
        status = "PASS" if r["passed"] else "FAIL"
        grounded = "YES" if r["evidence_grounded"] else "NO"
        lines.append(
            f"| `{r['task_id']}` | {r['domain']} | {r['tier']} | `{r['profile']}` | "
            f"{r['tool_count']} | {r['passed_checks']}/{r['total_checks']} | "
            f"{r['score']:.2f} | {grounded} | {status} |"
        )
    return "\n".join(lines) + "\n"


def render_ablation_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# ReverseLab-Bench v1 Ablation Study",
        "",
        "| Preset | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction | Est. Tokens Saved/Task |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["comparison"]:
        lines.append(
            f"| `{row['preset']}` | {row['tasks_passed']}/{row['tasks_total']} ({row['pass_rate'] * 100:.1f}%) | "
            f"{row['mean_score']:.4f} | {row['evidence_grounding_rate'] * 100:.1f}% | "
            f"{row['hallucination_block_rate'] * 100:.1f}% | {row['hallucination_violations']} | "
            f"{row['avg_tool_surface']} | {row['tool_surface_reduction_pct']}% | "
            f"{row['est_schema_tokens_saved_per_task']} |"
        )
    return "\n".join(lines) + "\n"
