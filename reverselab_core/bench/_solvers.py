"""Reference solvers for ReverseLab-Bench v1 tasks."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

from ..adapters import (
    inspect_apk,
    inspect_delivery_artifact,
    inspect_electron_app,
    inspect_elf,
    inspect_firmware_image,
    inspect_il2cpp_metadata,
    inspect_java_archive,
    inspect_macho,
    inspect_minidump,
    inspect_pcap,
    inspect_pe,
    inspect_python_bundle,
    inspect_rust_binary,
    inspect_script_artifact,
    inspect_shellcode,
    inspect_wasm,
    inspect_windows_dfir,
    render_gdb_breakpoint_script,
    rva_to_offset,
)
from ..batch_scan import scan_directory
from ..binary_diff import diff_binary_artifacts
from ..boards import resolve_kb_board_dirs
from ..carve import carve_payloads_file
from ..case_ledger import attach_evidence, render_case_report, render_case_report_html, upsert_claim
from ..crypto_solve import render_crypto_replay_script, solve_crypto_trace_file
from ..ioc import extract_iocs_from_artifact, render_sigma_stub, render_yara_stub
from ..kb_search import search_board_dir
from ..manifest import build_base_manifest
from ..standards_export import export_sarif_log, export_stix_bundle
from ..strings_extract import extract_obfuscated_strings
from ..summary_diff import diff_static_summaries
from ..yara_eval import evaluate_yara_bytes
from ._models import AblationPreset
from .fixtures import PE_BRANCH_PATCH_OFFSET, PE_BRANCH_RVA, PE_PATCH_NOP_JZ
from .tasks import BenchTask

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"']+")


def _repo_root_default() -> Path:
    return Path(__file__).resolve().parents[2]


def _make_evidence_id(task_id: str, payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return f"ev_bench_{task_id}_{hashlib.sha256(raw).hexdigest()[:12]}"


def _inspect_pe_dotnet_minimal(pe_path: Path, patches_dir: Path) -> dict[str, Any]:
    """Delegate PE32+ CLR/syscall inspection and RVA mapping to `reverselab_core.adapters.pe`."""
    data = pe_path.read_bytes()
    orig_sha = hashlib.sha256(data).hexdigest()
    pe_data = inspect_pe(pe_path)
    if not pe_data.get("is_pe"):
        raise ValueError("not a PE file")
    branch_off = int(rva_to_offset(pe_path, PE_BRANCH_RVA)["file_offset"])

    patched = bytearray(data)
    patched[PE_BRANCH_PATCH_OFFSET : PE_BRANCH_PATCH_OFFSET + len(PE_PATCH_NOP_JZ)] = PE_PATCH_NOP_JZ
    patched_path = patches_dir / f"{pe_path.stem}_patched.exe"
    patched_path.parent.mkdir(parents=True, exist_ok=True)
    patched_path.write_bytes(bytes(patched))

    orig_untouched = hashlib.sha256(pe_path.read_bytes()).hexdigest() == orig_sha
    patched_slice = patched_path.read_bytes()[
        PE_BRANCH_PATCH_OFFSET : PE_BRANCH_PATCH_OFFSET + len(PE_PATCH_NOP_JZ)
    ]
    return {
        "is_managed": bool(pe_data.get("is_managed")),
        "clr_version": str(pe_data.get("clr_version") or ""),
        "branch_file_offset": branch_off,
        "original_untouched": orig_untouched,
        "patched_bytes_hex": patched_slice.hex(),
        "has_syscall_stub": bool(pe_data.get("has_syscall_stub")),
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

    if tid == "pe_rich_iat_tls_overlay":
        pe_data = inspect_pe(workspace / "samples/bench_packed.dll")
        ans = {
            "is_dll": bool(pe_data.get("is_dll")),
            "rich_present": bool((pe_data.get("rich_header") or {}).get("present")),
            "imphash": str(pe_data.get("imphash") or ""),
            "exports": [str(e.get("name") or "") for e in pe_data.get("exports") or []],
            "tls_callbacks": [str(c) for c in pe_data.get("tls_callbacks") or []],
            "pdb_path": str(pe_data.get("pdb_path") or ""),
            "authenticode_present": bool((pe_data.get("authenticode") or {}).get("present")),
            "overlay_present": bool((pe_data.get("overlay") or {}).get("present")),
            "high_entropy_sections": [str(s) for s in pe_data.get("high_entropy_sections") or []],
            "unknown_scopes": [u.get("scope", "") for u in pe_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, pe_data)]}

    if tid == "wasm_sections_imports_exports":
        w_data = inspect_wasm(workspace / "samples/bench_module.wasm")
        ans = {
            "is_wasm": bool(w_data.get("is_wasm")),
            "version": int(w_data.get("version") or 0),
            "import_count": int(w_data.get("import_count") or 0),
            "interesting_exports": [str(e) for e in w_data.get("interesting_exports") or []],
            "runtime_hints": [str(h) for h in w_data.get("runtime_hints") or []],
            "has_debug_info": bool(w_data.get("has_debug_info")),
            "high_entropy_sections": [str(s) for s in w_data.get("high_entropy_sections") or []],
            "unknown_scopes": [u.get("scope", "") for u in w_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, w_data)]}

    if tid == "pcapng_http_dns_tls_sni":
        p_data = inspect_pcap(workspace / "samples/bench_capture.pcapng")
        ans = {
            "format": str(p_data.get("format") or ""),
            "packet_count": int(p_data.get("packet_count") or 0),
            "http_uris": [str(r.get("http.request.uri") or "") for r in p_data.get("http_requests") or []],
            "http_codes": [str(r.get("http.response.code") or "") for r in p_data.get("http_responses") or []],
            "dns_queries": [str(q) for q in p_data.get("dns_queries") or []],
            "tls_sni": [str(h) for h in p_data.get("tls_sni") or []],
            "has_auth_indicator": any("Authorization" in str(i) for i in p_data.get("suspicious_indicators") or []),
            "unknown_scopes": [u.get("scope", "") for u in p_data.get("unknowns") or []],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, p_data)]}

    if tid == "xapk_flutter_split_bundle":
        apk_data = inspect_apk(workspace / "samples/bench_flutter_split.xapk")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("Flutter Dart blutter libapp.so", "apk-reverse", dirs["apk-reverse"])
        ans = {
            "format": str(apk_data.get("format") or ""),
            "package": str((apk_data.get("manifest") or {}).get("package") or ""),
            "split_count": len(apk_data.get("split_apks") or []),
            "abis": [str(a) for a in apk_data.get("abis") or []],
            "frameworks": [str(fw.get("name") or "") for fw in apk_data.get("frameworks") or [] if isinstance(fw, dict)],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"apk": apk_data, "kb": ans["kb_top3"]})]}

    if tid == "sectionless_elf_pt_dynamic":
        e_data = inspect_elf(workspace / "samples/bench_sectionless_x64.elf")
        cs = e_data.get("checksec") or {}
        ans = {
            "section_count": len(e_data.get("sections") or []),
            "stripped": bool(cs.get("stripped")),
            "relro": str(cs.get("relro") or ""),
            "pie": bool(cs.get("pie")),
            "needed_libs": [str(lib) for lib in e_data.get("needed_libs") or []],
            "runpath": str(cs.get("runpath") or ""),
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, e_data)]}

    if tid == "java_jar_spring_bytecode_audit":
        j_data = inspect_java_archive(workspace / "samples/bench_spring_service.jar")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("Java JAR bytecode Spring Boot", "general", dirs["general"])
        ans = {
            "format": str(j_data.get("format") or ""),
            "start_class": str(j_data.get("start_class") or ""),
            "spring_boot_version": str(j_data.get("spring_boot_version") or ""),
            "is_java_agent": bool(j_data.get("is_java_agent")),
            "java_versions": [str(v) for v in j_data.get("java_versions") or []],
            "sink_categories": [str(c) for c in j_data.get("sink_categories") or []],
            "notable_dependencies": [
                str(d.get("name") or "") for d in j_data.get("notable_dependencies") or [] if isinstance(d, dict)
            ],
            "unknown_scopes": [str(u.get("scope") or "") for u in j_data.get("unknowns") or [] if isinstance(u, dict)],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"java": j_data, "kb": ans["kb_top3"]})]}

    if tid == "pe_delay_import_nb10_triage":
        pe_data = inspect_pe(workspace / "samples/bench_delay_nb10.exe")
        delay_map = pe_data.get("delay_imports") or {}
        delay_dlls = sorted(str(k) for k in delay_map)
        delay_apis = sorted({str(fn) for fns in delay_map.values() for fn in (fns or [])})
        susp = pe_data.get("suspicious_imports") or {}
        ans = {
            "is_pe": bool(pe_data.get("is_pe")),
            "import_count": int(pe_data.get("import_count") or 0),
            "delay_import_count": int(pe_data.get("delay_import_count") or 0),
            "delay_dlls": delay_dlls,
            "delay_apis": delay_apis,
            "suspicious_categories": sorted(str(k) for k, v in susp.items() if v),
            "pdb_path": str(pe_data.get("pdb_path") or ""),
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, pe_data)]}

    if tid == "lnk_tracker_lolbin_triage":
        d_data = inspect_delivery_artifact(workspace / "samples/bench_lure.lnk")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("LNK 快捷方式 MS-SHLLINK TrackerDataBlock LOLBin", "windows", dirs["windows"])
        tracker = d_data.get("tracker") or {}
        ans = {
            "format": str(d_data.get("format") or ""),
            "show_command": str(d_data.get("show_command") or ""),
            "lolbins": [str(x) for x in d_data.get("lolbins") or []],
            "urls": [str(u) for u in d_data.get("urls") or []],
            "tracker_machine_id": str(tracker.get("machine_id") or ""),
            "tracker_mac": str(tracker.get("mac_address") or ""),
            "risk_level": str(d_data.get("risk_level") or ""),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"lnk": d_data, "kb": ans["kb_top3"]})]}

    if tid == "ooxml_macro_template_injection_audit":
        d_data = inspect_delivery_artifact(workspace / "samples/bench_invoice.docm")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("Office OOXML OLE2 VBA 宏 模板注入", "windows", dirs["windows"])
        ans = {
            "format": str(d_data.get("format") or ""),
            "ooxml_kind": str(d_data.get("ooxml_kind") or ""),
            "has_macros": bool(d_data.get("has_macros")),
            "vba_autoexec": [str(x) for x in d_data.get("vba_autoexec") or []],
            "vba_suspicious_apis": [str(x) for x in d_data.get("vba_suspicious_apis") or []],
            "external_targets": [
                str(r.get("target") or "")
                for r in d_data.get("external_relations") or []
                if isinstance(r, dict)
            ],
            "unknown_scopes": [str(u.get("scope") or "") for u in d_data.get("unknowns") or [] if isinstance(u, dict)],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"ooxml": d_data, "kb": ans["kb_top3"]})]}

    if tid == "script_stager_multilayer_deobf":
        s_data = inspect_script_artifact(workspace / "samples/bench_stager.bat")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("PowerShell Batch HTA VBScript 脚本 去混淆 Stager AMSI", "windows", dirs["windows"])
        ans = {
            "language": str(s_data.get("language") or ""),
            "decoded_layer_count": int(s_data.get("decoded_layer_count") or 0),
            "obfuscation_techniques": [str(x) for x in s_data.get("obfuscation_techniques") or []],
            "behavior_categories": [str(x) for x in s_data.get("behavior_categories") or []],
            "urls": [str(u) for u in s_data.get("urls") or []],
            "ips": [str(ip) for ip in s_data.get("ips") or []],
            "registry_keys": [str(rk) for rk in s_data.get("registry_keys") or []],
            "lolbins": [str(lb) for lb in s_data.get("lolbins") or []],
            "unknown_scopes": [str(u.get("scope") or "") for u in s_data.get("unknowns") or [] if isinstance(u, dict)],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"script": s_data, "kb": ans["kb_top3"]})]}

    if tid == "dotnet_ecma335_pinvoke_us_audit":
        pe_data = inspect_pe(workspace / "samples/bench_dotnet_ecma335.exe")
        dn = pe_data.get("dotnet") or {}
        asm = dn.get("assembly") or {}
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(".NET C# dnSpy ilspycmd", "pe-reverse", dirs["pe-reverse"])
        ans = {
            "assembly_name": str(asm.get("name") or ""),
            "assembly_version": str(asm.get("version") or ""),
            "type_names": [
                str(td.get("full_name") or "")
                for td in dn.get("type_defs") or []
                if isinstance(td, dict)
            ],
            "pinvoke_pairs": [
                f"{pv.get('dll', '')}!{pv.get('import_name', '')}"
                for pv in dn.get("pinvoke_imports") or []
                if isinstance(pv, dict)
            ],
            "user_strings": [str(s) for s in dn.get("user_strings") or []],
            "obfuscators": [str(o) for o in dn.get("obfuscators") or []],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"pe": pe_data, "kb": ans["kb_top3"]})]}

    if tid == "campaign_multi_artifact_correlation":
        scan_res = scan_directory(
            workspace / "samples/campaign_incident",
            campaign_name="bench-campaign",
            include_entry_points=False,
        )
        shared = scan_res.get("shared_indicators") or []
        merged_ioc = scan_res["merged_ioc"]
        yara_txt = render_yara_stub(merged_ioc)
        sigma_txt = render_sigma_stub(merged_ioc)
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("campaign correlation multi-artifact batch scan IOC 关联", "pe-reverse", dirs["pe-reverse"])
        ans = {
            "artifacts_analyzed": int((scan_res.get("counts") or {}).get("artifacts_analyzed") or 0),
            "adapters_used": sorted({str(a.get("adapter") or "") for a in scan_res.get("artifacts") or []}),
            "shared_domains": [str(s["value"]) for s in shared if s.get("category") == "domains"],
            "shared_ips": [str(s["value"]) for s in shared if s.get("category") == "ipv4s"],
            "shared_lolbins": [str(s["value"]) for s in shared if s.get("category") == "lolbins"],
            "related_pair_count": len(scan_res.get("related_file_pairs") or []),
            "yara_valid": ("rule " in yara_txt and "condition:" in yara_txt and "stage2.example.invalid" in yara_txt),
            "sigma_valid": ("logsource:" in sigma_txt and "detection:" in sigma_txt and "stage2.example.invalid" in sigma_txt),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [str(scan_res["evidence_id"])]}

    if tid == "artifact_direct_ioc_and_crypto_cli":
        ioc_res = extract_iocs_from_artifact(
            workspace / "samples/bench_dotnet_ecma335.exe",
            include_entry_points=False,
        )
        yara_txt = render_yara_stub(ioc_res)
        sigma_txt = render_sigma_stub(ioc_res)
        cry_res = solve_crypto_trace_file(workspace / "exports/android/frida_crypto_trace.jsonl")
        replay_txt = render_crypto_replay_script(cry_res)
        best = cry_res.get("best_match") or {}
        ans = {
            "ioc_urls": [str(it["value"]) for it in (ioc_res.get("categories") or {}).get("urls") or []],
            "ioc_imports": [str(it["name"]) for it in ioc_res.get("top_imports") or []],
            "yara_valid": (
                "uint16(0) == 0x5A4D" in yara_txt
                and "condition:" in yara_txt
                and "license.example.invalid" in yara_txt
                and ("pe.imports(" in yara_txt or "WinHttpSendRequest" in yara_txt)
            ),
            "sigma_valid": ("logsource:" in sigma_txt and "license.example.invalid" in sigma_txt),
            "crypto_algorithm": str(best.get("algorithm") or ""),
            "crypto_digest_hex": str(best.get("output_hex") or ""),
            "replay_verified": (
                bool(best.get("verified"))
                and "def reproduce()" in replay_txt
                and str(best.get("output_hex") or "") in replay_txt
            ),
        }
        return {"answers": ans, "evidence_ids": [str(ioc_res["evidence_id"]), str(cry_res["evidence_id"])]}

    if tid == "pe_resources_authenticode_masquerade":
        pe_data = inspect_pe(workspace / "samples/bench_svchost_lookalike.exe")
        rsrc = pe_data.get("resources") or {}
        vinfo = rsrc.get("version_info") or {}
        mft = rsrc.get("manifest") or {}
        auth = pe_data.get("authenticode") or {}
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(
            "PE resources RT_VERSION Authenticode PKCS#7 padding bloat masquerade",
            "pe-reverse",
            dirs["pe-reverse"],
        )
        ans = {
            "original_filename": str(vinfo.get("OriginalFilename") or ""),
            "masquerade_suspected": bool(rsrc.get("masquerade_suspected")),
            "execution_level": str(mft.get("execution_level") or ""),
            "auto_elevate": bool(mft.get("auto_elevate")),
            "suspicious_resource_count": len(rsrc.get("suspicious_resources") or []),
            "signer_cn": str(auth.get("signer_cn") or ""),
            "digest_algorithms": [str(a) for a in auth.get("digest_algorithms") or []],
            "trailing_padding_bytes": int(auth.get("trailing_padding_bytes") or 0),
            "auth_anomalies": [str(a) for a in auth.get("anomalies") or []],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, {"pe": pe_data, "kb": ans["kb_top3"]})]}

    if tid == "minidump_rwx_and_xor_zlib_carving":
        dmp_path = workspace / "samples/bench_crash.dmp"
        md_data = inspect_minidump(dmp_path)
        carve_res = carve_payloads_file(dmp_path, decode_xor=True, decompress_zlib=True)
        sys_info = md_data.get("system_info") or {}
        misc = md_data.get("misc_info") or {}
        exc = md_data.get("exception") or {}
        cands = carve_res.get("candidates") or []
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("Minidump MDMP RWX memory carving XOR zlib", "pe-reverse", dirs["pe-reverse"])
        ans = {
            "arch": str(sys_info.get("arch") or ""),
            "pid": int(misc.get("pid") or 0),
            "exception_code_name": str(exc.get("code_name") or ""),
            "suspicious_modules": [str(m.get("name") or "") for m in md_data.get("suspicious_modules") or []],
            "rwx_region_count": len(md_data.get("rwx_regions") or []),
            "unbacked_exec_count": len(md_data.get("unbacked_exec_regions") or []),
            "carved_kinds": sorted({str(c.get("kind") or "") for c in cands if c.get("kind")}),
            "carved_encodings": sorted({str(c.get("encoding") or "") for c in cands if c.get("encoding")}),
            "xor_keys": sorted({str(c.get("xor_key") or "") for c in cands if c.get("xor_key")}),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, md_data), str(carve_res["evidence_id"])]}

    if tid == "obfuscated_strings_stack_xor_config":
        str_res = extract_obfuscated_strings(workspace / "samples/bench_obf_implant.exe")
        stack_vals = [str(it.get("value") or "") for it in str_res.get("stack_strings") or []]
        obf_items = str_res.get("obfuscated_strings") or []
        enc_items = str_res.get("encoded_strings") or []
        methods = sorted(
            {
                *(str(it.get("method") or "") for it in (str_res.get("stack_strings") or []) if isinstance(it, dict)),
                *(str(it.get("method") or "") for it in obf_items if isinstance(it, dict)),
                *(str(it.get("method") or "") for it in enc_items if isinstance(it, dict)),
            }
            - {""}
        )
        roll_item = next((it for it in obf_items if it.get("method") == "xor_rolling"), {})
        b64_item = next((it for it in enc_items if it.get("method") == "base64"), {})
        cfg_fields = {}
        for cfg in str_res.get("recovered_configs") or []:
            if isinstance(cfg, dict) and isinstance(cfg.get("fields"), dict):
                cfg_fields = cfg["fields"]
                break
        ioc_urls = [
            str(it.get("value") or "")
            for it in (str_res.get("extracted_iocs") or {}).get("urls") or []
            if isinstance(it, dict) and it.get("value")
        ]
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(
            "obfuscated strings stack strings rolling xor c2 config FLOSS",
            "pe-reverse",
            dirs["pe-reverse"],
        )
        ans = {
            "stack_strings": stack_vals,
            "methods_detected": methods,
            "rolling_xor_key_hex": str(roll_item.get("key") or ""),
            "config_c2_url": str(cfg_fields.get("c2_url") or ""),
            "config_mutex": str(cfg_fields.get("mutex") or ""),
            "decoded_b64_url": str(b64_item.get("value") or ""),
            "ioc_urls": ioc_urls,
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [str(str_res["evidence_id"])]}

    if tid == "native_binary_structural_patch_diff":
        bdiff = diff_binary_artifacts(
            workspace / "samples/bench_app_v1.exe",
            workspace / "samples/bench_app_v2.exe",
            include_entry_points=False,
        )
        struct_d = bdiff.get("structural_diff") or {}
        rsrc_d = struct_d.get("resources") if isinstance(struct_d.get("resources"), dict) else {}
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(
            "binary diff structural diff variant diff patch diff",
            "general",
            dirs["general"],
        )
        ans = {
            "identical_bytes": bool(bdiff.get("identical_bytes")),
            "risk_delta": str(bdiff.get("risk_delta") or ""),
            "added_sections": int((bdiff.get("counts") or {}).get("added_sections") or 0),
            "highlight_categories": sorted(
                {str(h.get("category") or "") for h in bdiff.get("highlights") or [] if isinstance(h, dict) and h.get("category")}
            ),
            "masquerade_after": bool(rsrc_d.get("masquerade_after")),
            "auto_elevate_after": bool(rsrc_d.get("auto_elevate_after")),
            "unknown_scopes": [str(u.get("scope") or "") for u in bdiff.get("unknowns") or [] if isinstance(u, dict)],
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [str(bdiff["evidence_id"])]}

    if tid == "il2cpp_metadata_c2_and_methods":
        il_data = inspect_il2cpp_metadata(workspace / "samples/bench_global-metadata.dat")
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(
            "global-metadata.dat Unity IL2CPP 0xFAB11BAF",
            "apk-reverse",
            dirs["apk-reverse"],
        )
        ans = {
            "metadata_version": int(il_data.get("metadata_version") or 0),
            "user_assemblies": list(il_data.get("user_assemblies") or []),
            "suspicious_methods": list(il_data.get("suspicious_methods") or []),
            "urls": list(il_data.get("urls") or []),
            "high_signal_literals": list(il_data.get("high_signal_literals") or []),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [_make_evidence_id(tid, il_data)]}

    if tid == "win_dfir_regf_evtx_prefetch_triage":
        reg_data = inspect_windows_dfir(workspace / "samples/bench_ntuser.hiv")
        evtx_data = inspect_windows_dfir(workspace / "samples/bench_events.evtx")
        pf_data = inspect_windows_dfir(workspace / "samples/BENCH_STAGE.pf")
        pf_obj = pf_data.get("prefetch") if isinstance(pf_data.get("prefetch"), dict) else {}
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir(
            "Windows DFIR regf evtx prefetch MAM XPRESS Huffman",
            "windows",
            dirs["windows"],
        )
        ev_ids = sorted(
            {
                ev["event_id"]
                for ev in (evtx_data.get("suspicious_events") or [])
                if isinstance(ev, dict) and isinstance(ev.get("event_id"), int)
            }
        )
        ans = {
            "reg_persistence_value_names": [
                str(p.get("value_name") or "") for p in (reg_data.get("persistence_entries") or []) if isinstance(p, dict)
            ],
            "userassist_decoded_targets": [
                str(e.get("decoded_target") or "")
                for e in (reg_data.get("execution_artifacts") or [])
                if isinstance(e, dict) and e.get("source") == "userassist"
            ],
            "evtx_event_ids": ev_ids,
            "evtx_lolbins": list(evtx_data.get("lolbins") or []),
            "prefetch_compressed_mam": bool(pf_obj.get("compressed_mam")),
            "prefetch_executable": str(pf_obj.get("executable_name") or ""),
            "prefetch_run_count": int(pf_obj.get("run_count") or 0),
            "prefetch_suspicious_paths": list(pf_obj.get("suspicious_paths") or []),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {
            "answers": ans,
            "evidence_ids": [
                _make_evidence_id(f"{tid}_reg", reg_data),
                _make_evidence_id(f"{tid}_evtx", evtx_data),
                _make_evidence_id(f"{tid}_pf", pf_data),
            ],
        }

    if tid == "l4_multistage_delivery_to_case_html_report":
        inc_dir = workspace / "samples/l4_incident"
        lnk_data = inspect_delivery_artifact(inc_dir / "lure.lnk")
        carve_res = carve_payloads_file(inc_dir / "crash_dump.dmp", decode_xor=True, decompress_zlib=True)
        reg_data = inspect_windows_dfir(inc_dir / "ntuser_ir.hiv")
        pf_data = inspect_windows_dfir(inc_dir / "STAGE_LOADER.pf")
        scan_res = scan_directory(inc_dir, include_entry_points=False)

        # Exercise anti-hallucination guard and render single-file offline HTML report
        manifest = build_base_manifest(
            board="windows",
            case="bench-l4-incident",
            name="bench-l4-incident",
            slug="bench-l4-incident",
            paths={"case_dir": "cases/bench-l4-incident", "manifest": "cases/bench-l4-incident/ai_manifest.json"},
            target={"dir": "samples/l4_incident"},
        )
        ev_scan = str(scan_res["evidence_id"])
        ev_carve = str(carve_res["evidence_id"])
        ungrounded_blocked = False
        if preset.enable_ledger_guard:
            try:
                upsert_claim(
                    manifest,
                    kind="hypothesis",
                    action="add",
                    text="Ungrounded L4 claim",
                    status="confirmed",
                )
            except ValueError:
                ungrounded_blocked = True

            attach_evidence(
                manifest,
                evidence_id=ev_scan,
                summary="L4 incident directory multi-artifact scan",
                operation="scan_directory",
                source="reverselab",
                artifact_path=str(inc_dir),
            )
            attach_evidence(
                manifest,
                evidence_id=ev_carve,
                summary="L4 crash_dump.dmp XOR+zlib carved payloads",
                operation="carve_payloads",
                source="reverselab",
                artifact_path=str(inc_dir / "crash_dump.dmp"),
            )
            upsert_claim(
                manifest,
                kind="hypothesis",
                action="add",
                text="Multi-stage LNK -> Minidump XOR PE -> Registry Run & MAM Prefetch chain confirmed",
                status="confirmed",
                evidence_ids=[ev_scan, ev_carve],
                confidence="high",
            )
        else:
            manifest.setdefault("hypotheses", []).append(
                {"id": "hyp_unbacked_l4", "statement": "Ungrounded L4 claim", "status": "confirmed", "evidence_ids": []}
            )
        html_doc = render_case_report_html(manifest)

        pf_obj = pf_data.get("prefetch") if isinstance(pf_data.get("prefetch"), dict) else {}
        pers = reg_data.get("persistence_entries") or []
        cands = carve_res.get("candidates") or []
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("Windows DFIR regf evtx prefetch MAM", "windows", dirs["windows"])

        ans = {
            "lnk_machine_id": str((lnk_data.get("tracker") or {}).get("machine_id") or ""),
            "carved_kinds": sorted({str(c.get("kind") or "") for c in cands if c.get("kind")}),
            "xor_keys": sorted({str(c.get("xor_key") or "") for c in cands if c.get("xor_key")}),
            "reg_persistence_value": str(pers[0].get("value_name") or "") if pers and isinstance(pers[0], dict) else "",
            "prefetch_executable": str(pf_obj.get("executable_name") or ""),
            "prefetch_run_count": int(pf_obj.get("run_count") or 0),
            "artifacts_scanned": int((scan_res.get("counts") or {}).get("artifacts_analyzed") or 0),
            "ungrounded_confirm_blocked": ungrounded_blocked,
            "html_report_has_csp": 'Content-Security-Policy' in html_doc and "default-src 'none'" in html_doc,
            "html_report_zero_violations": "ANTI-HALLUCINATION VERIFIED (0 violations)" in html_doc,
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [ev_scan, ev_carve]}

    if tid == "shellcode_pic_api_hash_and_decoder_stub":
        sc_path = workspace / "samples/bench_pic_stage.sc"
        sc_data = inspect_shellcode(sc_path)
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("shellcode PIC PEB walk ROR13 API hash decoder stub", "pe-reverse", dirs["pe-reverse"])
        ans = {
            "arch": str(sc_data.get("arch") or ""),
            "techniques": list(sc_data.get("techniques") or []),
            "resolved_api_names": list(sc_data.get("resolved_api_names") or []),
            "hash_algorithms": list(sc_data.get("hash_algorithms") or []),
            "decoder_stub_keys": [str(s.get("key") or "") for s in (sc_data.get("decoder_stubs") or []) if isinstance(s, dict)],
            "stack_strings": list(sc_data.get("stack_strings") or []),
            "urls": list(sc_data.get("urls") or []),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [str(sc_data["evidence_id"])]}

    if tid == "yara_offline_self_verify_and_stix_sarif_export":
        pos_path = workspace / "samples/bench_yara_target.exe"
        neg_path = workspace / "samples/bench_benign_note.txt"
        ioc_pl = extract_iocs_from_artifact(pos_path, include_entry_points=False)
        yara_text = render_yara_stub(ioc_pl)
        pos_eval = evaluate_yara_bytes(yara_text, pos_path.read_bytes(), filename=pos_path.name)
        neg_eval = evaluate_yara_bytes(yara_text, neg_path.read_bytes(), filename=neg_path.name)
        stix_bundle = export_stix_bundle(ioc_pl)
        stix_objs = stix_bundle.get("objects") or []
        stix_inds = [o for o in stix_objs if isinstance(o, dict) and o.get("type") == "indicator"]
        stix_rels = [
            o for o in stix_objs if isinstance(o, dict) and o.get("type") == "relationship" and o.get("relationship_type") == "indicates"
        ]

        manifest = build_base_manifest(
            board="windows",
            case="bench-yara-sarif",
            name="bench-yara-sarif",
            slug="bench-yara-sarif",
            paths={"case_dir": "cases/bench-yara-sarif", "manifest": "cases/bench-yara-sarif/ai_manifest.json"},
            target={"sample": pos_path.name},
        )
        ev_yara = str(pos_eval["evidence_id"])
        if preset.enable_ledger_guard:
            attach_evidence(
                manifest,
                evidence_id=ev_yara,
                summary="Offline YARA rule self-verified on bench_yara_target.exe",
                operation="verify_yara_rule",
                source="reverselab",
                artifact_path=str(pos_path),
            )
            upsert_claim(
                manifest,
                kind="hypothesis",
                action="add",
                text="PE YARA rule matches positive sample (strings + pe.imports) and skips benign control",
                status="confirmed",
                evidence_ids=[ev_yara],
                confidence="high",
            )
        else:
            manifest.setdefault("hypotheses", []).append(
                {"id": "hyp_unbacked_sarif", "statement": "Unbacked YARA claim", "status": "confirmed", "evidence_ids": []}
            )

        sarif_doc = export_sarif_log(manifest)
        run0 = (sarif_doc.get("runs") or [{}])[0]
        sarif_results = run0.get("results") or []
        sarif_inv0 = (run0.get("invocations") or [{}])[0]
        pe_imp_checks = [
            imp for r in (pos_eval.get("rules") or []) for imp in (r.get("evaluated_pe_imports") or []) if imp.get("matched")
        ]
        dirs = resolve_kb_board_dirs(repo_root)
        kb_hits, _ = search_board_dir("offline yara self-verify STIX 2.1 SARIF 2.1.0", "pe-reverse", dirs["pe-reverse"])

        ans = {
            "yara_positive_matched": bool(pos_eval["matched"]),
            "yara_negative_matched": bool(neg_eval["matched"]),
            "yara_pe_imports_verified": len(pe_imp_checks) >= 1,
            "stix_bundle_type": str(stix_bundle.get("type") or ""),
            "stix_indicator_count": len(stix_inds),
            "stix_has_indicates_relationship": len(stix_rels) >= 1,
            "sarif_version": str(sarif_doc.get("version") or ""),
            "sarif_confirmed_rule_present": any(r.get("ruleId") == "RLAB-HYP-CONFIRMED" for r in sarif_results),
            "sarif_execution_successful": bool(sarif_inv0.get("executionSuccessful")),
            "kb_top3": [h["id"] for h in kb_hits[:3]],
        }
        return {"answers": ans, "evidence_ids": [str(ioc_pl["evidence_id"]), ev_yara]}

    raise ValueError(f"unhandled task_id: {tid}")


