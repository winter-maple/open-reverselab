#!/usr/bin/env python3
"""Zero-dependency 1-minute end-to-end walkthrough for Open-ReverseLab.

Generates deterministic, benign synthetic fixtures in an isolated sandbox and runs
7 real ReverseLab analysis chains using pure Python (no IDA, Ghidra, MuMu,
Wireshark, WABT, ilspycmd, or third-party packages required):

  1. Repo & KB readiness: slimmed MCP profiles, static backend status, KB routing
  2. .NET PE chain: hash -> dotnet_metadata -> RVA->offset -> pattern search ->
     copy-on-write patch_pe_bytes -> static evasion indicator scan
  3. Electron ASAR chain: analyze_electron_app -> Evidence Ledger ->
     inspect_analysis_view facet slicing (real ARTIFACT_EDGES handoff)
  4. Static summary -> detection chain: ghidra_summary_overview/call_focus ->
     extract_iocs_from_summary -> refine_ioc_sources -> make_yara_stub & make_sigma_stub
  5. Crypto evidence chain: parse_android_crypto_unpack_result ->
     solve_crypto_from_evidence (HMAC-SHA256) -> make_crypto_replay_scaffold
  6. Case Investigation Ledger chain: attach evidence -> anti-hallucination guard -> report
  7. Autonomous RE Loop & zero-dep fallbacks: re_autopilot_run + wasm_info + pcap_summary/http

By default runs in a temporary sandbox and leaves your repository clean.
Pass `--keep-dir <dir>` to inspect every synthetic fixture and generated artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DEFAULT_REPORT = ROOT / "reports" / "misc" / "demo-walkthrough-report.json"

# License-check machine-code stub embedded inside the synthetic .NET PE .text section:
#   test rax, rax ; jz +0x0a ; mov eax, 1 ; ret
DEMO_BRANCH_RVA = 0x2080
DEMO_BRANCH_BYTES = bytes.fromhex("48 85 C0 74 0A B8 01 00 00 00 C3 90 90 90 90 90")
DEMO_BRANCH_PATTERN = "48 85 C0 74 ?? B8 01 00 00 00 C3"


def build_synthetic_dotnet_pe() -> bytes:
    """Build a minimal, valid 64-bit PE containing a CLI header, BSJB metadata,
    a patchable branch stub, and benign static-detector markers."""
    pe_off = 0x80
    opt_size = 0xF0  # PE32+ standard optional header with 16 data directories
    sec_table_off = pe_off + 4 + 20 + opt_size
    raw_text_off = 0x200
    text_rva = 0x2000
    text_size = 0x600
    image_base = 0x140000000

    buf = bytearray(raw_text_off + text_size)
    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    # PE signature + COFF header (AMD64, 1 section)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)

    # PE32+ Optional Header
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<I", buf, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", buf, opt + 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, raw_text_off)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes

    # DataDirectory[14] = COM Descriptor (CLR Runtime Header) at RVA 0x2000, size 72
    cli_rva = text_rva
    struct.pack_into("<II", buf, opt + 112 + 14 * 8, cli_rva, 72)

    # Single .text section header
    buf[sec_table_off : sec_table_off + 5] = b".text"
    struct.pack_into(
        "<IIIIIIHHI",
        buf,
        sec_table_off + 8,
        text_size,  # VirtualSize
        text_rva,  # VirtualAddress
        text_size,  # SizeOfRawData
        raw_text_off,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )

    # CLI Header (IMAGE_COR20_HEADER, 72 bytes) at raw_text_off (RVA 0x2000)
    meta_rva = text_rva + 0x100
    meta_off = raw_text_off + 0x100
    struct.pack_into("<IHHIIIII", buf, raw_text_off, 72, 2, 5, meta_rva, 0xC0, 0x00000001, 0x06000001, 0)

    # Patchable license-check branch stub at RVA 0x2080 (file offset 0x280)
    branch_off = raw_text_off + (DEMO_BRANCH_RVA - text_rva)
    buf[branch_off : branch_off + len(DEMO_BRANCH_BYTES)] = DEMO_BRANCH_BYTES

    # BSJB metadata root at RVA 0x2100 (file offset 0x300)
    ver = b"v4.0.30319\x00\x00"  # 12 bytes, 4-byte aligned
    buf[meta_off : meta_off + 4] = b"BSJB"
    struct.pack_into("<HHII", buf, meta_off + 4, 1, 1, 0, len(ver))
    buf[meta_off + 16 : meta_off + 16 + len(ver)] = ver
    pos = meta_off + 16 + len(ver)
    struct.pack_into("<HH", buf, pos, 0, 2)  # flags=0, streams=2
    pos += 4
    for stream_offset, stream_size, stream_name in (
        (0x60, 0x20, b"#~\x00\x00"),
        (0x80, 0x20, b"#Strings\x00\x00\x00\x00"),
    ):
        struct.pack_into("<II", buf, pos, stream_offset, stream_size)
        pos += 8
        buf[pos : pos + len(stream_name)] = stream_name
        pos += len(stream_name)

    # Benign demo markers for detect_evasion_indicators.py (strings + synthetic syscall stub bytes)
    marker_blob = (
        b"ReverseLabDemoManagedApp\x00"
        b"IsDebuggerPresent\x00GetTickCount64\x00VirtualProtect\x00"
        b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\x0f\x05\xc3"
    )
    marker_off = raw_text_off + 0x280
    buf[marker_off : marker_off + len(marker_blob)] = marker_blob
    return bytes(buf)


def build_synthetic_electron_asar() -> bytes:
    """Build a valid Electron ASAR archive with package.json, main.js, and preload.js."""
    files_content: dict[str, bytes] = {
        "package.json": json.dumps(
            {
                "name": "reverselab-demo-electron",
                "version": "1.0.0",
                "main": "main.js",
                "devDependencies": {"electron": "31.0.0"},
            },
            indent=2,
        ).encode("utf-8"),
        "main.js": (
            b"const { app, BrowserWindow, ipcMain } = require('electron');\n"
            b"function createWindow() {\n"
            b"  return new BrowserWindow({\n"
            b"    webPreferences: {\n"
            b"      nodeIntegration: true,\n"
            b"      contextIsolation: false,\n"
            b"      webSecurity: false,\n"
            b"      preload: __dirname + '/preload.js'\n"
            b"    }\n"
            b"  });\n"
            b"}\n"
            b"ipcMain.handle('license:verify', async (_evt, key) => key === 'DEMO-OK');\n"
            b"ipcMain.on('telemetry:send', (_evt, payload) => payload);\n"
        ),
        "preload.js": (
            b"const { contextBridge, ipcRenderer } = require('electron');\n"
            b"contextBridge.exposeInMainWorld('demoApi', {\n"
            b"  verifyLicense: (key) => ipcRenderer.invoke('license:verify', key),\n"
            b"  sendTelemetry: (msg) => ipcRenderer.send('telemetry:send', msg),\n"
            b"});\n"
        ),
    }

    offset = 0
    tree: dict[str, Any] = {}
    chunks: list[bytes] = []
    for name, content in files_content.items():
        tree[name] = {"size": len(content), "offset": str(offset)}
        chunks.append(content)
        offset += len(content)

    header_json = json.dumps({"files": tree}, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    padded_json = header_json + (b"\x00" * pad)
    pickle_payload = struct.pack("<I", len(header_json)) + padded_json
    prefix = struct.pack("<III", 4, len(pickle_payload) + 4, len(pickle_payload))
    return prefix + pickle_payload + b"".join(chunks)


def build_synthetic_static_summary(sample_name: str, sample_sha256: str) -> dict[str, Any]:
    """Build a valid reverselab-ghidra-summary-v2 JSON with RFC 2606/5737 demo IOCs."""
    return {
        "export_schema": "reverselab-ghidra-summary-v2",
        "generated_at": "2026-12-17T00:00:00Z",
        "analysis_complete": True,
        "program": {
            "name": sample_name,
            "sha256": sample_sha256,
            "executable_format": "Portable Executable (PE)",
            "language": "x86:LE:64:default",
            "image_base": "0x140000000",
        },
        "functions_total": 3,
        "imports_total": 5,
        "strings_total": 5,
        "functions": [
            {
                "name": "entry",
                "entry": "0x140001000",
                "body_size": 128,
                "callees": ["verify_license", "beacon_checkin"],
                "callers": [],
                "import_refs": [],
                "string_refs": [],
                "is_external": False,
                "is_thunk": False,
            },
            {
                "name": "verify_license",
                "entry": "0x140002080",
                "body_size": 96,
                "callees": ["CryptDecrypt", "IsDebuggerPresent"],
                "callers": ["entry"],
                "import_refs": ["ADVAPI32.DLL!CryptDecrypt", "KERNEL32.DLL!IsDebuggerPresent"],
                "string_refs": ["ReverseLabDemoBeacon/1.0"],
                "is_external": False,
                "is_thunk": False,
            },
            {
                "name": "beacon_checkin",
                "entry": "0x140002200",
                "body_size": 210,
                "callees": ["WinHttpOpen", "WinHttpConnect", "RegSetValueExW"],
                "callers": ["entry"],
                "import_refs": ["WINHTTP.DLL!WinHttpOpen", "WINHTTP.DLL!WinHttpConnect", "ADVAPI32.DLL!RegSetValueExW"],
                "string_refs": [
                    "https://demo.example.invalid/api/v1/checkin",
                    "198.51.100.42",
                    r"HKCU\Software\ReverseLabDemo\Config",
                ],
                "is_external": False,
                "is_thunk": False,
            },
        ],
        "imports": [
            {"library": "WINHTTP.DLL", "name": "WinHttpOpen", "address": "0x140004000"},
            {"library": "WINHTTP.DLL", "name": "WinHttpConnect", "address": "0x140004008"},
            {"library": "ADVAPI32.DLL", "name": "CryptDecrypt", "address": "0x140004010"},
            {"library": "ADVAPI32.DLL", "name": "RegSetValueExW", "address": "0x140004018"},
            {"library": "KERNEL32.DLL", "name": "IsDebuggerPresent", "address": "0x140004020"},
        ],
        "strings": [
            {"address": "0x140003000", "value": "https://demo.example.invalid/api/v1/checkin"},
            {"address": "0x140003040", "value": "198.51.100.42"},
            {"address": "0x140003080", "value": r"HKCU\Software\ReverseLabDemo\Config"},
            {"address": "0x1400030C0", "value": r"C:\ProgramData\ReverseLabDemo\state.dat"},
            {"address": "0x140003100", "value": "ReverseLabDemoBeacon/1.0"},
        ],
        "exports": [],
    }


def build_synthetic_frida_hmac_evidence() -> dict[str, Any]:
    """Build a deterministic Frida crypto capture for HMAC-SHA256 verification."""
    key = b"reverselab-demo-hmac-key"
    plaintext = b"user=demo&nonce=20261217&role=analyst"
    digest = hmac.new(key, plaintext, hashlib.sha256).digest()
    return {
        "schema": "reverselab.frida_run.v1",
        "target": "com.reverselab.demo",
        "messages": [
            {
                "type": "send",
                "payload": {
                    "event": "mac_init",
                    "api": "javax.crypto.Mac.init",
                    "algorithm": "HmacSHA256",
                    "buffer_role": "crypto_key",
                    "size": len(key),
                },
                "data_hex": key.hex(),
            },
            {
                "type": "send",
                "payload": {
                    "event": "mac_update",
                    "api": "javax.crypto.Mac.update",
                    "algorithm": "HmacSHA256",
                    "buffer_role": "mac_input",
                    "size": len(plaintext),
                },
                "data_hex": plaintext.hex(),
            },
            {
                "type": "send",
                "payload": {
                    "event": "mac_final",
                    "api": "javax.crypto.Mac.doFinal",
                    "algorithm": "HmacSHA256",
                    "buffer_role": "mac_output",
                    "size": len(digest),
                },
                "data_hex": digest.hex(),
            },
        ],
    }


def _init_sandbox(sandbox: Path) -> dict[str, Path]:
    """Create minimal workspace skeleton and write all 6 deterministic synthetic fixtures."""
    from reverselab_core.bench.fixtures import (
        build_pcapng_capture_fixture,
        build_wasm_module_fixture,
    )

    (sandbox / "AGENTS.md").write_text("# Synthetic Demo Sandbox\n", encoding="utf-8")
    (sandbox / ".mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    for rel in (
        "samples",
        "patches",
        "cases",
        "notes",
        "reports",
        "exports/windows/ghidra",
        "exports/windows/iocs",
        "exports/windows/yara",
        "exports/windows/sigma",
        "exports/android",
        "exports/_shared/unpack",
        "exports/misc/audit",
        "exports/misc/evidence",
    ):
        (sandbox / rel).mkdir(parents=True, exist_ok=True)

    pe_bytes = build_synthetic_dotnet_pe()
    pe_path = sandbox / "samples" / "demo_managed.exe"
    pe_path.write_bytes(pe_bytes)
    pe_sha256 = hashlib.sha256(pe_bytes).hexdigest()

    asar_path = sandbox / "samples" / "demo_app.asar"
    asar_path.write_bytes(build_synthetic_electron_asar())

    wasm_path = sandbox / "samples" / "demo_module.wasm"
    wasm_path.write_bytes(build_wasm_module_fixture())

    pcap_path = sandbox / "samples" / "demo_capture.pcapng"
    pcap_path.write_bytes(build_pcapng_capture_fixture())

    summary_path = sandbox / "exports" / "windows" / "ghidra" / "demo_beacon.summary.json"
    summary_path.write_text(
        json.dumps(build_synthetic_static_summary("demo_managed.exe", pe_sha256), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    frida_path = sandbox / "exports" / "android" / "demo_frida_hmac.json"
    frida_path.write_text(
        json.dumps(build_synthetic_frida_hmac_evidence(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return {
        "pe": pe_path,
        "asar": asar_path,
        "wasm": wasm_path,
        "pcap": pcap_path,
        "summary": summary_path,
        "frida": frida_path,
    }


def _run_sandbox_chains(sandbox: Path) -> dict[str, Any]:
    """Executed inside an isolated worker process where REVERSELAB_ROOT == sandbox."""
    from scripts.windows.detect_evasion_indicators import scan_bytes
    from reverselab_mcp.errors import ToolError
    from reverselab_mcp.tools import (
        case_ledger,
        dotnet,
        ghidra_summary,
        ioc_extract,
        mutations,
        pcap,
        rea_bridge,
        sigma_stub,
        triage,
        unpack_intake,
        wasm,
        yara_stub,
    )

    fixtures = _init_sandbox(sandbox)
    chains: dict[str, Any] = {}

    # ── Chain A: .NET PE triage, RVA->offset, pattern search, copy-on-write patch, evasion scan ──
    pe_rel = "samples/demo_managed.exe"
    hash_before = triage.hash_file(pe_rel)
    dotnet_res = dotnet.dotnet_metadata(pe_rel)
    rva_res = mutations.pe_address_to_offset(pe_rel, f"0x{DEMO_BRANCH_RVA:X}", address_type="rva")
    pat_res = mutations.search_pattern(pe_rel, DEMO_BRANCH_PATTERN)
    patch_res = mutations.patch_pe_bytes(
        pe_rel,
        address=f"0x{DEMO_BRANCH_RVA + 3:X}",
        new_bytes_hex="75",  # jz (0x74) -> jnz (0x75)
        address_type="rva",
        case_name="demo-license-bypass",
        overwrite=True,
    )
    hash_after = triage.hash_file(pe_rel)
    patched_path = Path(str(patch_res["destination_path"]))
    patched_hash = triage.hash_file(str(patched_path))
    evasion_res = scan_bytes(fixtures["pe"].read_bytes())

    original_untouched = hash_before["sha256"] == hash_after["sha256"]
    copy_mutated = patched_hash["sha256"] != hash_before["sha256"]
    dn_findings = dotnet_res.get("findings", {}) if isinstance(dotnet_res.get("findings"), dict) else {}
    clr_version = str((dn_findings.get("metadata_root") or {}).get("runtime_version", ""))
    chain_a_ok = bool(
        dotnet_res.get("ok")
        and dn_findings.get("is_managed") is True
        and clr_version == "v4.0.30319"
        and rva_res.get("file_offset") == 0x280
        and pat_res.get("matches_returned") == 1
        and original_untouched
        and copy_mutated
        and "x64_direct_syscall_stubs:1" in evasion_res.get("indicators", [])
    )
    chains["dotnet_pe_patch"] = {
        "status": "PASS" if chain_a_ok else "FAIL",
        "sha256": hash_before["sha256"],
        "is_managed": dn_findings.get("is_managed"),
        "clr_version": clr_version,
        "rva_file_offset": rva_res.get("file_offset_hex"),
        "pattern_matches": pat_res.get("matches_returned"),
        "original_untouched": original_untouched,
        "patched_copy_path": str(patched_path),
        "evasion_indicators": evasion_res.get("indicators", []),
    }

    # ── Chain B: Electron ASAR -> Evidence Ledger -> inspect_analysis_view facet slicing ──
    asar_res = rea_bridge.analyze_electron_app("samples/demo_app.asar")
    ev_id = str(asar_res.get("evidence_id", ""))
    view_res = rea_bridge.inspect_analysis_view(ev_id, facet="ipc_channels", limit=20) if ev_id else {}
    ipc_total = int(view_res.get("total_available", 0) or 0)
    sec_findings = asar_res.get("security_findings", []) if isinstance(asar_res.get("security_findings"), list) else []
    chain_b_ok = bool(
        asar_res.get("is_electron") is True
        and ev_id
        and ipc_total >= 2
        and len(sec_findings) >= 2
    )
    chains["electron_asar_view"] = {
        "status": "PASS" if chain_b_ok else "FAIL",
        "app_name": (asar_res.get("metadata") or {}).get("name"),
        "security_finding_count": len(sec_findings),
        "evidence_id": ev_id,
        "ipc_channels_sliced": ipc_total,
    }

    # ── Chain C: Static summary -> overview/call_focus -> IOC -> refine -> YARA + Sigma ──
    sum_rel = "exports/windows/ghidra/demo_beacon.summary.json"
    overview_res = ghidra_summary.ghidra_summary_overview(sum_rel)
    focus_res = ghidra_summary.ghidra_summary_call_focus(sum_rel, limit=5)
    ioc_res = ioc_extract.extract_iocs_from_summary(summary_path=sum_rel)
    refined_res = ioc_extract.refine_ioc_sources(ioc_res["json_path"])
    yara_res = yara_stub.make_yara_stub(summary_path=sum_rel, ioc_json_path=refined_res["json_path"], rule_name="DemoBeacon")
    sigma_res = sigma_stub.make_sigma_stub(summary_path=sum_rel, ioc_json_path=refined_res["json_path"], rule_name="DemoBeacon")

    yara_file = Path(str(yara_res.get("rule_path", "")))
    sigma_file = Path(str(sigma_res.get("yaml_path", "")))
    chain_c_ok = bool(
        overview_res.get("functions_returned") == 3
        and len(focus_res.get("suggested_functions", [])) >= 1
        and focus_res.get("evidence_mode") == "semantic_xrefs"
        and ioc_res.get("counts", {}).get("urls", 0) >= 1
        and ioc_res.get("counts", {}).get("ipv4s", 0) >= 1
        and ioc_res.get("counts", {}).get("registry_paths", 0) >= 1
        and refined_res.get("counts", {}).get("static_confirmed", 0) >= 3
        and yara_file.is_file()
        and sigma_file.is_file()
        and sigma_res.get("rule_count", 0) >= 2
    )
    chains["summary_ioc_rules"] = {
        "status": "PASS" if chain_c_ok else "FAIL",
        "summary_functions": overview_res.get("functions_returned"),
        "call_focus_mode": focus_res.get("evidence_mode"),
        "ioc_counts": {
            "urls": ioc_res.get("counts", {}).get("urls", 0),
            "ipv4s": ioc_res.get("counts", {}).get("ipv4s", 0),
            "registry_paths": ioc_res.get("counts", {}).get("registry_paths", 0),
        },
        "static_confirmed_iocs": refined_res.get("counts", {}).get("static_confirmed", 0),
        "yara_rule_path": str(yara_file),
        "sigma_yaml_path": str(sigma_file),
        "sigma_rule_count": sigma_res.get("rule_count", 0),
    }

    # ── Chain D: Frida crypto evidence -> parse -> automated HMAC-SHA256 solver -> replay script ──
    frida_rel = "exports/android/demo_frida_hmac.json"
    parsed_res = unpack_intake.parse_android_crypto_unpack_result(frida_rel)
    solved_res = unpack_intake.solve_crypto_from_evidence(frida_rel, output_subdir="demo-hmac", carve_matches=False)
    replay_res = unpack_intake.make_crypto_replay_scaffold(frida_rel)

    matched_algos = [str(m.get("label", "")) for m in solved_res.get("matches", [])]
    replay_file = Path(str(replay_res.get("script_path", "")))
    chain_d_ok = bool(
        parsed_res.get("message_payload_count", 0) == 3
        and "hmac-sha256" in matched_algos
        and replay_file.is_file()
    )
    chains["frida_crypto_solve"] = {
        "status": "PASS" if chain_d_ok else "FAIL",
        "message_payload_count": parsed_res.get("message_payload_count", 0),
        "exact_matches": matched_algos,
        "replay_script_path": str(replay_file),
    }

    # ── Chain E: Case Investigation Ledger -> attach evidence -> anti-hallucination guard -> report ──
    demo_case = "demo-investigation"
    state_res = case_ledger.case_state(demo_case, board="general", target="samples/demo_app.asar", create=True)
    attach_res = case_ledger.case_attach_evidence(
        demo_case,
        evidence_id=ev_id,
        summary="Electron ASAR exposes privileged IPC channels with contextIsolation disabled",
        unknowns=["Confirm whether renderer preload validates license:verify callers"],
    )
    unbacked_blocked = False
    try:
        case_ledger.case_record_claim(
            demo_case,
            kind="hypothesis",
            action="add",
            text="Unsupported claim without evidence",
            status="confirmed",
        )
    except ToolError:
        unbacked_blocked = True

    hyp_res = case_ledger.case_record_claim(
        demo_case,
        kind="hypothesis",
        action="add",
        text="Electron renderer can invoke license:verify over exposed IPC without contextIsolation",
        status="confirmed",
        evidence_ids=[ev_id],
        confidence="high",
    )
    added_unks = attach_res.get("added_unknowns") or []
    unk_id = str(added_unks[0]["id"]) if added_unks else ""
    origin_resolve_blocked = False
    if unk_id:
        try:
            case_ledger.case_record_claim(
                demo_case,
                kind="unknown",
                action="update",
                claim_id=unk_id,
                status="resolved",
                evidence_ids=[ev_id],
                resolution="Attempted resolution using only the gap-raising evidence",
            )
        except ToolError:
            origin_resolve_blocked = True
    resolve_ev_id = "ev_preload_static_audit"
    case_ledger.case_attach_evidence(
        demo_case,
        evidence_id=resolve_ev_id,
        summary="Follow-up preload script audit confirmed renderer calls license:verify without validation",
    )
    unk_res = (
        case_ledger.case_record_claim(
            demo_case,
            kind="unknown",
            action="update",
            claim_id=unk_id,
            status="resolved",
            evidence_ids=[resolve_ev_id],
            resolution="Static preload audit confirmed nodeIntegration=true and contextIsolation=false with no caller guard",
        )
        if unk_id
        else {}
    )
    report_res = case_ledger.case_export_report(demo_case)
    report_file = Path(str(report_res.get("report_path", "")))
    report_text = report_file.read_text(encoding="utf-8") if report_file.is_file() else ""
    chain_e_ok = bool(
        state_res.get("ok")
        and state_res.get("created") is True
        and attach_res.get("evidence_id") == ev_id
        and unbacked_blocked
        and origin_resolve_blocked
        and hyp_res.get("status") == "confirmed"
        and unk_res.get("status") == "resolved"
        and report_file.is_file()
        and ev_id in report_text
        and resolve_ev_id in report_text
        and "## 2. Confirmed Findings (Evidence-Backed)" in report_text
    )
    chains["case_investigation_ledger"] = {
        "status": "PASS" if chain_e_ok else "FAIL",
        "case": demo_case,
        "evidence_id": ev_id,
        "unbacked_confirm_blocked": unbacked_blocked,
        "confirmed_claim_id": hyp_res.get("claim_id"),
        "resolved_unknown_id": unk_res.get("claim_id"),
        "report_path": str(report_file),
    }

    # ── Chain F: Autonomous RE Loop + zero-dep WASM/PCAP fallbacks ──
    wasm_auto = case_ledger.re_autopilot_run("samples/demo_module.wasm", case="demo-auto-wasm")
    pcap_auto = case_ledger.re_autopilot_run("samples/demo_capture.pcapng", case="demo-auto-pcap")
    wasm_ev_ref = str(wasm_auto.get("evidence_ref", ""))
    wasm_exp_view = (
        rea_bridge.inspect_analysis_view(wasm_ev_ref, facet="exports", limit=10)
        if wasm_ev_ref
        else {}
    )
    wasm_exports_sliced = int(wasm_exp_view.get("total_available", 0) or 0)
    wasm_kb_hits = len(wasm_auto.get("kb_hits") or [])
    pcap_kb_hits = len(pcap_auto.get("kb_hits") or [])

    wasm_info_res = wasm.wasm_info("samples/demo_module.wasm")
    pcap_sum_res = pcap.pcap_summary("samples/demo_capture.pcapng")
    pcap_http_res = pcap.pcap_extract_http("samples/demo_capture.pcapng", kind="both", max_rows=10)

    chain_f_ok = bool(
        wasm_auto.get("ok") is True
        and wasm_auto.get("planned_adapters") == ["wasm"]
        and wasm_kb_hits >= 1
        and Path(str(wasm_auto.get("report_path", ""))).is_file()
        and pcap_auto.get("ok") is True
        and pcap_auto.get("planned_adapters") == ["pcap"]
        and pcap_kb_hits >= 1
        and Path(str(pcap_auto.get("report_path", ""))).is_file()
        and wasm_exports_sliced >= 2
        and wasm_info_res.get("ok") is True
        and pcap_sum_res.get("ok") is True
        and pcap_http_res.get("ok") is True
    )
    chains["autonomous_re_loop_and_fallbacks"] = {
        "status": "PASS" if chain_f_ok else "FAIL",
        "wasm_case": wasm_auto.get("case"),
        "pcap_case": pcap_auto.get("case"),
        "wasm_kb_hits": wasm_kb_hits,
        "pcap_kb_hits": pcap_kb_hits,
        "wasm_exports_sliced": wasm_exports_sliced,
        "wasm_info_ok": wasm_info_res.get("ok") is True,
        "pcap_summary_ok": pcap_sum_res.get("ok") is True,
        "pcap_http_ok": pcap_http_res.get("ok") is True,
        "wasm_fallback_used": bool((wasm_info_res.get("findings") or {}).get("fallback_used")),
        "pcap_fallback_used": bool((pcap_sum_res.get("findings") or {}).get("fallback_used")),
    }

    return {"sandbox": str(sandbox), "chains": chains}


def _run_repo_readiness() -> dict[str, Any]:
    """Read-only checks against the actual repository (profiles, backends, KB routing)."""

    from reverselab_mcp.registry import profile_summary
    from reverselab_mcp.tools import static_analysis, web_ctf

    profiles = profile_summary()
    backends = static_analysis.static_backend_status()
    kb_checks = {
        "electron_ipc": web_ctf.kb_router("Electron IPC contextIsolation", board="general"),
        "jwt_alg_none": web_ctf.kb_router("JWT alg none", board="ctf-website"),
        "pe_yara": web_ctf.kb_router("YARA", board="pe-reverse"),
    }
    kb_counts = {k: int(v.get("total", 0) or 0) for k, v in kb_checks.items()}
    ok = bool(
        profiles.get("total_tool_count", 0) >= 100
        and profiles.get("profiles", {}).get("core", {}).get("tool_count", 999) <= 12
        and all(count >= 1 for count in kb_counts.values())
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "total_mcp_tools": profiles.get("total_tool_count"),
        "profile_counts": {k: v["tool_count"] for k, v in profiles.get("profiles", {}).items()},
        "static_backends": {
            "default": backends.get("default_backend"),
            "ida_available": bool(backends.get("ida", {}).get("available")),
            "ghidra_available": bool(backends.get("ghidra", {}).get("available")),
        },
        "kb_router_hits": kb_counts,
    }


def run_walkthrough(*, keep_dir: Path | None = None) -> dict[str, Any]:
    """Run all 7 walkthrough chains (`repo_and_kb` + 6 sandbox chains) and return a structured result payload."""
    started = time.perf_counter()
    readiness = _run_repo_readiness()

    def _invoke_worker(sandbox_dir: Path) -> dict[str, Any]:
        env = {**os.environ, "REVERSELAB_ROOT": str(sandbox_dir.resolve())}
        env.pop("REVERSELAB_DATA_ROOT", None)
        for override_key in ("TSHARK_COMMAND", "CAPINFOS_COMMAND", "WASM_OBJDUMP", "WASM2WAT"):
            env.pop(override_key, None)
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--_worker-sandbox", str(sandbox_dir.resolve())],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"sandbox worker exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")
        return json.loads(proc.stdout)

    if keep_dir is not None:
        keep_dir.mkdir(parents=True, exist_ok=True)
        worker_out = _invoke_worker(keep_dir)
        kept_sandbox = str(keep_dir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="reverselab-demo-") as tmp:
            worker_out = _invoke_worker(Path(tmp))
        kept_sandbox = ""

    chains = {"repo_and_kb": readiness, **worker_out["chains"]}
    passed = sum(1 for item in chains.values() if item.get("status") == "PASS")
    failed = len(chains) - passed
    return {
        "schema": "reverselab.demo_walkthrough.v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "duration_seconds": round(time.perf_counter() - started, 2),
        "overall": "PASS" if failed == 0 else "FAIL",
        "summary": {"total": len(chains), "pass": passed, "fail": failed},
        "kept_sandbox": kept_sandbox,
        "chains": chains,
    }


def _print_human(result: dict[str, Any]) -> None:
    print("Open-ReverseLab Zero-Dependency Walkthrough")
    print(f"Overall: {result['overall']} ({result['summary']['pass']}/{result['summary']['total']} chains in {result['duration_seconds']}s)")
    if result["kept_sandbox"]:
        print(f"Artifacts kept at: {result['kept_sandbox']}")
    else:
        print("Sandbox: temporary (auto-cleaned; pass --keep-dir <dir> to inspect generated files)")
    print("")
    for name, detail in result["chains"].items():
        status = detail.get("status", "FAIL")
        if name == "repo_and_kb":
            sb = detail["static_backends"]
            extra = (
                f"tools={detail['total_mcp_tools']} core={detail['profile_counts'].get('core')} "
                f"kb_hits={detail['kb_router_hits']} ida={sb['ida_available']} ghidra={sb['ghidra_available']}"
            )
        elif name == "dotnet_pe_patch":
            extra = (
                f"managed={detail['is_managed']} clr={detail['clr_version']} "
                f"rva_off={detail['rva_file_offset']} orig_untouched={detail['original_untouched']} "
                f"evasion={detail['evasion_indicators']}"
            )
        elif name == "electron_asar_view":
            extra = (
                f"app={detail['app_name']} security_findings={detail['security_finding_count']} "
                f"evidence_id={detail['evidence_id']} ipc_sliced={detail['ipc_channels_sliced']}"
            )
        elif name == "summary_ioc_rules":
            extra = (
                f"funcs={detail['summary_functions']} mode={detail['call_focus_mode']} "
                f"confirmed_iocs={detail['static_confirmed_iocs']} sigma_rules={detail['sigma_rule_count']} yara=OK"
            )
        elif name == "frida_crypto_solve":
            extra = f"solved={detail['exact_matches']} replay_script=OK"
        elif name == "case_investigation_ledger":
            extra = (
                f"case={detail['case']} guard={detail['unbacked_confirm_blocked']} "
                f"claim={detail['confirmed_claim_id']} report=OK"
            )
        elif name == "autonomous_re_loop_and_fallbacks":
            extra = (
                f"wasm_kb={detail['wasm_kb_hits']} pcap_kb={detail['pcap_kb_hits']} "
                f"exports={detail['wasm_exports_sliced']} wasm_fb={detail['wasm_fallback_used']} "
                f"pcap_fb={detail['pcap_fallback_used']}"
            )
        else:
            extra = ""
        print(f"[{status}] {name}: {extra}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON output")
    parser.add_argument("--keep-dir", type=Path, default=None, help="keep synthetic fixtures and outputs in this directory")
    parser.add_argument(
        "--write-report",
        nargs="?",
        const=str(DEFAULT_REPORT),
        default="",
        help=f"write walkthrough JSON report (default: {DEFAULT_REPORT.relative_to(ROOT)})",
    )
    parser.add_argument("--_worker-sandbox", type=Path, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args._worker_sandbox is not None:
        print(json.dumps(_run_sandbox_chains(args._worker_sandbox), ensure_ascii=False))
        return 0

    result = run_walkthrough(keep_dir=args.keep_dir)
    if args.write_report:
        report_path = Path(args.write_report)
        if not report_path.is_absolute():
            report_path = ROOT / report_path
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_human(result)
    return 0 if result["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
