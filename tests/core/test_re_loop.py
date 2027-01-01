"""Tests for v3.1 Route B: Universal Binary Autonomous RE Loop (`re_loop`, CLI `auto`, MCP `re_autopilot_run`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reverselab_core.bench.fixtures import (
    build_apk_fixture,
    build_electron_asar_fixture,
    build_firmware_image_fixture,
    build_macho_arm64_fixture,
    build_pe_dotnet_fixture,
    build_rust_binary_fixture,
)
from reverselab_core.cli import main as cli_main
from reverselab_core.re_loop import RE_LOOP_SCHEMA, run_autonomous_re_loop

ROOT = Path(__file__).resolve().parents[2]


def test_re_loop_apk_packs_signals_kb_and_case_report(tmp_path: Path):
    apk = tmp_path / "bench_app.apk"
    apk.write_bytes(build_apk_fixture())

    res = run_autonomous_re_loop(apk, workspace_root=tmp_path, repo_root=ROOT)
    assert res["schema"] == RE_LOOP_SCHEMA
    assert res["board"] == "android"
    assert res["planned_adapters"] == ["apk"]
    assert res["status"] == "CONTINUE"
    assert len(res["evidence_ids"]) == 1
    assert any(sig["category"] == "packer" for sig in res["signals"])
    assert len(res["kb_hits"]) >= 1
    assert any(h["board"] == "apk-reverse" for h in res["kb_hits"])
    assert res["ledger_counts"]["hypotheses"]["confirmed"] >= 2
    assert Path(res["manifest_path"]).is_file()
    report_path = Path(res["report_path"])
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    assert "com.example.bench" in report_text
    assert "Recommended KB Attack-Network Guides" in report_text


def test_re_loop_layered_elf_rust_plans_both_adapters_and_is_idempotent(tmp_path: Path):
    sample = tmp_path / "vault_daemon"
    sample.write_bytes(build_rust_binary_fixture())

    r1 = run_autonomous_re_loop(sample, workspace_root=tmp_path, repo_root=ROOT, case_slug="rust-layered")
    assert r1["planned_adapters"] == ["elf", "rust"]
    assert len(r1["evidence_ids"]) == 2
    assert r1["board"] == "general"
    assert any(sig["category"] == "crypto" for sig in r1["signals"])
    confirmed_r1 = r1["ledger_counts"]["hypotheses"]["confirmed"]
    assert confirmed_r1 >= 2

    # Second round on the same case must not duplicate confirmed hypotheses
    r2 = run_autonomous_re_loop(sample, workspace_root=tmp_path, repo_root=ROOT, case_slug="rust-layered")
    assert r2["ledger_counts"]["hypotheses"]["confirmed"] == confirmed_r1
    assert r2["round_id"] != r1["round_id"]


def test_re_loop_macho_firmware_electron_and_pe_fallback(tmp_path: Path):
    macho = tmp_path / "vault_ios.macho"
    macho.write_bytes(build_macho_arm64_fixture())
    res_m = run_autonomous_re_loop(macho, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_m["planned_adapters"] == ["macho"]
    assert res_m["report_path"] == ""
    assert any(sig["category"] == "encryption" for sig in res_m["signals"])
    assert res_m["ledger_counts"]["unknowns"]["open"] >= 1

    fw = tmp_path / "router_fw.bin"
    fw.write_bytes(build_firmware_image_fixture())
    res_f = run_autonomous_re_loop(fw, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_f["planned_adapters"] == ["firmware"]
    assert any(sig["category"] == "firmware" for sig in res_f["signals"])
    assert res_f["ledger_counts"]["unknowns"]["open"] >= 1

    asar = tmp_path / "app.asar"
    asar.write_bytes(build_electron_asar_fixture())
    res_e = run_autonomous_re_loop(asar, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_e["planned_adapters"] == ["electron"]
    assert any(sig["category"] == "electron_security" for sig in res_e["signals"])

    pe = tmp_path / "managed_agent.exe"
    pe.write_bytes(build_pe_dotnet_fixture())
    res_p = run_autonomous_re_loop(pe, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_p["planned_adapters"] == ["pe"]
    assert res_p["board"] == "windows"
    assert any(sig["category"] == "dotnet" for sig in res_p["signals"])
    assert any(sig["category"] == "evasion" for sig in res_p["signals"])


def test_re_loop_rejects_unknown_adapter(tmp_path: Path):
    fw = tmp_path / "sample.bin"
    fw.write_bytes(b"hello")
    with pytest.raises(ValueError, match="unknown adapter"):
        run_autonomous_re_loop(fw, workspace_root=tmp_path, repo_root=ROOT, adapters=["nonexistent_adapter"])


def test_cli_auto_subcommand_json_and_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    apk = tmp_path / "cli_demo.apk"
    apk.write_bytes(build_apk_fixture())

    rc = cli_main(["auto", str(apk), "--root", str(tmp_path), "--case", "cli-auto-demo", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == RE_LOOP_SCHEMA
    assert payload["case"] == "cli-auto-demo"
    assert payload["planned_adapters"] == ["apk"]
    assert Path(payload["report_path"]).is_file()

    rc2 = cli_main(["auto", str(apk), "--root", str(tmp_path), "--case", "cli-auto-demo", "--no-report"])
    assert rc2 == 0
    out_text = capsys.readouterr().out
    assert "Autonomous RE Loop" in out_text
    assert "cli-auto-demo" in out_text


def test_mcp_re_autopilot_run_end_to_end_with_evidence_slicing_and_case_handoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import case_ledger, rea_bridge

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")

    samples_dir = tmp_path / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    sample = samples_dir / "mcp_rust_elf"
    sample.write_bytes(build_rust_binary_fixture())

    res = case_ledger.re_autopilot_run(path=str(sample), case="mcp-auto-rust")
    assert res["ok"] is True
    assert res["operation"] == "re_autopilot_run"
    assert res["case"] == "mcp-auto-rust"
    assert res["planned_adapters"] == ["elf", "rust"]
    assert len(res["evidence_ids"] or []) == 2
    assert res["evidence_ref"] == (res["evidence_ids"] or [""])[0]
    assert Path(str(res["manifest_path"])).is_file()
    assert Path(str(res["report_path"])).is_file()
    assert len(res["kb_hits"] or []) >= 1

    # Downstream handoff 1: inspect_analysis_view paginates real evidence_ledger record
    rust_ev_id = (res["evidence_ids"] or [])[1]
    view = rea_bridge.inspect_analysis_view(source_ref=rust_ev_id, facet="crates", limit=10)
    assert view["total_available"] >= 3
    assert any(item.get("name") == "ring" for item in view["items"])

    # Downstream handoff 2: case_state & case_record_claim read/update the exact same ledger
    state = case_ledger.case_state(case="mcp-auto-rust")
    assert state["counts"]["evidence"] == 2
    claim = case_ledger.case_record_claim(
        case="mcp-auto-rust",
        kind="hypothesis",
        action="add",
        text="Rust binary uses ring 0.17.8 AES-GCM for vault decryption.",
        status="confirmed",
        evidence_ids=[rust_ev_id],
        confidence="high",
    )
    assert claim["status"] == "confirmed"


def test_mcp_re_autopilot_run_fastmcp_output_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    fastmcp_mod = pytest.importorskip(
        "mcp.server.fastmcp.utilities.func_metadata",
        reason="mcp SDK not installed in this interpreter",
    )
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import case_ledger

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")

    samples_dir = tmp_path / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    sample = samples_dir / "mcp_fastmcp_apk.apk"
    sample.write_bytes(build_apk_fixture())

    res = case_ledger.re_autopilot_run(path=str(sample), case="mcp-fastmcp-apk")
    meta = fastmcp_mod.func_metadata(case_ledger.re_autopilot_run, structured_output=True)
    _content, structured = meta.convert_result(res)
    assert isinstance(structured, dict)
    assert structured["case"] == "mcp-fastmcp-apk"
    assert structured["planned_adapters"] == ["apk"]


def test_every_re_loop_emitted_signal_hits_kb_in_repo_and_bundled_indices():
    from reverselab_core.boards import bundled_kb_board_dirs, kb_board_dirs
    from reverselab_core.kb_search import search_board_dir
    from reverselab_core.re_loop import _mine_signals_and_claims

    synthetic_findings = {
        "apk": {
            "manifest": {"package": "com.example.app", "debuggable": True, "exported_components": [{"name": "A"}]},
            "abis": ["arm64-v8a"],
            "packers": [{"name": "jiagu"}],
            "native_libs": [{"java_jni_exports": ["Java_com_example_Init"]}],
        },
        "elf": {
            "arch": "x86_64",
            "checksec": {"relro": "none", "canary": False, "nx": False, "pie": False, "stripped": True},
            "high_entropy_sections": [".enc"],
            "dangerous_imports": ["system"],
        },
        "macho": {
            "format": "macho",
            "archs": ["arm64"],
            "primary": {
                "hardening": {"pie": True, "code_signed": True},
                "encryption": {"encrypted": True},
                "dangerous_entitlements": ["get-task-allow"],
                "has_objc": True,
                "has_swift": False,
            },
        },
        "rust": {
            "is_rust": True,
            "rustc_version": "1.80.0",
            "crate_count": 3,
            "strip_posture": "stripped",
            "crypto_crates": ["ring"],
            "async_crates": ["tokio"],
            "local_sources": ["src/main.rs"],
        },
        "firmware": {
            "signature_count": 2,
            "bootloaders": ["uimage"],
            "filesystems": ["squashfs"],
            "overall_entropy": 7.6,
            "unexplained_high_entropy_count": 1,
            "pem_blocks": [],
        },
        "python_bundle": {
            "is_python_bundle": True,
            "bundle_type": "pyinstaller",
            "pyinstaller": {"has_crypto_key": True},
        },
        "electron": {
            "is_electron": True,
            "metadata": {"name": "demo"},
            "security_findings": [{"id": "node_integration"}],
            "ipc_channel_count": 2,
        },
        "go": {
            "is_go": True,
            "compiler_version": "go1.22",
            "module_path": "example.invalid/app",
        },
        "pe": {
            "is_pe": True,
            "arch": "x86_64",
            "bits": 64,
            "section_count": 3,
            "imphash": "deadbeef",
            "is_managed": True,
            "clr_version": "v4.0.30319",
            "tls_callbacks": ["0x140001500"],
            "packed_indicators": ["packer section name(s): UPX0"],
            "has_syscall_stub": True,
            "anti_debug_markers": ["IsDebuggerPresent"],
            "resources": {
                "masquerade_suspected": True,
                "masquerade_detail": "OriginalFilename mismatch",
                "manifest": {"execution_level": "requireAdministrator", "auto_elevate": True},
                "suspicious_resources": [{"type": "RT_RCDATA", "name": "101"}],
            },
            "authenticode": {
                "present": True,
                "signer_cn": "Bench Publisher",
                "anomalies": ["cert_table_padding_bloat:64B"],
            },
        },
        "wasm": {
            "is_wasm": True,
            "version": 1,
            "defined_function_count": 2,
            "import_count": 1,
            "export_count": 1,
            "has_debug_info": False,
            "runtime_hints": ["wasi"],
            "high_entropy_sections": ["custom:enc"],
            "interesting_exports": ["verify_key"],
        },
        "pcap": {
            "is_pcap": True,
            "format": "pcapng",
            "packet_count": 4,
            "protocols": {"ipv4": 4, "tcp": 3, "http": 2, "tls": 1},
            "http_requests": [{"http.request.uri": "/api/v1"}],
            "http_responses": [{"http.response.code": "200"}],
            "dns_queries": ["example.invalid"],
            "tls_sni": ["api.example.invalid"],
            "suspicious_indicators": ["cleartext HTTP Authorization (Basic) on /api/v1"],
        },
        "java_jar": {
            "is_java": True,
            "format": "spring_boot_jar",
            "class_count": 3,
            "java_versions": ["21"],
            "main_class": "org.springframework.boot.loader.launch.JarLauncher",
            "start_class": "com.example.App",
            "spring_boot_version": "3.3.4",
            "is_spring_boot": True,
            "is_java_agent": True,
            "manifest": {"Premain-Class": "com.example.Agent"},
            "sink_categories": ["command_execution", "deserialization", "jndi_lookup", "crypto"],
            "notable_dependencies": [{"name": "fastjson", "version": "1.2.80"}],
            "native_libs": ["BOOT-INF/lib/native/libdemo.so"],
        },
        "maldoc": {
            "is_delivery_artifact": True,
            "format": "lnk",
            "risk_level": "high",
            "has_macros": False,
            "lolbins": ["powershell"],
            "external_relations": [],
            "urls": ["https://lure.example.invalid/stage2.ps1"],
            "tracker": {"machine_id": "builder-win11", "mac_address": "de:ad:be:ef:12:34"},
        },
        "script_stager": {
            "is_script_artifact": True,
            "format": "batch",
            "language": "batch",
            "risk_level": "high",
            "decoded_layer_count": 2,
            "obfuscation_techniques": ["batch_env_slicing", "ps_encoded_command"],
            "behavior_categories": ["download_cradle", "persistence"],
            "lolbins": ["powershell"],
            "urls": ["https://stage2.example.invalid/sync/manifest.json"],
            "ips": ["198.51.100.88"],
            "embedded_payloads": [],
        },
        "minidump": {
            "is_minidump": True,
            "format": "minidump",
            "system_info": {"arch": "x86_64", "os_version": "10.0.22621"},
            "misc_info": {"pid": 4242},
            "exception": {"code_name": "STATUS_ACCESS_VIOLATION", "address_hex": "0x20000040000", "thread_id": 1337},
            "module_count": 2,
            "suspicious_modules": [{"name": "bench_stage_loader.dll", "path": r"C:\ProgramData\bench_stage_loader.dll"}],
            "rwx_regions": [{"base_address_hex": "0x20000040000", "protect": "PAGE_EXECUTE_READWRITE"}],
            "unbacked_exec_regions": [{"base_address_hex": "0x20000040000"}],
            "carved_payloads": [{"kind": "pe", "encoding": "xor_single_byte", "xor_key": "0x5a"}],
            "risk_level": "high",
        },
        "il2cpp": {
            "is_il2cpp_metadata": True,
            "is_flutter_snapshot": False,
            "encrypted_or_obfuscated": False,
            "format": "il2cpp_metadata",
            "metadata_version": 29,
            "counts": {"images": 2, "type_definitions": 3, "method_definitions": 3, "string_literals": 3},
            "user_assemblies": ["Assembly-CSharp.dll"],
            "suspicious_methods": ["Game.Net.AuthClient::DecryptConfig"],
            "urls": ["https://game-c2.example.invalid/api/v3/handshake"],
        },
        "win_dfir": {
            "is_windows_dfir": True,
            "artifact_type": "registry_hive",
            "format": "regf",
            "risk_level": "high",
            "registry": {"hive_name": "NTUSER.DAT", "keys_parsed": 10, "values_parsed": 2, "dirty_hive": False},
            "persistence_entries": [{"value_name": "BenchUpdater", "value_data": "stage_loader.exe"}],
            "execution_artifacts": [{"source": "userassist", "decoded_target": "stage_loader.exe"}],
            "lolbins": ["powershell"],
        },
        "shellcode": {
            "is_shellcode": True,
            "format": "shellcode_raw",
            "arch": "x64",
            "confidence": "high",
            "risk_level": "high",
            "techniques": ["peb_walk_x64", "getpc_call_pop", "winapi_hash_resolution", "xor_decoder_stub"],
            "resolved_apis": [{"api": "VirtualAlloc", "dll": "kernel32.dll", "algorithm": "ror13_msf"}],
            "resolved_api_names": ["VirtualAlloc"],
            "decoder_stubs": [{"operation": "xor", "key": "0x5a"}],
        },
    }

    from reverselab_core.plugins import get_builtin_adapters

    assert set(synthetic_findings) == {p.name for p in get_builtin_adapters()}

    for source_label, dirs in (("repo", kb_board_dirs(ROOT)), ("bundled", bundled_kb_board_dirs())):
        for adapter_name, findings in synthetic_findings.items():
            signals, _claims, _actions = _mine_signals_and_claims(adapter_name, findings)
            assert signals, f"{adapter_name} emitted no signals"
            for sig in signals:
                hits, err = search_board_dir(sig["query"], sig["board"], dirs[sig["board"]])
                assert not err, f"{source_label} KB search error for {adapter_name}/{sig['category']}: {err}"
                assert hits, f"{source_label} KB miss for {adapter_name}/{sig['category']}: ({sig['board']}, {sig['query']!r})"


def test_re_loop_ingests_wasm_and_pcap_unknowns_and_fat_macho_and_error_status(
    tmp_path: Path, monkeypatch
) -> None:
    import struct

    from reverselab_core import re_loop
    from reverselab_core.plugins import AdapterPlugin
    from reverselab_core.re_loop import _runner as re_runner
    from reverselab_core.re_loop._signals import _mine_signals_and_claims

    ws = tmp_path / "ws"
    ws.mkdir()

    # 1. WASM unknowns are ingested into the case ledger (not silently dropped)
    wasm_file = tmp_path / "mini.wasm"
    wasm_file.write_bytes(b"\x00asm\x01\x00\x00\x00")
    wasm_res = re_loop.run_autonomous_re_loop(
        wasm_file, workspace_root=ws, repo_root=ROOT, include_entry_points=False
    )
    assert wasm_res["ledger_counts"]["unknowns"]["open"] >= 2

    # 2. Truncated PCAP unknowns are ingested into the case ledger
    pcap_file = tmp_path / "trunc.pcap"
    pcap_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    trunc_pkt = struct.pack("<IIII", 1, 0, 100, 100)  # missing packet bytes -> truncated=True
    pcap_file.write_bytes(pcap_hdr + trunc_pkt)
    pcap_res = re_loop.run_autonomous_re_loop(
        pcap_file, workspace_root=ws, repo_root=ROOT, include_entry_points=False
    )
    assert pcap_res["ledger_counts"]["unknowns"]["open"] >= 1

    # 3. Multi-slice Fat Mach-O aggregates encryption/entitlements from non-primary slice
    fat_findings = {
        "format": "macho_fat",
        "archs": ["arm64", "arm64e"],
        "primary": {
            "hardening": {"pie": True, "code_signed": True},
            "encryption": {"encrypted": False, "cryptid": 0},
            "dangerous_entitlements": [],
            "has_objc": False,
            "has_swift": False,
        },
        "slices": [
            {
                "hardening": {"pie": True, "code_signed": True},
                "encryption": {"encrypted": False, "cryptid": 0},
                "dangerous_entitlements": [],
                "has_objc": False,
                "has_swift": False,
            },
            {
                "hardening": {"pie": True, "code_signed": True},
                "encryption": {"encrypted": True, "cryptid": 1},
                "dangerous_entitlements": ["com.apple.security.get-task-allow"],
                "has_objc": True,
                "has_swift": False,
            },
        ],
    }
    macho_sigs, _macho_claims, macho_actions = _mine_signals_and_claims("macho", fat_findings)
    sig_cats = {s["category"] for s in macho_sigs}
    assert {"encryption", "entitlements"} <= sig_cats
    assert any("ObjC/Swift" in a for a in macho_actions)

    # 4. Partial adapter failure never marks loop status as DONE
    ok_plugin = AdapterPlugin(
        name="ok_dummy",
        description="ok",
        version="1.0",
        formats=(),
        inspect_fn=lambda _p: {"sha256": "0" * 64, "unknowns": []},
        source="test",
    )

    def _boom(_p: Path) -> dict[str, object]:
        raise RuntimeError("adapter crash")

    err_plugin = AdapterPlugin(
        name="err_dummy",
        description="err",
        version="1.0",
        formats=(),
        inspect_fn=_boom,
        source="test",
    )
    monkeypatch.setattr(
        re_runner,
        "discover_adapter_plugins",
        lambda **_kw: {"plugins": {"ok_dummy": ok_plugin, "err_dummy": err_plugin}, "loaded": [], "errors": []},
    )
    dummy_bin = tmp_path / "dummy.bin"
    dummy_bin.write_bytes(b"hello")
    err_res = re_runner.run_autonomous_re_loop(
        dummy_bin,
        workspace_root=ws,
        repo_root=ROOT,
        adapters=["ok_dummy", "err_dummy"],
        include_entry_points=False,
    )
    assert err_res["status"] == "CONTINUE"


def test_re_loop_detects_stdlib_only_rust_pe_without_cargo_paths(tmp_path: Path):
    # Mimics a real minimal rustc 1.100 PE binary with zero Cargo deps and no "rustc X.Y.Z" banner
    sample = tmp_path / "minimal_rust.exe"
    sample.write_bytes(
        b"MZ"
        + b"\x00" * 128
        + b"RUST_BACKTRACE\x00fatal runtime error:\x00"
        + b"/rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library/core/src/fmt/mod.rs\x00"
    )
    res = run_autonomous_re_loop(sample, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res["planned_adapters"] == ["pe", "rust"]
    assert res["board"] == "windows"


def test_re_loop_routes_go_kb_for_go_wasm_hint(tmp_path: Path):
    from reverselab_core.re_loop._signals import _mine_signals_and_claims, _route_kb_signals

    findings = {
        "is_wasm": True,
        "version": 1,
        "defined_function_count": 2,
        "import_count": 1,
        "export_count": 1,
        "has_debug_info": False,
        "runtime_hints": ["wasi", "go"],
        "high_entropy_sections": [],
        "interesting_exports": ["_start"],
    }
    signals, _claims, _actions = _mine_signals_and_claims("wasm", findings)
    routed = _route_kb_signals(signals, ROOT)
    assert any(h["id"] == "go-binary" for h in routed)


def test_plan_adapters_deep_scans_past_2mib_for_rust_and_go(tmp_path: Path) -> None:
    from reverselab_core.plugins import get_builtin_adapters
    from reverselab_core.re_loop._planner import _plan_adapters

    plugins = {p.name: p for p in get_builtin_adapters()}
    pad = b"\x00" * (2 * 1024 * 1024 + 128 * 1024)

    rust_pe = tmp_path / "large_rust.exe"
    rust_pe.write_bytes(
        b"MZ" + pad + b"RUST_BACKTRACE\x00fatal runtime error:\x00" + b"\x00" * (128 * 1024)
    )
    assert _plan_adapters(rust_pe, plugins) == ["pe", "rust"]

    go_pe = tmp_path / "large_go.exe"
    go_pe.write_bytes(
        b"MZ" + pad + b"\xff Go buildinf:\x08\x02" + b"\x00" * (128 * 1024)
    )
    assert _plan_adapters(go_pe, plugins) == ["pe", "go"]


def test_re_loop_signals_surface_xapk_codedirectory_and_delay_imports() -> None:
    from reverselab_core.re_loop._signals import _mine_signals_and_claims

    _sigs, xapk_claims, _acts = _mine_signals_and_claims(
        "apk",
        {
            "format": "xapk",
            "manifest": {"package": "com.example.split"},
            "split_apks": ["base.apk", "config.arm64_v8a.apk"],
            "abis": ["arm64-v8a"],
        },
    )
    assert any("XAPK split bundle" in c["text"] and "splits=2" in c["text"] for c in xapk_claims)

    _sigs, macho_claims, _acts = _mine_signals_and_claims(
        "macho",
        {
            "format": "macho",
            "archs": ["arm64"],
            "primary": {
                "hardening": {"pie": True, "code_signed": True, "adhoc_signed": True, "hardened_runtime": False},
                "code_signature": {"signing_id": "a.out"},
            },
        },
    )
    assert any(
        "adhoc=True" in c["text"] and "hardened_runtime=False" in c["text"] and "signing_id=a.out" in c["text"]
        for c in macho_claims
    )

    _sigs, pe_claims, pe_actions = _mine_signals_and_claims(
        "pe",
        {
            "is_pe": True,
            "arch": "x86_64",
            "bits": 64,
            "section_count": 4,
            "imphash": "deadbeef",
            "is_managed": False,
            "delay_import_count": 3,
            "suspicious_imports": {"network": ["WinHttpSendRequest"]},
        },
    )
    assert any("delay_imports=3" in c["text"] for c in pe_claims)
    assert any("delay-loaded DLL" in a for a in pe_actions)


def test_re_loop_apk_routes_flutter_and_webview_signals() -> None:
    from reverselab_core.re_loop._signals import _mine_signals_and_claims, _route_kb_signals

    fl_sigs, fl_claims, fl_actions = _mine_signals_and_claims(
        "apk",
        {
            "format": "apk",
            "manifest": {"package": "com.example.flutterapp"},
            "frameworks": [{"name": "Flutter", "matched_indicators": ["libflutter.so", "libapp.so"]}],
        },
    )
    assert any("Flutter (Dart AOT)" in c["text"] for c in fl_claims)
    assert any("blutter" in a for a in fl_actions)
    fl_routed = _route_kb_signals(fl_sigs, ROOT)
    assert any(h["id"] == "flutter-dart-aot" for h in fl_routed)

    wv_sigs, _wv_claims, wv_actions = _mine_signals_and_claims(
        "apk",
        {
            "format": "apk",
            "manifest": {"package": "com.example.hybrid"},
            "frameworks": [],
            "dex_files": [
                {
                    "name": "classes.dex",
                    "valid_dex": True,
                    "sample_classes": ["Lcom/example/hybrid/BridgeWebView;"],
                    "interesting_strings": ["addJavascriptInterface"],
                }
            ],
        },
    )
    assert any("JavascriptInterface" in a for a in wv_actions)
    wv_routed = _route_kb_signals(wv_sigs, ROOT)
    assert any(h["id"] == "webview-jsbridge" for h in wv_routed)

