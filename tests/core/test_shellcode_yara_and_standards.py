"""Comprehensive unit, adversarial, CLI, and MCP tests for v3.14.0 features:
  - Zero-dependency raw shellcode / PIC static analyzer (x86/x64/ARM64, WinAPI hashes, decoder stubs)
  - Zero-dependency offline YARA-lite parser, validator, matcher & rule self-verifier
  - Industry-standard STIX 2.1 Bundle & SARIF 2.1.0 exporters (core, CLI & MCP)
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
from pathlib import Path

import pytest

from reverselab_core import cli
from reverselab_core.adapters.shellcode import (
    compute_winapi_hash,
    inspect_shellcode,
    inspect_shellcode_bytes,
    is_shellcode_bytes,
)
from reverselab_core.bench.fixtures import (
    build_pe_dotnet_fixture,
    build_shellcode_pic_fixture,
    build_yara_verify_pe_fixture,
)
from reverselab_core.binary_diff import diff_binary_artifacts
from reverselab_core.case_ledger import attach_evidence, upsert_claim
from reverselab_core.ioc import extract_iocs_from_artifact, render_yara_stub
from reverselab_core.manifest import build_base_manifest
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop
from reverselab_core.standards_export import SARIF_SCHEMA_URL, export_sarif_log, export_stix_bundle
from reverselab_core.yara_eval import evaluate_yara_bytes, parse_yara_rules, verify_yara_rule_file


def _create_dir_link(link_path: Path, target_dir: Path) -> bool:
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode == 0
        return False


def test_shellcode_x64_x86_arm64_winapi_hashes_and_decoder_stub(tmp_path: Path) -> None:
    # 1) x64 PIC fixture (PEB walk, GetPC, syscall, ROR13 MSF hashes, stack string, XOR 0x5A stub)
    sc64 = build_shellcode_pic_fixture()
    assert is_shellcode_bytes(sc64) is True
    res64 = inspect_shellcode_bytes(sc64, name="stage.sc")
    assert res64["is_shellcode"] is True
    assert res64["arch"] == "x64"
    assert res64["confidence"] == "high"
    assert res64["risk_level"] == "high"
    assert {"peb_walk_x64", "getpc_call_pop", "direct_syscall_x64", "winapi_hash_resolution", "xor_decoder_stub"} <= set(
        res64["techniques"]
    )
    assert {"VirtualAlloc", "LoadLibraryA", "WinHttpOpen", "WinHttpSendRequest"} <= set(res64["resolved_api_names"])
    assert "ror13_msf" in res64["hash_algorithms"]
    assert res64["decoder_stubs"][0]["key"] == "0x5a"
    assert "https://sc-stack.example.invalid/ping" in res64["stack_strings"]
    assert "https://sc-c2.example.invalid/stage3" in res64["urls"]
    assert any(u["scope"] == "shellcode_emulation" for u in res64["unknowns"])

    # Auto-detect extensionless shellcode without false-matching PE containers
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert len(builtins) == 18
    no_ext = tmp_path / "raw_pic_blob"
    no_ext.write_bytes(sc64)
    assert detect_adapter_for_file(no_ext, builtins) == builtins["shellcode"]
    assert is_shellcode_bytes(build_pe_dotnet_fixture()) is False
    assert is_shellcode_bytes(b"Hello plain text script without machine code\n" * 4) is False

    # 2) x86 shellcode with fs:[0x30] PEB walk, FPU GetPC, DJB2 & CRC32 & FNV-1a API hashes
    sc86 = bytearray(b"\x90" * 12)
    sc86 += b"\x64\xa1\x30\x00\x00\x00"  # mov eax, fs:[0x30]
    sc86 += b"\xd9\xee\xd9\x74\x24\xf4"  # fldz; fnstenv [esp-0xC]
    sc86 += b"\x68" + struct.pack("<I", compute_winapi_hash("CreateRemoteThread", "djb2"))
    sc86 += b"\x68" + struct.pack("<I", compute_winapi_hash("WriteProcessMemory", "crc32"))
    sc86 += b"\x68" + struct.pack("<I", compute_winapi_hash("VirtualProtect", "fnv1a"))
    res86 = inspect_shellcode_bytes(bytes(sc86), name="x86_pic.sc")
    assert res86["arch"] == "x86"
    assert {"peb_walk_x86", "getpc_fpu", "nop_sled", "winapi_hash_resolution"} <= set(res86["techniques"])
    assert {"CreateRemoteThread", "WriteProcessMemory", "VirtualProtect"} <= set(res86["resolved_api_names"])
    assert {"djb2", "crc32", "fnv1a"} <= set(res86["hash_algorithms"])

    # 3) ARM64 shellcode with aligned NOP sled + svc #0 + ret
    sc_arm = (b"\x1f\x20\x03\xd5" * 6) + b"\x01\x00\x00\xd4\xc0\x03\x5f\xd6"
    res_arm = inspect_shellcode_bytes(sc_arm, name="arm64.sc")
    assert res_arm["arch"] == "arm64"
    assert {"arm64_svc", "nop_sled_arm64"} <= set(res_arm["techniques"])

    # 4) Binary diff & re_loop integration on shellcode
    sc_v1 = tmp_path / "v1.sc"
    sc_v2 = tmp_path / "v2.sc"
    sc_v1.write_bytes(b"\x90" * 16 + b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00")
    sc_v2.write_bytes(sc64)
    bdiff = diff_binary_artifacts(sc_v1, sc_v2, include_entry_points=False)
    assert bdiff["risk_delta"] == "increased"
    assert "shellcode_resolved_apis" in {h["category"] for h in bdiff["highlights"]}

    loop_res = run_autonomous_re_loop(sc_v2, workspace_root=tmp_path, case_slug="sc-auto")
    assert "shellcode" in loop_res["planned_adapters"]
    assert any(h.get("id") == "shellcode-pic-api-hashing" for h in loop_res["kb_hits"])


def test_offline_yara_matcher_pe_imports_hex_xor_regex_and_dir_junction_safety(tmp_path: Path) -> None:
    # 1) Full round-trip: extract IOC from PE -> render_yara_stub -> evaluate_yara_bytes (pos hit, neg miss)
    pe_bytes = build_yara_verify_pe_fixture()
    pe_path = tmp_path / "target.exe"
    pe_path.write_bytes(pe_bytes)
    benign_path = tmp_path / "benign.txt"
    benign_path.write_text("Nothing malicious here.\n", encoding="utf-8")

    ioc_pl = extract_iocs_from_artifact(pe_path, include_entry_points=False)
    yara_text = render_yara_stub(ioc_pl)
    pos = evaluate_yara_bytes(yara_text, pe_bytes, filename="target.exe")
    neg = evaluate_yara_bytes(yara_text, benign_path.read_bytes(), filename="benign.txt")
    assert pos["syntax_valid"] is True
    assert pos["matched"] is True
    assert len(pos["matched_rules"]) == 1
    assert any(im["matched"] for im in pos["rules"][0]["evaluated_pe_imports"])
    assert neg["matched"] is False

    # 2) Rich YARA features: hex wildcards/jumps, wide+nocase, fullword, xor, regex, @/$ at/in, quantifiers
    custom_rule = """
    import "pe"
    /* multi-line comment */
    rule test_rich_features : malware test_tag {
      meta:
        author = "Open-ReverseLab"
        score = 95
        verified = true
      strings:
        $hex_pic = { 65 48 8B ?? 25 60 00 [0-4] E8 00 00 00 00 5? }
        $wide_str = "programdata" wide nocase
        $xor_c2 = "sc-c2.example" xor(0x50-0x60)
        $re_url = /https:\\/\\/sc-stack\\.[a-z]+\\.invalid/i
      condition:
        filesize < 1MB and ($hex_pic and ($xor_c2 or $re_url)) and not $wide_str
    }
    """
    parsed = parse_yara_rules(custom_rule)
    assert parsed["rules"][0]["tags"] == ["malware", "test_tag"]
    sc_eval = evaluate_yara_bytes(custom_rule, build_shellcode_pic_fixture(), filename="stage.sc")
    assert sc_eval["matched"] is True
    matched_ids = {s["id"] for s in sc_eval["rules"][0]["matched_strings"]}
    assert {"$hex_pic", "$xor_c2"} <= matched_ids

    # 3) Unsupported external module surfaces explicit unknown instead of silently passing
    ext_rule = 'import "cuckoo"\nrule r { condition: true }'
    ext_res = evaluate_yara_bytes(ext_rule, b"AAAA")
    assert any(u["scope"] == "yara_unsupported_module" for u in ext_res["unknowns"])

    # 4) Directory scan with junction protection
    scan_dir = tmp_path / "scan_root"
    scan_dir.mkdir()
    (scan_dir / "hit.exe").write_bytes(pe_bytes)
    (scan_dir / "miss.txt").write_text("clean", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret_hit.exe").write_bytes(pe_bytes)
    linked = _create_dir_link(scan_dir / "junc_escape", outside)

    yar_file = tmp_path / "rule.yar"
    yar_file.write_text(yara_text, encoding="utf-8")
    dir_res = verify_yara_rule_file(yar_file, scan_dir)
    assert dir_res["matched"] is True
    assert dir_res["matched_targets"] == 1
    assert [h["file"] for h in dir_res["hits"]] == ["hit.exe"]
    if linked:
        assert any(u["scope"] == "skipped_reparse_points" for u in dir_res["unknowns"])

    # 5) Invalid syntax fails fast; deep nesting fails closed with explicit error & unknown
    with pytest.raises(ValueError):
        parse_yara_rules('rule broken { strings: $a = "unterminated }')
    deep_res = evaluate_yara_bytes("rule deep { condition: " + ("(" * 80) + "true" + (")" * 80) + " }", b"x")
    assert deep_res["matched"] is False
    assert "depth" in deep_res["rules"][0]["error"]
    assert any(u["scope"] == "yara_condition_eval" for u in deep_res["unknowns"])


def test_stix_21_and_sarif_210_exporters_cli_and_mcp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    pe_file = tmp_path / "samples" / "target.exe"
    sc_file = tmp_path / "samples" / "stage.sc"
    pe_file.parent.mkdir(parents=True, exist_ok=True)
    pe_file.write_bytes(build_yara_verify_pe_fixture())
    sc_file.write_bytes(build_shellcode_pic_fixture())

    # 1) STIX 2.1 Bundle export directly from IOC payload
    ioc_pl = extract_iocs_from_artifact(pe_file, include_entry_points=False)
    stix = export_stix_bundle(ioc_pl)
    assert stix["type"] == "bundle"
    assert stix["id"].startswith("bundle--")
    types = {o["type"] for o in stix["objects"]}
    assert {"identity", "malware", "indicator", "relationship", "note"} <= types
    inds = [o for o in stix["objects"] if o["type"] == "indicator"]
    assert len(inds) >= 3
    assert any("yara-verify.example.invalid" in i["pattern"] for i in inds)
    # Standard Windows OS DLLs (kernel32.dll / winhttp.dll) must NOT be flagged as malicious-activity indicators
    assert not any("kernel32.dll" in i["pattern"].lower() or "winhttp.dll" in i["pattern"].lower() for i in inds)
    assert any(o["type"] == "relationship" and o["relationship_type"] == "indicates" for o in stix["objects"])

    # 2) SARIF 2.1.0 export from Case Ledger (confirmed + quarantined + open unknown + path hygiene)
    manifest = build_base_manifest(
        board="windows",
        case="sarif-case",
        name="sarif-case",
        slug="sarif-case",
        paths={"case_dir": "cases/sarif-case", "manifest": "cases/sarif-case/ai_manifest.json"},
        target={"sample": str(pe_file)},
    )
    attach_evidence(
        manifest,
        evidence_id="ev_sarif_01",
        summary="YARA rule self-verified",
        operation="verify_yara_rule",
        source="reverselab",
        artifact_path=str(pe_file),
        unknowns=[{"scope": "pe_decompilation", "detail": "Needs IDA/Ghidra"}],
    )
    upsert_claim(
        manifest,
        kind="hypothesis",
        action="add",
        text="C2 beacon confirmed",
        status="confirmed",
        evidence_ids=["ev_sarif_01"],
        confidence="high",
    )
    manifest["hypotheses"].append(
        {"id": "hyp_forged", "statement": "Forged unbacked claim", "status": "confirmed", "evidence_ids": []}
    )
    sarif = export_sarif_log(manifest)
    assert sarif["$schema"] == SARIF_SCHEMA_URL
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    assert run0["invocations"][0]["executionSuccessful"] is False  # 1 quarantined violation
    rule_ids = {r["ruleId"] for r in run0["results"]}
    assert {"RLAB-HYP-CONFIRMED", "RLAB-CLAIM-QUARANTINED", "RLAB-UNK-OPEN"} <= rule_ids
    # Absolute host paths must NOT leak into portable SARIF artifact URIs, and target basename is preferred
    for r in run0["results"]:
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert ":\\" not in uri and not uri.startswith("/")
        assert uri == "target.exe"

    # 3) CLI E2E: ioc --yara --verify-yara --stix -> yara -> case --report-sarif-out
    yar_out = tmp_path / "out.yar"
    stix_out = tmp_path / "out.stix.json"
    sarif_out = tmp_path / "out.sarif.json"
    assert (
        cli.main(
            [
                "ioc",
                str(pe_file),
                "--yara",
                str(yar_out),
                "--verify-yara",
                "--stix",
                str(stix_out),
                "--case",
                "cli-v314",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    ioc_cli = json.loads(capsys.readouterr().out)
    assert ioc_cli["yara_verification"]["matched"] is True
    assert ioc_cli["yara_verification"]["evaluated_pe_imports"]
    assert ioc_cli["yara_case_attachment"]["evidence_id"].startswith("ev_yara_")
    assert ioc_cli["stix_summary"]["indicator_count"] >= 3
    assert yar_out.is_file() and stix_out.is_file()
    yar_body = yar_out.read_text(encoding="utf-8")
    yar_strings_part = yar_body.split("condition:")[0].lower()
    assert '"kernel32.dll"' not in yar_strings_part and '"winhttp.dll"' not in yar_strings_part
    assert 'pe.imports("kernel32.dll"' in yar_body.lower()
    assert json.loads(stix_out.read_text(encoding="utf-8"))["type"] == "bundle"

    assert cli.main(["yara", str(yar_out), str(pe_file), "--case", "cli-v314", "--root", str(tmp_path)]) == 0
    yara_hr = capsys.readouterr().out
    assert "pe_imports=[" in yara_hr and "attached to case:" in yara_hr

    assert cli.main(["yara", str(yar_out), str(pe_file), "--case", "cli-v314", "--root", str(tmp_path), "--json"]) == 0
    yara_cli = json.loads(capsys.readouterr().out)
    assert yara_cli["matched"] is True and yara_cli["evidence_id"].startswith("ev_yara_")

    assert cli.main(["case", "cli-v314", "--root", str(tmp_path), "--report-sarif-out", str(sarif_out), "--json"]) == 0
    sarif_cli = json.loads(capsys.readouterr().out)
    assert Path(sarif_cli["sarif_report_path"]).is_file()
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    assert cli.main(["inspect", str(sc_file)]) == 0
    sc_hr = capsys.readouterr().out
    assert "shellcode:" in sc_hr and "VirtualAlloc" in sc_hr and "ror13_msf" in sc_hr and "0x5a" in sc_hr

    assert cli.main(["strings", str(sc_file), "--json"]) == 0
    sc_str_cli = json.loads(capsys.readouterr().out)
    assert sc_str_cli["artifact_format"] == "shellcode_raw"
    # Shellcode inspector deduplicates recovered_configs across raw scan and decoded tail
    sc_insp = inspect_shellcode(sc_file)
    assert len(sc_insp["recovered_configs"]) == 1

    # 4) MCP E2E: inspect_shellcode, verify_yara_rule, scan_sample_directory(write_stix=True), case_export_report(include_sarif=True)
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import case_ledger as mcp_case
    from reverselab_mcp.tools import native_formats as mcp_native

    for sub in ("cases", "reports", "exports/windows/iocs", "exports/evidence", "exports/misc/audit"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "EXPORTS_DIR", tmp_path / "exports")
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", (tmp_path.resolve(),))
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")

    m_sc = mcp_native.inspect_shellcode(str(sc_file))
    assert m_sc["ok"] is True and m_sc["arch"] == "x64" and "VirtualAlloc" in (m_sc["resolved_api_names"] or [])

    m_yara = mcp_native.verify_yara_rule(str(yar_out), str(pe_file))
    assert m_yara["ok"] is True and m_yara["matched"] is True

    m_scan = mcp_native.scan_sample_directory(str(tmp_path / "samples"), write_stix=True)
    assert m_scan["ok"] is True and m_scan["stix_json_path"] and Path(m_scan["stix_json_path"]).is_file()

    mcp_case.case_state(case="mcp-sarif", board="windows", create=True)
    m_exp = mcp_case.case_export_report(case="mcp-sarif", include_html=True, include_sarif=True)
    assert m_exp["ok"] is True and m_exp["sarif_report_path"] and Path(m_exp["sarif_report_path"]).is_file()
