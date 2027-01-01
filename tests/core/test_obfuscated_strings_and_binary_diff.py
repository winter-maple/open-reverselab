"""Comprehensive tests for v3.12 obfuscated string extraction, native binary diff, CLI & MCP integration."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
import yaml

from reverselab_core import cli
from reverselab_core.bench.fixtures import (
    build_apk_fixture,
    build_elf64_fixture,
    build_pe_dotnet_ecma335_fixture,
    build_pe_dotnet_fixture,
    build_pe_obfuscated_strings_fixture,
    build_pe_rsrc_authenticode_fixture,
    build_script_stager_fixture,
)
from reverselab_core.binary_diff import diff_binary_artifacts, render_binary_diff_markdown
from reverselab_core.ioc import extract_iocs_from_artifact, render_sigma_stub, render_yara_stub
from reverselab_core.strings_extract import (
    build_ioc_payload_from_strings_result,
    extract_obfuscated_strings,
    extract_obfuscated_strings_bytes,
)


def _rol_byte(val: int, shift: int) -> int:
    return (((val << shift) & 0xFF) | (val >> (8 - shift))) & 0xFF


def test_obfuscated_strings_recovers_stack_xor_rolling_add_rol_b64_hex_and_configs():
    blob = bytearray(b"\x00" * 32)

    # 1) x64 stack string via mov dword [rbp-0x30 + i*4], imm32
    stack_url = b"https://stack-a.example.invalid/cmd\x00"
    for idx in range(0, len(stack_url), 4):
        disp = (-0x30 + idx) & 0xFF
        blob += bytes([0xC7, 0x45, disp]) + stack_url[idx : idx + 4]
    blob += b"\x00" * 24

    # 2) x64 movabs rax, imm64 + mov [rsp+disp8], rax (two 8-byte chunks)
    movabs_str = b"VirtualAllocEx\x00\x00"
    blob += b"\x48\xb8" + movabs_str[:8] + b"\x48\x89\x44\x24\x20"
    blob += b"\x48\xb8" + movabs_str[8:16] + b"\x48\x89\x44\x24\x28"
    blob += b"\x00" * 24

    # 3) UTF-16LE stack string via 66 C7 45 disp8 imm16
    wide_stack = "cmd.exe /c whoami\x00".encode("utf-16le")
    for idx in range(0, len(wide_stack), 2):
        disp = (-0x60 + idx) & 0xFF
        blob += bytes([0x66, 0xC7, 0x45, disp]) + wide_stack[idx : idx + 2]
    blob += b"\x00" * 24

    # 4) x86 push imm32 sequence (pushed in reverse order, NUL-terminated)
    push_str = b"Global\\PushMtx\x00\x00"
    for idx in range(len(push_str) - 4, -1, -4):
        blob += b"\x68" + push_str[idx : idx + 4]
    blob += b"\x00" * 24

    # 5) Single-byte XOR (0x42) ASCII + zero padding guard (must NOT bleed 'BBBB...' from raw 0x00)
    xor_plain = b"https://alice:topsecret@xor-one.example.invalid/gate"
    blob += bytes(b ^ 0x42 for b in xor_plain) + (b"\x00" * 32)

    # 6) Single-byte XOR (0x33) UTF-16LE without explicit crib (frequency-recovered!)
    utf16_plain = "CustomImplantBeaconV9".encode("utf-16le")
    blob += bytes(b ^ 0x33 for b in utf16_plain) + (b"\x00" * 32)

    # 7) Repeating 4-byte rolling XOR (b"R0l!") JSON config
    roll_cfg = json.dumps(
        {"c2_url": "https://roll.example.invalid/c2", "sleep": 30, "mutex": "Global\\RollMtx"},
        separators=(",", ":"),
    ).encode("ascii")
    rkey = b"R0l!"
    blob += bytes(b ^ rkey[i % len(rkey)] for i, b in enumerate(roll_cfg)) + (b"\x00" * 32)

    # 8) Single-byte ADD (+0x09)
    add_plain = b"HKEY_LOCAL_MACHINE\\SOFTWARE\\BenchApp\\Config\x00"
    blob += bytes((b + 9) & 0xFF for b in add_plain) + (b"\x00" * 24)

    # 9) Bitwise ROL (+3 bits)
    rol_plain = b"https://rol-stage.example.invalid/pkg\x00"
    blob += bytes(_rol_byte(b, 3) for b in rol_plain) + (b"\x00" * 24)

    # 10) Inline Base64 (prefixed with `cfg=`) + Inline Hex
    blob += b"cfg=" + base64.b64encode(b"https://b64.example.invalid/drop") + b"\x00"
    blob += b"hex=" + b"https://hex.example.invalid/bin".hex().encode("ascii") + b"\x00"

    res = extract_obfuscated_strings_bytes(bytes(blob), filename="multi_obf.bin")
    stack_vals = {it["value"] for it in res["stack_strings"]}
    assert "https://stack-a.example.invalid/cmd" in stack_vals
    assert "VirtualAllocEx" in stack_vals
    assert "cmd.exe /c whoami" in stack_vals
    assert "Global\\PushMtx" in stack_vals

    obf_by_method: dict[str, list[dict[str, object]]] = {}
    for it in res["obfuscated_strings"]:
        obf_by_method.setdefault(str(it["method"]), []).append(it)

    # Single-byte XOR redacted credentials and did not bleed zero-padding bytes
    xor_vals = [str(it["value"]) for it in obf_by_method.get("xor", [])]
    assert any("https://[REDACTED]@xor-one.example.invalid/gate" in v for v in xor_vals)
    assert not any("topsecret" in v for v in xor_vals)
    assert not any("BBBBBB" in v for v in xor_vals)
    assert any("CustomImplantBeaconV9" in v for v in xor_vals)

    # Rolling XOR recovered exact key & JSON config
    roll_items = obf_by_method.get("xor_rolling", [])
    assert roll_items
    assert any(it.get("key") == rkey.hex() and it.get("key_ascii") == "R0l!" for it in roll_items)
    assert any(
        cfg["format"] == "json" and cfg["fields"].get("c2_url") == "https://roll.example.invalid/c2"
        for cfg in res["recovered_configs"]
    )

    # ADD & ROL recovered cleanly
    assert any("HKEY_LOCAL_MACHINE\\SOFTWARE\\BenchApp\\Config" in str(it["value"]) for it in obf_by_method.get("add", []))
    assert any("https://rol-stage.example.invalid/pkg" in str(it["value"]) for it in obf_by_method.get("rol", []))

    # Inline Base64 & Hex decoded cleanly
    enc_vals = {(it["method"], it["value"]) for it in res["encoded_strings"]}
    assert ("base64", "https://b64.example.invalid/drop") in enc_vals
    assert ("hex", "https://hex.example.invalid/bin") in enc_vals

    # IOC bridge builds valid reverselab-ioc-v1 + YARA/Sigma
    ioc_payload = build_ioc_payload_from_strings_result(res)
    assert ioc_payload["export_schema"] == "reverselab-ioc-v1"
    urls = {it["value"] for it in (ioc_payload["categories"].get("urls") or [])}
    assert "https://stack-a.example.invalid/cmd" in urls
    assert "https://roll.example.invalid/c2" in urls
    assert "https://b64.example.invalid/drop" in urls
    assert "https://hex.example.invalid/bin" in urls
    yara_text = render_yara_stub(ioc_payload)
    sigma_text = render_sigma_stub(ioc_payload)
    assert "rule " in yara_text and "condition:" in yara_text
    parsed_sigma = list(yaml.safe_load_all(sigma_text))
    assert any(isinstance(doc, dict) and doc.get("detection") for doc in parsed_sigma)


def test_obfuscated_strings_adversarial_fast_and_high_entropy_unknown():
    # High-entropy pseudo-random blob (no light obfuscation) should finish fast and record unknown
    rng_blob = bytes(((i * 131 + 17) ^ ((i >> 3) * 73)) & 0xFF for i in range(65536))
    t0 = time.perf_counter()
    res = extract_obfuscated_strings_bytes(rng_blob, filename="packed.bin")
    elapsed = time.perf_counter() - t0
    assert elapsed < 3.0
    assert res["counts"]["obfuscated_strings"] == 0
    assert any(u.get("scope") == "high_entropy_cipher" for u in res["unknowns"])

    # Boolean type guards reject bool for int/bool args
    with pytest.raises(ValueError, match="integers"):
        extract_obfuscated_strings_bytes(b"hello", min_length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="boolean"):
        extract_obfuscated_strings_bytes(b"hello", enable_xor=1)  # type: ignore[arg-type]


def test_native_binary_diff_pe_elf_cross_format_and_identical(tmp_path: Path):
    # 1) PE v1 -> v2 with resources masquerade, autoElevate, Authenticode bloat
    pe_v1 = tmp_path / "app_v1.exe"
    pe_v2 = tmp_path / "app_v2.exe"
    pe_v1.write_bytes(build_pe_dotnet_fixture())
    pe_v2.write_bytes(build_pe_rsrc_authenticode_fixture())
    d_pe = diff_binary_artifacts(pe_v1, pe_v2, include_entry_points=False)
    assert d_pe["schema"] == "reverselab-binary-diff-v1"
    assert d_pe["identical_bytes"] is False
    assert d_pe["risk_delta"] == "increased"
    assert d_pe["evidence_id"].startswith("ev_bdiff_")
    cats = {h["category"] for h in d_pe["highlights"]}
    assert {"version_masquerade", "uac_auto_elevate", "suspicious_resource", "authenticode_anomaly"} <= cats
    assert any(u["scope"] == "function_body_diff" for u in d_pe["unknowns"])
    md = render_binary_diff_markdown(d_pe)
    assert "# Binary Structural Diff:" in md and "version_masquerade" in md

    # 2) Identical bytes -> risk_delta == "unchanged"
    d_same = diff_binary_artifacts(pe_v1, pe_v1, include_entry_points=False)
    assert d_same["identical_bytes"] is True
    assert d_same["risk_delta"] == "unchanged"

    # 3) ELF checksec security regression detection
    elf_hard = tmp_path / "hard.elf"
    elf_weak = tmp_path / "weak.elf"
    elf_hard.write_bytes(
        build_elf64_fixture(pie=True, full_relro=True, relro=True, nx=True, canary=True, fortify=True, stripped=False)
    )
    elf_weak.write_bytes(
        build_elf64_fixture(pie=False, full_relro=False, relro=False, nx=False, canary=False, fortify=False, stripped=True)
    )
    d_elf = diff_binary_artifacts(elf_hard, elf_weak, include_entry_points=False)
    assert d_elf["risk_delta"] == "increased"
    assert any(h["category"] == "checksec_regression" for h in d_elf["highlights"])
    assert d_elf["structural_diff"]["checksec_changes"]["nx"] == {"before": True, "after": False}

    # 4) Cross-format comparison records explicit unknown instead of crashing
    apk_f = tmp_path / "app.apk"
    apk_f.write_bytes(build_apk_fixture())
    d_cross = diff_binary_artifacts(pe_v1, apk_f, include_entry_points=False)
    assert any(u["scope"] == "cross_adapter_comparison" for u in d_cross["unknowns"])
    assert any(h["category"] == "format_changed" for h in d_cross["highlights"])

    # 5) Script stager diff
    sc1 = tmp_path / "s1.bat"
    sc2 = tmp_path / "s2.bat"
    sc1.write_bytes(b"@echo off\r\necho hello\r\n")
    sc2.write_bytes(build_script_stager_fixture())
    d_sc = diff_binary_artifacts(sc1, sc2, include_entry_points=False)
    assert d_sc["risk_delta"] == "increased"
    assert d_sc["ioc_diff"]["added_total"] >= 1


def test_cli_strings_diff_binary_and_ioc_obfuscated_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    sample = tmp_path / "implant.exe"
    sample.write_bytes(build_pe_obfuscated_strings_fixture())

    ioc_out = tmp_path / "obf_iocs.json"
    yara_out = tmp_path / "obf.yar"
    sigma_out = tmp_path / "obf.yml"

    # 1) `open-reverselab strings` with --ioc/--yara/--sigma/--case/--json
    direct_res = extract_obfuscated_strings(sample)
    assert direct_res["file_size"] == sample.stat().st_size
    assert direct_res["counts"]["obfuscated_strings"] >= 3

    rc = cli.main(
        [
            "strings",
            str(sample),
            "--ioc",
            str(ioc_out),
            "--yara",
            str(yara_out),
            "--sigma",
            str(sigma_out),
            "--case",
            "v312-cli",
            "--root",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc == 0
    s_out = json.loads(capsys.readouterr().out)
    assert s_out["evidence_id"].startswith("ev_str_")
    assert s_out["counts"]["recovered_configs"] >= 1
    assert ioc_out.is_file() and yara_out.is_file() and sigma_out.is_file()
    assert s_out["case_attachment"]["case"] == "v312-cli"

    # Guard: refusing to overwrite input file with --ioc
    rc_ow = cli.main(["strings", str(sample), "--ioc", str(sample), "--json"])
    assert rc_ow == 2
    assert "error" in json.loads(capsys.readouterr().out)

    # 2) `open-reverselab ioc --obfuscated` merges obfuscated URLs into single-sample PE IOC payload
    #    preserving source_schema and granular `obfuscated_string` provenance (not campaign.v1)
    rc_ioc = cli.main(["ioc", str(sample), "--obfuscated", "--json"])
    assert rc_ioc == 0
    ioc_data = json.loads(capsys.readouterr().out)
    assert ioc_data["obfuscated_strings_included"] is True
    assert ioc_data["source_schema"] == "reverselab.adapter.pe.v1"
    assert "merged_sample_count" not in ioc_data
    url_entries = {it["value"]: it for it in (ioc_data["categories"].get("urls") or [])}
    assert "https://xor-gate.example.invalid/beacon" in url_entries
    assert "https://roll-cfg.example.invalid/sync" in url_entries
    assert any(
        s.get("source_type") == "obfuscated_string"
        for s in url_entries["https://roll-cfg.example.invalid/sync"]["sources"]
    )

    # Verify RT_VERSION FileVersion (3.1.4.159) is NOT flagged as IPv4 IOC or false-positive `network` tag
    v2_rsrc = tmp_path / "rsrc_only.exe"
    v2_rsrc.write_bytes(build_pe_rsrc_authenticode_fixture())
    v2_str = extract_obfuscated_strings(v2_rsrc)
    assert "ipv4s" not in v2_str["extracted_iocs"]
    v2_ioc = extract_iocs_from_artifact(v2_rsrc, include_obfuscated=True)
    assert "ipv4s" not in v2_ioc["categories"]
    assert "network" not in v2_ioc["behavior_tags"]

    # Verify human-readable `strings` prints static count, clean methods, and rolling key ASCII
    assert cli.main(["strings", str(sample)]) == 0
    hr_str = capsys.readouterr().out
    assert "static=" in hr_str and "methods:" in hr_str and "'K3y!'" in hr_str

    # Verify hyphen/slash KB query hits `obfuscated-strings-config` at #1
    assert cli.main(["kb", "--board", "pe-reverse", "--limit", "3", "obfuscated-strings/C2-config", "--json"]) == 0
    kb_out = json.loads(capsys.readouterr().out)
    assert kb_out["hits"][0]["id"] == "obfuscated-strings-config"

    # Also test feeding `strings --json` output into `extract_iocs_from_artifact`
    str_json_file = tmp_path / "strings_out.json"
    str_json_file.write_text(json.dumps(s_out), encoding="utf-8")
    from_str_ioc = extract_iocs_from_artifact(str_json_file)
    assert from_str_ioc["export_schema"] == "reverselab-ioc-v1"
    assert from_str_ioc["counts"]["total_iocs"] >= 4

    # 3) Upgraded `open-reverselab diff` auto-dispatches raw binaries + exports Markdown + attaches to case
    v1 = tmp_path / "v1.exe"
    v2 = tmp_path / "v2.exe"
    v1.write_bytes(build_pe_dotnet_ecma335_fixture())
    v2.write_bytes(build_pe_rsrc_authenticode_fixture())
    rep_path = tmp_path / "diff_report.md"

    rc_diff = cli.main(
        [
            "diff",
            str(v1),
            str(v2),
            "--report",
            str(rep_path),
            "--case",
            "v312-cli",
            "--root",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc_diff == 0
    d_out = json.loads(capsys.readouterr().out)
    assert d_out["diff_mode"] == "binary"
    assert d_out["risk_delta"] == "increased"
    assert rep_path.is_file()
    assert "# Binary Structural Diff:" in rep_path.read_text(encoding="utf-8")
    assert d_out["case_attachment"]["case"] == "v312-cli"

    # Guard: refusing to overwrite input file with --report
    rc_ow_diff = cli.main(["diff", str(v1), str(v2), "--report", str(v2), "--json"])
    assert rc_ow_diff == 2
    assert "error" in json.loads(capsys.readouterr().out)

    # Human-readable `diff` prints sections, pe_resources, authenticode & unknowns directly
    assert cli.main(["diff", str(v1), str(v2)]) == 0
    hr_diff = capsys.readouterr().out
    assert "sections:" in hr_diff
    assert "pe_resources:" in hr_diff
    assert "unknowns (" in hr_diff and "function_body_diff" in hr_diff


def test_mcp_extract_obfuscated_strings_and_diff_binary_artifacts_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import evidence_views, ioc_extract, native_formats, sigma_stub, yara_stub

    ioc_dir = tmp_path / "exports" / "windows" / "iocs"
    yara_dir = tmp_path / "exports" / "windows" / "yara"
    sigma_dir = tmp_path / "exports" / "windows" / "sigma"
    for sub in (
        tmp_path / "samples",
        ioc_dir,
        yara_dir,
        sigma_dir,
        tmp_path / "exports" / "evidence",
        tmp_path / "reports" / "general",
        tmp_path / "cases",
    ):
        sub.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(mcp_config, "YARA_EXPORTS_DIR", yara_dir)
    monkeypatch.setattr(mcp_config, "SIGMA_EXPORTS_DIR", sigma_dir)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", (tmp_path.resolve(),))
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")
    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", yara_dir)
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", sigma_dir)

    s_obf = tmp_path / "samples" / "implant.exe"
    s_v1 = tmp_path / "samples" / "v1.exe"
    s_v2 = tmp_path / "samples" / "v2.exe"
    s_obf.write_bytes(build_pe_obfuscated_strings_fixture())
    s_v1.write_bytes(build_pe_dotnet_fixture())
    s_v2.write_bytes(build_pe_rsrc_authenticode_fixture())

    # 1) MCP extract_obfuscated_strings -> refine_ioc_sources -> make_yara_stub / make_sigma_stub
    str_res = native_formats.extract_obfuscated_strings(str(s_obf), write_ioc_json=True)
    assert str_res["ok"] is True
    assert str_res["evidence_id"].startswith("ev_")
    assert str_res["ioc_json_path"] and Path(str_res["ioc_json_path"]).is_file()
    assert str_res["counts"]["recovered_configs"] >= 1

    refined = ioc_extract.refine_ioc_sources(str_res["ioc_json_path"])
    refined_payload = json.loads(Path(refined["json_path"]).read_text(encoding="utf-8"))
    assert refined_payload["export_schema"] == "reverselab-ioc-refined-v1"
    assert refined["counts"]["static_confirmed"] >= 4
    assert refined["counts"]["other"] == 0
    yara_res = yara_stub.make_yara_stub(str(s_obf), ioc_json_path=refined["json_path"])
    assert Path(yara_res["rule_path"]).is_file()
    sigma_res = sigma_stub.make_sigma_stub(str(s_obf), ioc_json_path=refined["json_path"])
    assert Path(sigma_res["yaml_path"]).is_file()
    str_view = evidence_views.inspect_analysis_view(source_ref=str(str_res["evidence_id"]), facet="obfuscated_strings")
    assert str_view["total_available"] >= 3

    # 2) MCP diff_binary_artifacts -> evidence_ledger + inspect_analysis_view + write_report
    diff_res = native_formats.diff_binary_artifacts(str(s_v1), str(s_v2), write_report=True)
    assert diff_res["ok"] is True
    assert diff_res["risk_delta"] == "increased"
    assert diff_res["evidence_id"].startswith("ev_")
    assert diff_res["report_path"] and Path(diff_res["report_path"]).is_file()
    diff_view = evidence_views.inspect_analysis_view(source_ref=str(diff_res["evidence_id"]), facet="highlights")
    assert diff_view["total_available"] >= 4
