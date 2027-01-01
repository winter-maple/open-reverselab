"""Tests for universal artifact IOC extraction, junction-safe batch scan, MCP scan_sample_directory & CLI crypto solver."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from reverselab_core.batch_scan import render_campaign_markdown, scan_directory
from reverselab_core.bench.fixtures import (
    build_campaign_pcapng_fixture,
    build_frida_hmac_trace_fixture,
    build_lnk_delivery_fixture,
    build_pe_dotnet_ecma335_fixture,
    build_script_stager_fixture,
)
from reverselab_core.cli import main as cli_main
from reverselab_core.crypto_solve import _rc4_crypt, render_crypto_replay_script, solve_crypto_trace_file
from reverselab_core.ioc import (
    IOC_EXPORT_SCHEMA,
    extract_iocs_from_artifact,
    render_sigma_stub,
    render_yara_stub,
)
from reverselab_mcp import config as mcp_config
from reverselab_mcp import evidence_ledger
from reverselab_mcp import paths as mcp_paths
from reverselab_mcp.errors import ToolError
from reverselab_mcp.tools import evidence_views, ioc_extract, native_formats, sigma_stub, yara_stub


def test_direct_artifact_ioc_yara_sigma_for_pe_script_pcap_and_adapter_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Raw .NET ECMA-335 PE -> extracts #US URL & ImplMap P/Invoke APIs directly
    pe_path = tmp_path / "bench_dotnet_ecma335.exe"
    pe_path.write_bytes(build_pe_dotnet_ecma335_fixture())
    pe_ioc = extract_iocs_from_artifact(pe_path, include_entry_points=False)
    assert pe_ioc["export_schema"] == IOC_EXPORT_SCHEMA
    assert pe_ioc["artifact_format"] == "pe"
    assert any(it["value"] == "https://license.example.invalid/v2/check" for it in pe_ioc["categories"]["urls"])
    assert {"VirtualAlloc", "WinHttpSendRequest"} <= {it["name"] for it in pe_ioc["top_imports"]}
    pe_yara = render_yara_stub(pe_ioc)
    # P/Invoke-only .NET assemblies must NOT emit unmatchable pe.imports() clauses;
    # instead they match MZ magic + #US URLs & P/Invoke API strings directly.
    assert "uint16(0) == 0x5A4D" in pe_yara and "pe.imports(" not in pe_yara
    assert "VirtualAlloc" in pe_yara and "WinHttpSendRequest" in pe_yara

    # 2. Raw Batch/PowerShell script stager -> non-PE YARA + LOLBin CommandLine Sigma rule
    bat_path = tmp_path / "stage1.bat"
    bat_path.write_bytes(build_script_stager_fixture())
    bat_ioc = extract_iocs_from_artifact(bat_path, include_entry_points=False)
    assert bat_ioc["artifact_format"] == "batch"
    assert "powershell" in bat_ioc.get("lolbins", [])
    bat_yara = render_yara_stub(bat_ioc)
    assert 'import "pe"' not in bat_yara and "filesize < 16MB" in bat_yara
    assert "{0}" not in bat_yara
    assert not any("{0}" in it["value"] for it in bat_ioc["categories"].get("domains", []))
    assert not any("{0}" in it["value"] for it in bat_ioc["categories"].get("urls", []))
    bat_sigma = render_sigma_stub(bat_ioc)
    assert "Script/LOLBin CommandLine" in bat_sigma and "\\powershell.exe" in bat_sigma
    assert "{0}" not in bat_sigma
    pe_sigma = render_sigma_stub(pe_ioc)
    assert "winhttp.dll" not in pe_sigma and "kernel32.dll" not in pe_sigma
    assert "costura.demo.dll" in pe_sigma  # non-standard embedded DLL preserved

    # 3. Raw PCAPNG capture
    pcap_path = tmp_path / "beacon.pcapng"
    pcap_path.write_bytes(build_campaign_pcapng_fixture())
    pcap_ioc = extract_iocs_from_artifact(pcap_path, include_entry_points=False)
    assert any(it["value"] == "stage2.example.invalid" for it in pcap_ioc["categories"]["domains"])
    assert any(it["value"] == "198.51.100.88" for it in pcap_ioc["categories"]["ipv4s"])

    # 4. Adapter result JSON (`open-reverselab inspect --json`) fed into `open-reverselab ioc`
    assert cli_main(["inspect", str(bat_path), "--json"]) == 0
    adapter_json = tmp_path / "bat_inspect.json"
    adapter_json.write_text(capsys.readouterr().out, encoding="utf-8")
    yara_out = tmp_path / "out.yar"
    sigma_out = tmp_path / "out.yml"
    assert (
        cli_main(
            [
                "ioc",
                str(adapter_json),
                "--yara",
                str(yara_out),
                "--sigma",
                str(sigma_out),
                "--case",
                "direct-ioc-case",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    cli_ioc = json.loads(capsys.readouterr().out)
    assert cli_ioc["export_schema"] == IOC_EXPORT_SCHEMA
    assert cli_ioc["case_attachment"]["case"] == "direct-ioc-case"
    assert yara_out.is_file() and sigma_out.is_file()

    # 5. Unknown future export_schema JSON still fails closed
    bad_summary = tmp_path / "future_summary.json"
    bad_summary.write_text(json.dumps({"export_schema": "reverselab-future-v99", "strings": []}), encoding="utf-8")
    assert cli_main(["ioc", str(bad_summary), "--json"]) == 2
    err_json = json.loads(capsys.readouterr().out)
    assert "unknown summary export schema" in err_json["error"]


def test_batch_scan_correlates_campaign_skips_links_and_integrates_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    inc = tmp_path / "incident"
    inc.mkdir()
    (inc / "lure.lnk").write_bytes(
        build_lnk_delivery_fixture(args_text="-NoProfile -File https://stage2.example.invalid/sync/manifest.json")
    )
    (inc / "stage1.bat").write_bytes(build_script_stager_fixture())
    (inc / "beacon.pcapng").write_bytes(build_campaign_pcapng_fixture())
    (inc / "readme.txt").write_text("benign notes", encoding="utf-8")

    # Simulate a reparse point / junction directory inside the scan root and verify it is skipped
    linked_sub = inc / "linked_outside"
    linked_sub.mkdir()
    (linked_sub / "should_not_scan.bat").write_bytes(build_script_stager_fixture())

    import reverselab_core.batch_scan as batch_mod

    orig_is_link = batch_mod.is_link_or_junction
    monkeypatch.setattr(
        batch_mod,
        "is_link_or_junction",
        lambda entry: (getattr(entry, "name", "") == "linked_outside") or orig_is_link(entry),
    )

    out_ioc = tmp_path / "campaign_iocs.json"
    out_yara = tmp_path / "campaign.yar"
    out_sigma = tmp_path / "campaign.yml"
    out_rep = tmp_path / "campaign.md"

    assert (
        cli_main(
            [
                "scan",
                str(inc),
                "--campaign",
                "demo-incident",
                "-o",
                str(out_ioc),
                "--yara",
                str(out_yara),
                "--sigma",
                str(out_sigma),
                "--report",
                str(out_rep),
                "--case",
                "demo-incident",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    scanned = json.loads(capsys.readouterr().out)
    assert scanned["counts"]["artifacts_analyzed"] == 3
    assert scanned["counts"]["skipped_unsupported"] == 1
    assert scanned["counts"]["skipped_links"] == 1
    assert any(u["scope"] == "skipped_reparse_points" for u in scanned["unknowns"])
    assert not any("should_not_scan" in a["file"] for a in scanned["artifacts"])

    shared = {(s["category"], s["value"]): s["file_count"] for s in scanned["shared_indicators"]}
    assert shared[("domains", "stage2.example.invalid")] == 3
    assert shared[("ipv4s", "198.51.100.88")] == 2
    assert shared[("lolbins", "powershell")] == 2
    assert len(scanned["related_file_pairs"]) == 3
    assert out_ioc.is_file() and out_yara.is_file() and out_sigma.is_file() and out_rep.is_file()
    md = out_rep.read_text(encoding="utf-8")
    assert "# Campaign Triage & IOC Correlation Report" in md
    assert "stage2.example.invalid" in md
    assert scanned["case_attachment"]["case"] == "demo-incident"

    # Also verify human-readable CLI output runs cleanly
    assert cli_main(["scan", str(inc), "--campaign", "hr-demo"]) == 0
    hr_out = capsys.readouterr().out
    assert "Campaign Scan [" in hr_out and "stage2.example.invalid" in hr_out
    assert "adapters_used:" in hr_out and "Related File Pairs" in hr_out

    # Direct scan_directory markdown renderer sanity
    direct = scan_directory(inc, include_entry_points=False)
    assert "Cross-Artifact Shared Indicators" in render_campaign_markdown(direct)


def test_mcp_scan_sample_directory_chains_to_ioc_yara_sigma(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    samples = tmp_path / "samples" / "camp"
    exports = tmp_path / "exports"
    reports = tmp_path / "reports"
    samples.mkdir(parents=True)
    exports.mkdir(parents=True)
    reports.mkdir(parents=True)
    (samples / "lure.lnk").write_bytes(
        build_lnk_delivery_fixture(args_text="-NoProfile -File https://stage2.example.invalid/sync/manifest.json")
    )
    (samples / "stage1.bat").write_bytes(build_script_stager_fixture())

    ioc_dir = exports / "windows" / "iocs"
    yara_dir = exports / "windows" / "yara"
    sigma_dir = exports / "windows" / "sigma"
    for d in (ioc_dir, yara_dir, sigma_dir):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(mcp_config, "YARA_EXPORTS_DIR", yara_dir)
    monkeypatch.setattr(mcp_config, "SIGMA_EXPORTS_DIR", sigma_dir)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", (tmp_path.resolve(),))
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", exports / "evidence")
    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", yara_dir)
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", sigma_dir)

    res = native_formats.scan_sample_directory(
        str(samples),
        campaign_name="mcp-camp",
        write_ioc_json=True,
        write_report=True,
    )
    assert res["ok"] is True
    assert str(res["evidence_id"]).startswith("ev_scan_sample_directory_")
    assert res["counts"]["artifacts_analyzed"] == 2
    assert Path(str(res["ioc_json_path"])).is_file()
    assert Path(str(res["report_path"])).is_file()

    # Evidence view slicing works
    view = evidence_views.inspect_analysis_view(source_ref=str(res["evidence_id"]), facet="artifacts")
    assert view["total_available"] == 2

    # Versioned reverselab-ioc-v1 output feeds directly into refine_ioc_sources -> make_yara_stub / make_sigma_stub
    refined = ioc_extract.refine_ioc_sources(str(res["ioc_json_path"]))
    refined_doc = json.loads(Path(refined["json_path"]).read_text(encoding="utf-8"))
    assert refined_doc["export_schema"] == "reverselab-ioc-refined-v1"
    y_res = yara_stub.make_yara_stub(ioc_json_path=str(res["ioc_json_path"]))
    assert Path(y_res["rule_path"]).is_file()
    s_res = sigma_stub.make_sigma_stub(ioc_json_path=str(res["ioc_json_path"]))
    assert Path(s_res["yaml_path"]).is_file()

    # Boolean guard & non-dir guard fail closed
    with pytest.raises(ToolError, match="max_files must be an integer"):
        native_formats.scan_sample_directory(str(samples), max_files=True)
    with pytest.raises(ToolError, match="directory"):
        native_formats.scan_sample_directory(str(samples / "stage1.bat"))


def test_crypto_solve_hmac_rc4_xor_replay_and_cli_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Frida JSONL HMAC trace with noise MD5 distractor -> ranks hmac-sha256 first & replays cleanly
    trace = tmp_path / "frida_hmac.jsonl"
    trace.write_text(build_frida_hmac_trace_fixture(), encoding="utf-8")
    replay_py = tmp_path / "replay_hmac.py"
    assert (
        cli_main(
            [
                "crypto",
                str(trace),
                "--replay",
                str(replay_py),
                "--case",
                "crypto-cli-case",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    solved = json.loads(capsys.readouterr().out)
    assert solved["solved"] is True
    assert solved["best_match"]["algorithm"] == "hmac-sha256"
    assert solved["best_match"]["verified"] is True
    assert solved["case_attachment"]["case"] == "crypto-cli-case"
    assert replay_py.is_file()

    # Execute generated replay script in subprocess to prove standalone reproduction
    proc = subprocess.run(
        [sys.executable, str(replay_py)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "[OK] verified hmac-sha256" in proc.stdout

    # 2. Pure-stdlib RC4 & repeating-key XOR solving + replay
    rc4_key = b"rc4-secret"
    rc4_pt = b"hello-reverselab-rc4"
    rc4_ct = _rc4_crypt(rc4_key, rc4_pt)
    rc4_trace = tmp_path / "rc4.json"
    rc4_trace.write_text(
        json.dumps(
            {
                "events": [
                    {
                        "algorithm_hint": "RC4",
                        "key_hex": rc4_key.hex(),
                        "input_hex": rc4_pt.hex(),
                        "output_hex": rc4_ct.hex(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rc4_res = solve_crypto_trace_file(rc4_trace)
    assert rc4_res["solved"] is True and rc4_res["best_match"]["algorithm"] == "rc4"
    rc4_script = tmp_path / "replay_rc4.py"
    rc4_script.write_text(render_crypto_replay_script(rc4_res), encoding="utf-8")
    proc_rc4 = subprocess.run([sys.executable, str(rc4_script)], capture_output=True, text=True, check=False)
    assert proc_rc4.returncode == 0 and "[OK] verified rc4" in proc_rc4.stdout

    # 3. Unsolved trace -> exit code 1 with crypto_unsolved unknown; malformed JSONL -> exit code 2
    unsolved = tmp_path / "unsolved.jsonl"
    unsolved.write_text(json.dumps({"input_hex": "aabb", "output_hex": "ccdd"}) + "\n", encoding="utf-8")
    assert cli_main(["crypto", str(unsolved), "--json"]) == 1
    u_out = json.loads(capsys.readouterr().out)
    assert u_out["solved"] is False and u_out["unknowns"][0]["scope"] == "crypto_unsolved"

    bad_jsonl = tmp_path / "corrupt.jsonl"
    bad_jsonl.write_text('{"ok": 1}\n{not valid json\n', encoding="utf-8")
    assert cli_main(["crypto", str(bad_jsonl), "--json"]) == 2
    assert "malformed JSONL" in json.loads(capsys.readouterr().out)["error"]

    # Sanity: ensure os.name check doesn't skip any assertions
    assert os.name in {"nt", "posix"}
