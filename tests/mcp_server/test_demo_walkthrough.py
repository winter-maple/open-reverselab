"""End-to-end regression tests for scripts/misc/demo_walkthrough.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "misc" / "demo_walkthrough.py"
demo = load_script_module("scripts/misc/demo_walkthrough.py", "demo_walkthrough_test")


def test_synthetic_fixture_builders_are_deterministic_and_benign():
    pe_a = demo.build_synthetic_dotnet_pe()
    pe_b = demo.build_synthetic_dotnet_pe()
    assert pe_a == pe_b
    assert pe_a.startswith(b"MZ")
    assert b"PE\x00\x00" in pe_a
    assert b"BSJB" in pe_a
    assert b"v4.0.30319" in pe_a

    asar_a = demo.build_synthetic_electron_asar()
    asar_b = demo.build_synthetic_electron_asar()
    assert asar_a == asar_b
    assert b"reverselab-demo-electron" in asar_a
    assert b"license:verify" in asar_a

    summary = demo.build_synthetic_static_summary("demo_managed.exe", "0" * 64)
    assert summary["export_schema"] == "reverselab-ghidra-summary-v2"
    assert any("demo.example.invalid" in s["value"] for s in summary["strings"])

    frida = demo.build_synthetic_frida_hmac_evidence()
    assert len(frida["messages"]) == 3


def test_demo_walkthrough_cli_passes_all_chains_and_persists_keep_dir(tmp_path):
    keep_dir = tmp_path / "sandbox"
    report_path = tmp_path / "walkthrough-report.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--json",
            "--keep-dir",
            str(keep_dir),
            "--write-report",
            str(report_path),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["overall"] == "PASS"
    assert payload["summary"] == {"total": 7, "pass": 7, "fail": 0}
    assert Path(payload["kept_sandbox"]).resolve() == keep_dir.resolve()
    assert report_path.is_file()
    assert json.loads(report_path.read_text(encoding="utf-8"))["overall"] == "PASS"

    chains = payload["chains"]
    assert chains["repo_and_kb"]["status"] == "PASS"
    assert chains["repo_and_kb"]["profile_counts"]["core"] <= 12

    pe_chain = chains["dotnet_pe_patch"]
    assert pe_chain["status"] == "PASS"
    assert pe_chain["is_managed"] is True
    assert pe_chain["clr_version"] == "v4.0.30319"
    assert pe_chain["original_untouched"] is True
    assert Path(pe_chain["patched_copy_path"]).is_file()

    asar_chain = chains["electron_asar_view"]
    assert asar_chain["status"] == "PASS"
    assert asar_chain["ipc_channels_sliced"] >= 2
    assert asar_chain["security_finding_count"] >= 2

    ioc_chain = chains["summary_ioc_rules"]
    assert ioc_chain["status"] == "PASS"
    assert ioc_chain["call_focus_mode"] == "semantic_xrefs"
    assert Path(ioc_chain["yara_rule_path"]).is_file()
    assert Path(ioc_chain["sigma_yaml_path"]).is_file()

    crypto_chain = chains["frida_crypto_solve"]
    assert crypto_chain["status"] == "PASS"
    assert "hmac-sha256" in crypto_chain["exact_matches"]
    assert Path(crypto_chain["replay_script_path"]).is_file()

    ledger_chain = chains["case_investigation_ledger"]
    assert ledger_chain["status"] == "PASS"
    assert ledger_chain["unbacked_confirm_blocked"] is True
    assert Path(ledger_chain["report_path"]).is_file()

    auto_chain = chains["autonomous_re_loop_and_fallbacks"]
    assert auto_chain["status"] == "PASS"
    assert auto_chain["wasm_kb_hits"] >= 1
    assert auto_chain["pcap_kb_hits"] >= 1
    assert auto_chain["wasm_exports_sliced"] >= 2
    assert auto_chain["wasm_info_ok"] is True
    assert auto_chain["pcap_summary_ok"] is True
    assert auto_chain["pcap_http_ok"] is True
