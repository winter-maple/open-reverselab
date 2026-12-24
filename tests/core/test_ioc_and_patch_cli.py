"""Tests for zero-dependency IOC/YARA/Sigma engine, Copy-on-Write patch engine, and CLI loop."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from reverselab_core import cli
from reverselab_core.bench.fixtures import (
    PE_BRANCH_FILE_OFFSET,
    PE_BRANCH_RVA,
    build_ioc_summary_fixture,
    build_patch_diff_summaries,
    build_pe_dotnet_fixture,
)
from reverselab_core.ioc import (
    IOC_EXPORT_SCHEMA,
    extract_iocs_from_summary_dict,
    render_sigma_stub,
    render_yara_stub,
)
from reverselab_core.patch import apply_cow_patch


def test_core_ioc_extraction_and_yara_sigma_renderers() -> None:
    summary = build_ioc_summary_fixture()
    ioc = extract_iocs_from_summary_dict(summary)

    assert ioc["export_schema"] == IOC_EXPORT_SCHEMA
    assert ioc["evidence_id"].startswith("ev_ioc_")
    assert ioc["sample_name"] == "bench_beacon.exe"
    assert {"network", "process", "registry"} <= set(ioc["behavior_tags"])

    urls = [item["value"] for item in ioc["categories"]["urls"]]
    domains = [item["value"] for item in ioc["categories"]["domains"]]
    ips = [item["value"] for item in ioc["categories"]["ipv4s"]]
    regs = [item["value"] for item in ioc["categories"]["registry_paths"]]

    assert "https://bench.example.invalid/v1/sync" in urls
    assert "bench.example.invalid" in domains
    assert "198.51.100.77" in ips
    assert r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\BenchSync" in regs

    yara = render_yara_stub(ioc)
    assert 'import "pe"' in yara
    assert "rule reverselab_bench_beacon" in yara
    assert "uint16(0) == 0x5A4D" in yara
    assert "https://bench.example.invalid/v1/sync" in yara
    assert r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\BenchSync" in yara

    sigma = render_sigma_stub(ioc)
    docs = [chunk for chunk in sigma.split("\n---\n") if chunk.strip()]
    assert len(docs) >= 3  # execution + network + registry
    assert "bench.example.invalid" in sigma
    assert "198.51.100.77" in sigma
    assert "CurrentVersion" in sigma

    # Unknown summary schema must fail closed
    with pytest.raises(ValueError, match="unknown summary export schema"):
        extract_iocs_from_summary_dict({"export_schema": "reverselab-ghidra-summary-v99", "strings": []})


def test_cli_ioc_end_to_end_with_rules_and_case_attachment(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    summary_file = tmp_path / "beacon-summary.json"
    summary_file.write_text(json.dumps(build_ioc_summary_fixture(), indent=2), encoding="utf-8")

    ioc_out = tmp_path / "out" / "beacon-iocs.json"
    yara_out = tmp_path / "out" / "beacon.yar"
    sigma_out = tmp_path / "out" / "beacon.yml"

    rc = cli.main(
        [
            "ioc",
            str(summary_file),
            "--output",
            str(ioc_out),
            "--yara",
            str(yara_out),
            "--sigma",
            str(sigma_out),
            "--case",
            "ioc-loop",
            "--root",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["export_schema"] == IOC_EXPORT_SCHEMA
    assert payload["evidence_id"].startswith("ev_ioc_")
    assert payload["case_attachment"]["case"] == "ioc-loop"
    assert ioc_out.is_file()
    assert yara_out.is_file()
    assert sigma_out.is_file()
    assert json.loads(ioc_out.read_text(encoding="utf-8"))["export_schema"] == IOC_EXPORT_SCHEMA
    assert "rule reverselab_bench_beacon" in yara_out.read_text(encoding="utf-8")
    assert "DestinationHostname|contains" in sigma_out.read_text(encoding="utf-8")

    # Human mode output
    rc_human = cli.main(["ioc", str(summary_file)])
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "IOC Extraction [ev_ioc_" in human_out
    assert "bench.example.invalid" in human_out

    # Malformed summary JSON with --json emits structured JSON error and exit code 2
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert cli.main(["ioc", str(bad), "--json"]) == 2
    err_obj = json.loads(capsys.readouterr().out)
    assert "error" in err_obj


def test_cow_patch_engine_and_cli_pe_rva_va_dry_run_and_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sample = tmp_path / "target.exe"
    raw = build_pe_dotnet_fixture()
    sample.write_bytes(raw)
    orig_sha = hashlib.sha256(raw).hexdigest()

    # PE_BRANCH_RVA = 0x2080 -> `48 85 C0 74 0A ...` so `74 0A` (jz +0x0a) is at RVA 0x2083 / file 0x283
    jz_rva = PE_BRANCH_RVA + 3
    jz_offset = PE_BRANCH_FILE_OFFSET + 3
    jz_va = 0x140000000 + jz_rva

    # 1. Dry-run preview via --offset (no output file needed/created)
    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--offset",
                hex(jz_offset),
                "--hex",
                "90 90",
                "--verify-orig",
                "740a",
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    dry_res = json.loads(capsys.readouterr().out)
    assert dry_res["dry_run"] is True
    assert dry_res["before_hex"] == "740A"
    assert dry_res["after_hex"] == "9090"
    assert dry_res["orig_sha256"] == orig_sha
    assert dry_res["patched_sha256"] != orig_sha
    assert dry_res["original_untouched"] is True

    # 2. Real Copy-on-Write patch via --rva + --case attachment
    patched = tmp_path / "patches" / "target_patched.exe"
    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--rva",
                hex(jz_rva),
                "--hex",
                "9090",
                "--verify-orig",
                "740A",
                "--output",
                str(patched),
                "--case",
                "patch-loop",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    patch_res = json.loads(capsys.readouterr().out)
    assert patch_res["dry_run"] is False
    assert patch_res["file_offset"] == jz_offset
    assert patch_res["section"] == ".text"
    assert patch_res["original_untouched"] is True
    assert patch_res["patched_sha256"] == dry_res["patched_sha256"]
    assert patch_res["case_attachment"]["case"] == "patch-loop"

    # Original binary untouched byte-for-byte; patched copy has 90 90 at 0x283
    assert hashlib.sha256(sample.read_bytes()).hexdigest() == orig_sha
    patched_bytes = patched.read_bytes()
    assert patched_bytes[jz_offset : jz_offset + 2] == b"\x90\x90"
    assert raw[jz_offset : jz_offset + 2] == b"\x74\x0a"

    # 3. VA resolution agrees with RVA resolution
    va_res = apply_cow_patch(sample, va=jz_va, patch_hex="9090", expected_orig_hex="740A", dry_run=True)
    assert va_res["file_offset"] == jz_offset
    assert va_res["rva"] == jz_rva
    assert va_res["section"] == ".text"

    # 4. Strict Copy-on-Write guard: refusing in-place overwrite
    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--offset",
                hex(jz_offset),
                "--hex",
                "9090",
                "--output",
                str(sample),
                "--json",
            ]
        )
        == 2
    )
    in_place_err = json.loads(capsys.readouterr().out)
    assert "in-place" in in_place_err["error"]

    # 5. Existing output refused without --overwrite, allowed with --overwrite
    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--offset",
                hex(jz_offset),
                "--hex",
                "9090",
                "--output",
                str(patched),
                "--json",
            ]
        )
        == 2
    )
    assert "already exists" in json.loads(capsys.readouterr().out)["error"]

    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--offset",
                hex(jz_offset),
                "--hex",
                "9090",
                "--output",
                str(patched),
                "--overwrite",
            ]
        )
        == 0
    )
    assert "Copy-on-Write Patch [PATCHED" in capsys.readouterr().out

    # 6. Fail-closed --verify-orig mismatch
    rejected_out = tmp_path / "should_not_exist.exe"
    assert (
        cli.main(
            [
                "patch",
                str(sample),
                "--rva",
                hex(jz_rva),
                "--hex",
                "9090",
                "--verify-orig",
                "FFFF",
                "--output",
                str(rejected_out),
                "--json",
            ]
        )
        == 2
    )
    mismatch_err = json.loads(capsys.readouterr().out)
    assert "mismatch" in mismatch_err["error"]
    assert not rejected_out.exists()


def test_cli_diff_case_attachment_and_case_structured_json_ux(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before, after = build_patch_diff_summaries()
    p_before = tmp_path / "v1.json"
    p_after = tmp_path / "v2.json"
    p_before.write_text(json.dumps(before), encoding="utf-8")
    p_after.write_text(json.dumps(after), encoding="utf-8")

    # 1. `diff --case` emits deterministic ev_diff_* and attaches it to Case Ledger
    assert (
        cli.main(
            [
                "diff",
                str(p_before),
                str(p_after),
                "--case",
                "patch-audit",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    diff_out = json.loads(capsys.readouterr().out)
    ev_id = diff_out["evidence_id"]
    assert ev_id.startswith("ev_diff_")
    assert diff_out["case_attachment"]["case"] == "patch-audit"

    # 2. Unregistered evidence_id error with --json returns structured JSON AND CLI-friendly guidance
    assert (
        cli.main(
            [
                "case",
                "patch-audit",
                "--root",
                str(tmp_path),
                "--add-claim",
                "--kind",
                "hypothesis",
                "--status",
                "confirmed",
                "--text",
                "strcpy replaced by strncpy with bounds check",
                "--evidence-ids",
                "ev_not_registered",
                "--json",
            ]
        )
        == 2
    )
    err_json = json.loads(capsys.readouterr().out)
    assert "case_attach_evidence" in err_json["error"]
    assert "open-reverselab case --attach-evidence" in err_json["error"]

    # 3. Confirm hypothesis citing the diff evidence_id, then fetch `--report --json`
    assert (
        cli.main(
            [
                "case",
                "patch-audit",
                "--root",
                str(tmp_path),
                "--add-claim",
                "--kind",
                "hypothesis",
                "--status",
                "confirmed",
                "--confidence",
                "high",
                "--text",
                "parse_auth_header patched strcpy overflow with verify_header_bounds + strncpy",
                "--evidence-ids",
                ev_id,
                "--report",
                "--json",
            ]
        )
        == 0
    )
    rep_json = json.loads(capsys.readouterr().out)
    assert rep_json["case"] == "patch-audit"
    assert rep_json["counts"]["evidence"] == 1
    assert rep_json["counts"]["hypotheses"]["confirmed"] == 1
    assert "# Investigation Report: patch-audit" in rep_json["report_markdown"]
    assert ev_id in rep_json["report_markdown"]
