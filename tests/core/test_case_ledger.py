"""Tests for Case Investigation Ledger (reverselab_core.case_ledger + MCP tools)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core.case_ledger import (  # noqa: E402
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from reverselab_core.manifest import build_base_manifest  # noqa: E402
from reverselab_mcp import config as mcp_config, evidence_ledger, paths as mcp_paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import case_ledger  # noqa: E402


def _make_manifest(case: str = "demo-case", board: str = "windows") -> dict:
    return build_base_manifest(
        board=board,
        case=case,
        name=case,
        slug=case,
        paths={"case_dir": f"cases/{case}", "manifest": f"cases/{case}/ai_manifest.json"},
        target={"sample": "samples/demo.exe"},
    )


def test_normalize_case_slug_rejects_traversal_and_reserved_names():
    assert normalize_case_slug("2026-12-crackme_01") == "2026-12-crackme_01"
    for bad in ("", "../escape", "a/b", "a\\b", "_incoming", "_archive", "_templates", ".hidden"):
        with pytest.raises(ValueError):
            normalize_case_slug(bad)


def test_anti_hallucination_rules_block_unbacked_confirm_and_resolve():
    manifest = _make_manifest()

    # Cannot confirm hypothesis without evidence_id
    with pytest.raises(ValueError, match="without at least one registered evidence_id"):
        upsert_claim(
            manifest,
            kind="hypothesis",
            action="add",
            text="Binary uses AES-256-CBC",
            status="confirmed",
        )

    # Cannot cite unregistered evidence_id
    with pytest.raises(ValueError, match="not attached to this case"):
        upsert_claim(
            manifest,
            kind="hypothesis",
            action="add",
            text="Binary uses AES-256-CBC",
            status="open",
            evidence_ids=["ev_ghost_1234"],
        )

    # Open hypothesis and unknown without evidence are allowed
    hyp = upsert_claim(
        manifest,
        kind="hypothesis",
        action="add",
        text="Binary uses custom XOR key",
        status="open",
        confidence="low",
    )["entry"]
    unk = upsert_claim(
        manifest,
        kind="unknown",
        action="add",
        text="Where is the XOR key derived?",
        scope="crypto",
    )["entry"]
    assert hyp["id"] == "hyp_001"
    assert unk["id"] == "unk_001"

    # Updating to confirmed/resolved still fails without evidence
    with pytest.raises(ValueError, match="cannot confirm hypothesis"):
        upsert_claim(manifest, kind="hypothesis", action="update", claim_id="hyp_001", status="confirmed")
    with pytest.raises(ValueError, match="cannot resolve unknown"):
        upsert_claim(manifest, kind="unknown", action="update", claim_id="unk_001", status="resolved")

    # Attach evidence, then confirm and resolve succeed
    attach_evidence(
        manifest,
        evidence_id="ev_static_abcd1234",
        summary="Found XOR loop with constant 0x5A at 0x140001200",
        operation="static_headless_analyze",
        source="ida",
        artifact_path="exports/windows/ida/demo.json",
    )
    confirmed = upsert_claim(
        manifest,
        kind="hypothesis",
        action="update",
        claim_id="hyp_001",
        status="confirmed",
        evidence_ids=["ev_static_abcd1234"],
        confidence="high",
    )["entry"]
    assert confirmed["status"] == "confirmed"
    assert confirmed["evidence_ids"] == ["ev_static_abcd1234"]

    resolved = upsert_claim(
        manifest,
        kind="unknown",
        action="update",
        claim_id="unk_001",
        status="resolved",
        evidence_ids=["ev_static_abcd1234"],
        resolution="Hardcoded key byte 0x5A in decrypt_config()",
    )["entry"]
    assert resolved["status"] == "resolved"
    assert resolved["resolution"] == "Hardcoded key byte 0x5A in decrypt_config()"


def test_attach_evidence_is_idempotent_and_deduplicates_unknowns():
    manifest = _make_manifest()
    first = attach_evidence(
        manifest,
        evidence_id="ev_rea_001",
        summary="Initial triage",
        source="rea",
        unknowns=["Is anti-debug active?", {"question": "Packed .text?", "scope": "packer"}],
    )
    assert first["created"] is True
    assert len(first["added_unknowns"]) == 2

    second = attach_evidence(
        manifest,
        evidence_id="ev_rea_001",
        summary="Updated triage summary",
        source="rea",
        unknowns=["Is anti-debug active?", "New open question"],
    )
    assert second["created"] is False
    assert len(manifest["evidence"]) == 1
    assert manifest["evidence"][0]["summary"] == "Updated triage summary"
    assert len(second["added_unknowns"]) == 1
    assert len(manifest["unknowns"]) == 3


def test_legacy_ctf_manifest_compatibility_and_report_rendering():
    legacy = {
        "schema": "reverselab.ctf_website.ai_manifest.v1",
        "case": "legacy-web",
        "board": "ctf-website",
        "evidence": ["raw string evidence from legacy round"],
        "hypotheses": ["legacy string hypothesis"],
        "dead_ends": ["POST /admin returned 404"],
        "next_actions": ["Test JWT kid injection"],
    }
    ensure_case_ledger(legacy)
    assert legacy["unknowns"] == []
    summary = summarize_case_ledger(legacy)
    assert summary["counts"]["evidence"] == 1
    assert summary["counts"]["hypotheses"]["open"] == 1
    md = render_case_report(legacy)
    assert "# Investigation Report: legacy-web" in md
    assert "legacy string hypothesis" in md
    assert "Test JWT kid injection" in md


def test_mcp_case_ledger_end_to_end_and_boundaries(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    (tmp_path / "cases").mkdir()
    (tmp_path / "reports").mkdir()
    (tmp_path / "exports").mkdir()

    # Opening nonexistent case without create=True fails cleanly
    with pytest.raises(ToolError, match="case manifest not found"):
        case_ledger.case_state("demo-pe", create=False)

    # Create case
    created = case_ledger.case_state("demo-pe", board="pe-reverse", target="samples/demo.exe", create=True)
    assert created["ok"] is True
    assert created["created"] is True
    assert created["case"] == "demo-pe"
    manifest_file = Path(created["manifest_path"])
    assert manifest_file.is_file()

    # Record evidence in evidence_ledger with envelope.v1 unknowns and auto-attach
    ev_id = evidence_ledger.record_evidence(
        target="demo.exe",
        operation="dotnet_metadata",
        data={
            "schema": "reverselab.envelope.v1",
            "ok": True,
            "findings": {"is_managed": True},
            "unknowns": [{"scope": "obfuscation", "detail": "ConfuserEx string encryption suspected"}],
        },
    )
    attached = case_ledger.case_attach_evidence("demo-pe", evidence_id=ev_id)
    assert attached["ok"] is True
    assert attached["evidence_id"] == ev_id
    assert len(attached["added_unknowns"]) == 1
    unk_id = attached["added_unknowns"][0]["id"]

    # Manual evidence without evidence_id auto-records into evidence_ledger
    manual = case_ledger.case_attach_evidence(
        "demo-pe",
        summary="Dynamic breakpoint confirmed plaintext key",
        source="manual",
        operation="x64dbg_trace",
    )
    manual_ev_id = manual["evidence_id"]
    assert manual_ev_id.startswith("ev_")
    assert evidence_ledger.get_evidence(manual_ev_id) is not None

    # Confirm hypothesis & resolve unknown backed by evidence
    hyp = case_ledger.case_record_claim(
        "demo-pe",
        kind="hypothesis",
        action="add",
        text="Sample is a .NET assembly with encrypted configuration strings",
        status="confirmed",
        evidence_ids=[ev_id, manual_ev_id],
        confidence="high",
    )
    assert hyp["status"] == "confirmed"

    unk_done = case_ledger.case_record_claim(
        "demo-pe",
        kind="unknown",
        action="update",
        claim_id=unk_id,
        status="resolved",
        evidence_ids=[manual_ev_id],
        resolution="Dumped decrypted string table at runtime",
    )
    assert unk_done["status"] == "resolved"

    # Reject report path escaping reports/ and cases/
    with pytest.raises(ToolError):
        case_ledger.case_export_report("demo-pe", output_path="../outside.md")

    # Export report and verify provenance table
    exported = case_ledger.case_export_report("demo-pe")
    assert exported["ok"] is True
    assert exported["coverage"]["complete"] is True
    report_path = Path(exported["report_path"])
    assert report_path.is_file()
    report_md = report_path.read_text(encoding="utf-8")
    assert ev_id in report_md
    assert manual_ev_id in report_md
    assert "Dumped decrypted string table at runtime" in report_md

    # Reload manifest from disk to verify cross-session persistence
    persisted = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert len(persisted["evidence"]) == 2
    assert persisted["hypotheses"][0]["status"] == "confirmed"
    assert persisted["unknowns"][0]["status"] == "resolved"


def test_case_ledger_rejects_windows_reserved_slugs_and_accepts_reason_unknowns() -> None:
    from reverselab_core.case_ledger import attach_evidence, normalize_case_slug
    from reverselab_core.manifest import build_base_manifest

    for bad_slug in ("CON", "nul", "COM1.case"):
        with pytest.raises(ValueError, match="reserved device name"):
            normalize_case_slug(bad_slug)

    manifest = build_base_manifest(
        board="general",
        case="reason-demo",
        name="reason-demo",
        slug="reason-demo",
        paths={"case_dir": "cases/reason-demo", "manifest": "cases/reason-demo/ai_manifest.json"},
        target={},
    )
    attached = attach_evidence(
        manifest,
        evidence_id="ev_plugin_1",
        summary="third-party adapter run",
        unknowns=[{"scope": "plugin", "reason": "custom reason"}],
    )
    assert len(attached["added_unknowns"]) == 1
    assert attached["added_unknowns"][0]["question"] == "custom reason"
    assert attached["added_unknowns"][0]["scope"] == "plugin"
