"""Unit, adversarial, MCP, re_loop, and Case CLI tests for the zero-dep maldoc adapter & Case CLI."""

from __future__ import annotations

import json
import struct
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from reverselab_core.adapters import (
    inspect_delivery_artifact,
    inspect_delivery_artifact_bytes,
    is_lnk_magic,
)
from reverselab_core.bench.fixtures import (
    _build_minimal_ole2_vba_blob,
    build_lnk_delivery_fixture,
    build_ooxml_maldoc_fixture,
)
from reverselab_core.cli import main as cli_main
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop

ROOT = Path(__file__).resolve().parents[2]


def test_lnk_parsing_tracker_forensics_env_block_and_magic_detection(tmp_path: Path) -> None:
    raw = build_lnk_delivery_fixture()
    assert is_lnk_magic(raw) is True
    res = inspect_delivery_artifact_bytes(raw, name="invoice.pdf.lnk")

    assert res["is_delivery_artifact"] is True
    assert res["format"] == "lnk"
    assert res["show_command"] == "SW_SHOWMINNOACTIVE"
    assert "powershell" in res["lolbins"]
    assert "https://lure.example.invalid/stage2.ps1" in res["urls"]
    assert res["tracker"]["machine_id"] == "builder-win11"
    assert res["tracker"]["mac_address"] == "de:ad:be:ef:12:34"
    assert res["risk_level"] == "high"
    assert any(u["scope"] == "lnk_staged_payload" for u in res["unknowns"])

    # Extensionless auto-detection
    no_ext = tmp_path / "mystery_shortcut"
    no_ext.write_bytes(raw)
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["maldoc"]


def test_ooxml_remote_template_vba_dde_and_ole2_msi_cycle_protection(tmp_path: Path) -> None:
    docm = tmp_path / "invoice.docm"
    docm.write_bytes(build_ooxml_maldoc_fixture())
    res = inspect_delivery_artifact(docm)

    assert res["is_delivery_artifact"] is True
    assert res["format"] == "ooxml"
    assert res["ooxml_kind"] == "ooxml_word"
    assert res["has_macros"] is True
    assert "AutoOpen" in res["vba_autoexec"]
    assert {"WScript.Shell", "PowerShell"} <= set(res["vba_suspicious_apis"])
    assert any(
        r["target"] == "https://cdn.example.invalid/templates/invoice.dotm"
        for r in res["external_relations"]
    )
    assert res["risk_level"] == "high"
    scopes = {u["scope"] for u in res["unknowns"]}
    assert {"maldoc_vba_decompression", "maldoc_external_payload"} <= scopes

    # Extensionless OOXML ZIP auto-detects as maldoc (not apk or java_jar)
    no_ext = tmp_path / "mystery_ooxml"
    no_ext.write_bytes(docm.read_bytes())
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["maldoc"]

    # Standalone OLE2 + cyclic FAT chain protection
    ole_blob = bytearray(_build_minimal_ole2_vba_blob())
    ole_res = inspect_delivery_artifact_bytes(bytes(ole_blob), name="payload.doc")
    assert ole_res["format"] == "ole2"
    assert ole_res["has_macros"] is True
    assert "_VBA_PROJECT" in ole_res["ole_streams"]
    assert ole_res["risk_level"] == "high"

    # Inject FAT cycle: sector 1 -> sector 1 (must terminate cleanly and mark truncated)
    struct.pack_into("<I", ole_blob, 512 + 4, 1)
    cyc_res = inspect_delivery_artifact_bytes(bytes(ole_blob), name="cyclic.msi")
    assert cyc_res["format"] == "msi"
    assert cyc_res["truncated"] is True
    assert any(u["scope"] == "ole2_truncated" for u in cyc_res["unknowns"])

    # OOXML with DDEAUTO field
    dde_buf = BytesIO()
    with zipfile.ZipFile(dde_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types/>")
        zf.writestr("word/document.xml", b'<w:document><w:instrText>DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc"</w:instrText></w:document>')
    dde_path = tmp_path / "dde.docx"
    dde_path.write_bytes(dde_buf.getvalue())
    dde_res = inspect_delivery_artifact(dde_path)
    assert dde_res["dde_detected"] is True
    assert "cmd" in dde_res["lolbins"]
    assert dde_res["risk_level"] == "high"


def test_pdf_actions_uri_and_magic_detection(tmp_path: Path) -> None:
    pdf_bytes = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n"
        b"2 0 obj\n<< /S /URI /URI (https://pdf.example.invalid/dropper) /Launch /EmbeddedFile >>\nendobj\n"
        b"3 0 obj\n<< /Length 12 >>\nstream\nhello stream\nendstream\nendobj\n%%EOF\n"
    )
    pdf_path = tmp_path / "lure_pdf_no_ext"
    pdf_path.write_bytes(pdf_bytes)

    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(pdf_path, builtins) == builtins["maldoc"]

    res = inspect_delivery_artifact(pdf_path)
    assert res["is_delivery_artifact"] is True
    assert res["format"] == "pdf"
    assert res["pdf_version"] == "1.7"
    assert {"/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile"} <= set(res["pdf_actions"])
    assert "https://pdf.example.invalid/dropper" in res["urls"]
    assert res["risk_level"] == "high"
    assert any(u["scope"] == "pdf_stream_decoding" for u in res["unknowns"])


def test_mcp_inspect_delivery_artifact_and_re_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import native_formats

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")

    sample = tmp_path / "samples" / "lure.lnk"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_bytes(build_lnk_delivery_fixture())

    out = native_formats.inspect_delivery_artifact(str(sample))
    assert out["ok"] is True
    assert out["is_delivery_artifact"] is True
    assert out["format"] == "lnk"
    assert out["risk_level"] == "high"
    assert out["evidence_id"].startswith("ev_inspect_delivery_artifact_")

    sliced = evidence_ledger.inspect_analysis_view(out["evidence_id"], facet="indicators")
    assert sliced["total_available"] >= 3

    loop_res = run_autonomous_re_loop(sample, workspace_root=tmp_path, repo_root=ROOT, case_slug="lnk-loop")
    assert loop_res["planned_adapters"] == ["maldoc"]
    assert loop_res["board"] == "windows"
    assert any(h["id"] == "lnk-shortcut-delivery" and h["board"] == "windows" for h in loop_res["kb_hits"])
    manifest_data = json.loads(Path(loop_res["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest_data["evidence"][0]["artifact_path"] == str(sample.resolve())


def test_cli_case_full_evidence_and_anti_hallucination_lifecycle(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Create case
    assert cli_main(["case", "cli-ledger", "--root", str(tmp_path), "--board", "windows", "--create", "--json"]) == 0
    _ = json.loads(capsys.readouterr().out)

    # 2. Anti-hallucination guard: confirming hypothesis without attached evidence must exit 2
    rc_block = cli_main(
        [
            "case",
            "cli-ledger",
            "--root",
            str(tmp_path),
            "--add-claim",
            "--kind",
            "hypothesis",
            "--status",
            "confirmed",
            "--text",
            "LNK runs PowerShell",
        ]
    )
    assert rc_block == 2
    assert "evidence_id" in capsys.readouterr().err

    # 3. Attach evidence via CLI
    assert (
        cli_main(
            [
                "case",
                "cli-ledger",
                "--root",
                str(tmp_path),
                "--attach-evidence",
                "ev_cli_lnk_001",
                "--source",
                "reverselab",
                "--operation",
                "inspect_delivery_artifact",
                "--summary",
                "Parsed LNK header and TrackerDataBlock",
                "--json",
            ]
        )
        == 0
    )
    att = json.loads(capsys.readouterr().out)
    assert att["counts"]["evidence"] == 1

    # 4. Add confirmed hypothesis citing registered evidence_id
    assert (
        cli_main(
            [
                "case",
                "cli-ledger",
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
                "LNK runs hidden PowerShell download cradle",
                "--evidence-ids",
                "ev_cli_lnk_001",
                "--json",
            ]
        )
        == 0
    )
    hyp_out = json.loads(capsys.readouterr().out)
    assert hyp_out["counts"]["hypotheses"]["confirmed"] == 1

    # 5. Add open unknown with --scope, then update it WITHOUT --kind (auto-inferred) and with --resolution
    assert (
        cli_main(
            [
                "case",
                "cli-ledger",
                "--root",
                str(tmp_path),
                "--add-claim",
                "--kind",
                "unknown",
                "--scope",
                "lnk_forensics",
                "--text",
                "What is the TrackerDataBlock machine_id?",
                "--json",
            ]
        )
        == 0
    )
    unk_id = json.loads(capsys.readouterr().out)["claim_id"]

    assert (
        cli_main(
            [
                "case",
                "cli-ledger",
                "--root",
                str(tmp_path),
                "--update-claim",
                unk_id,
                "--status",
                "resolved",
                "--resolution",
                "Recovered machine_id=builder-win11 via TrackerDataBlock",
                "--evidence-ids",
                "ev_cli_lnk_001",
                "--report",
            ]
        )
        == 0
    )
    report_md = capsys.readouterr().out
    assert "ev_cli_lnk_001" in report_md
    assert "LNK runs hidden PowerShell download cradle" in report_md
    assert "What is the TrackerDataBlock machine_id?" in report_md
    assert "Recovered machine_id=builder-win11 via TrackerDataBlock" in report_md
