from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = ROOT / "scripts" / "ctf-website"
sys.path.insert(0, str(SCRIPT_DIR))

import ctf_intake  # noqa: E402
import ctf_loop_status  # noqa: E402


def test_loop_status_done_on_flag_evidence():
    status = ctf_loop_status.evaluate_manifest(
        {
            "evidence": [{"type": "flag", "artifact": "reports/ctf-website/case/final.md"}],
            "next_actions": ["anything"],
        }
    )

    assert status["status"] == "DONE"


def test_loop_status_exhausted_when_paths_are_exhausted():
    status = ctf_loop_status.evaluate_manifest(
        {
            "hypotheses": [{"status": "dead"}, {"status": "confirmed-negative"}],
            "next_actions": [],
            "next_round_focus": [],
            "attack_paths": [],
        }
    )

    assert status["status"] == "EXHAUSTED"
    assert "attack paths" in status["reason"]


def test_loop_status_continue_with_focus():
    status = ctf_loop_status.evaluate_manifest(
        {
            "next_round_focus": [{"action": "Probe SQLi"}],
            "hypotheses": [{"status": "pending"}],
        }
    )

    assert status["status"] == "CONTINUE"


def test_intake_explicit_case_dir_uses_stable_manifest_path(tmp_path):
    case_dir = tmp_path / "cases" / "fleet-example"
    rc = ctf_intake.main(
        [
            "Fleet Example",
            "--root",
            str(tmp_path),
            "--case-dir",
            str(case_dir),
            "--case-name",
            "fleet-example",
        ]
    )

    manifest_path = case_dir / "ai_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert rc == 0
    assert manifest["case"] == "fleet-example"
    assert manifest["paths"]["case"] == str(case_dir)
    assert manifest["loop_status"]["status"] == "CONTINUE"
    # Atomic manifest write leaves no temp files behind
    assert list(case_dir.glob("*.tmp")) == []


def test_loop_status_main_enforces_workspace_boundary_and_atomic_write(tmp_path, monkeypatch):
    import pytest

    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    monkeypatch.setattr(ctf_loop_status, "ROOT", workspace)

    outside_manifest = outside / "ai_manifest.json"
    outside_manifest.write_text(json.dumps({"evidence": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="outside workspace root"):
        ctf_loop_status.main([str(outside_manifest), "--write"])

    wrong_name = workspace / "cases" / "demo" / "other.json"
    wrong_name.parent.mkdir(parents=True)
    wrong_name.write_text(json.dumps({"evidence": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="expected ai_manifest.json"):
        ctf_loop_status.main([str(wrong_name), "--write"])

    valid_manifest = workspace / "cases" / "demo" / "ai_manifest.json"
    valid_manifest.write_text(
        json.dumps({"evidence": [{"type": "flag", "detail": "flag{ok_123}"}]}),
        encoding="utf-8",
    )
    rc = ctf_loop_status.main([str(valid_manifest), "--write"])
    assert rc == 0
    saved = json.loads(valid_manifest.read_text(encoding="utf-8"))
    assert saved["loop_status"]["status"] == "DONE"
    assert list(valid_manifest.parent.glob("*.tmp")) == []


def test_intake_rejects_escaping_case_dir_and_board(tmp_path):
    import pytest

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with pytest.raises(ValueError):
        ctf_intake.main(
            ["EscapeCase", "--root", str(workspace), "--case-dir", str(tmp_path / "escaped")]
        )
    assert not (tmp_path / "escaped").exists()

    with pytest.raises(ValueError):
        ctf_intake.main(
            ["EscapeRel", "--root", str(workspace), "--case-dir", "../../escaped-rel"]
        )

    with pytest.raises(ValueError):
        ctf_intake.main(
            ["EscapeBoard", "--root", str(workspace), "--board", "../escaped-board"]
        )
    assert not (workspace / "escaped-board").exists()
