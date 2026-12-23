from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = ROOT / "scripts" / "ctf-website"
sys.path.insert(0, str(SCRIPT_DIR))

import ctf_autopilot  # noqa: E402


def write_manifest(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def test_run_round_dry_run_writes_checkpoint(tmp_path):
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "schema": "reverselab.ctf_website.ai_manifest.v1",
            "case": "autopilot-dry-run",
            "board": "ctf-website",
            "target": {"url": "http://example.test/"},
            "paths": {"case": str(tmp_path), "exports": str(tmp_path / "exports"), "reports": str(tmp_path / "reports")},
            "baseline": {},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "dead_ends": [],
        },
    )

    result = ctf_autopilot.run_round(
        manifest_path,
        max_actions=2,
        execute=False,
        max_rounds=1,
    )

    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert result["selected_action_count"] == 2
    assert updated["autopilot"]["schema"] == "reverselab.ctf_website.autopilot.v1"
    assert updated["autopilot"]["status"] == "dry_run"
    assert updated["autopilot"]["rounds"][0]["actions"][0]["execution"]["status"] == "planned"
    assert updated["next_actions"]
    assert updated["next_round_focus"]
    assert updated["loop_status"]["status"] == "CONTINUE"


def test_run_round_execute_creates_fingerprint_template(tmp_path):
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "schema": "reverselab.ctf_website.ai_manifest.v1",
            "case": "autopilot-fingerprint",
            "board": "ctf-website",
            "target": {"url": "http://example.test/"},
            "paths": {"case": str(tmp_path), "exports": str(tmp_path / "exports"), "reports": str(tmp_path / "reports")},
            "baseline": {"headers": {}, "status": 200},
            "parsed": {"links": ["http://example.test/"], "scripts": [], "forms": []},
            "evidence": [],
            "dead_ends": [],
        },
    )

    result = ctf_autopilot.run_round(
        manifest_path,
        max_actions=1,
        execute=True,
        max_rounds=1,
    )

    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    fingerprint_path = tmp_path / "fingerprints.json"
    assert fingerprint_path.exists()
    assert updated["fingerprints"] == str(fingerprint_path)
    assert updated["evidence"][0]["type"] == "fingerprint_template"
    assert result["round"]["actions"][0]["execution"]["handler"] == "create_fingerprint_template"


def test_autopilot_rejects_manifest_paths_escaping_workspace(tmp_path, monkeypatch):
    import pytest

    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    workspace = tmp_path / "workspace"
    case_dir = workspace / "cases" / "escape-test"
    case_dir.mkdir(parents=True)
    monkeypatch.setattr(ctf_autopilot, "ROOT", workspace)

    outside_dir = tmp_path / "outside-exports"
    manifest_path = case_dir / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "schema": "reverselab.ctf_website.ai_manifest.v1",
            "case": "escape-test",
            "board": "ctf-website",
            "target": {"url": "http://example.test/"},
            "paths": {
                "case": str(case_dir),
                "exports": str(outside_dir),
                "reports": str(workspace / "reports" / "ctf-website" / "escape-test"),
            },
            "baseline": {},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "dead_ends": [],
        },
    )

    with pytest.raises(ValueError, match="escapes workspace root"):
        ctf_autopilot.run_round(manifest_path, max_actions=1, execute=False, max_rounds=1)
    assert not outside_dir.exists()

    # Relative traversal in reports path must also be rejected
    write_manifest(
        manifest_path,
        {
            "schema": "reverselab.ctf_website.ai_manifest.v1",
            "case": "escape-test",
            "board": "ctf-website",
            "target": {"url": "http://example.test/"},
            "paths": {
                "case": str(case_dir),
                "exports": str(workspace / "exports" / "ctf-website" / "escape-test"),
                "reports": "../../outside-reports",
            },
            "baseline": {},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "dead_ends": [],
        },
    )
    with pytest.raises(ValueError, match="escapes workspace root"):
        ctf_autopilot.run_round(manifest_path, max_actions=1, execute=False, max_rounds=1)


def test_autopilot_blocks_non_data_repo_subdirs_and_untrusted_fingerprints(tmp_path, monkeypatch):
    import pytest
    import ctf_ai_next

    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    workspace = tmp_path / "workspace"
    case_dir = workspace / "cases" / "scope-test"
    (workspace / "scripts" / "misc").mkdir(parents=True)
    (workspace / ".git" / "hooks").mkdir(parents=True)
    case_dir.mkdir(parents=True)
    monkeypatch.setattr(ctf_autopilot, "ROOT", workspace)
    monkeypatch.setattr(ctf_ai_next, "ROOT", workspace)

    # Manifest pointing exports/reports at protected repo subdirs inside ROOT must fail
    manifest_path = case_dir / "ai_manifest.json"
    for bad_exports in (str(workspace / ".git" / "hooks"), str(workspace / "scripts" / "misc")):
        write_manifest(
            manifest_path,
            {
                "schema": "reverselab.ctf_website.ai_manifest.v1",
                "case": "scope-test",
                "board": "ctf-website",
                "target": {"url": "http://example.test/"},
                "paths": {
                    "case": str(case_dir),
                    "exports": bad_exports,
                    "reports": str(workspace / "reports" / "ctf-website" / "scope-test"),
                },
                "baseline": {},
                "parsed": {"links": [], "scripts": [], "forms": []},
                "evidence": [],
                "dead_ends": [],
            },
        )
        with pytest.raises(ValueError, match="escapes workspace root"):
            ctf_autopilot.run_round(manifest_path, max_actions=1, execute=False, max_rounds=1)

    # existing_fingerprint_path must reject outside files and protected repo files
    outside_fp = tmp_path / "secret.json"
    outside_fp.write_text("{}", encoding="utf-8")
    repo_script = workspace / "scripts" / "misc" / "tool.py"
    repo_script.write_text("# code\n", encoding="utf-8")
    valid_fp = case_dir / "fingerprints.json"
    valid_fp.write_text("{}", encoding="utf-8")

    assert ctf_ai_next.existing_fingerprint_path({"fingerprints": str(outside_fp)}, None) == ""
    assert ctf_ai_next.existing_fingerprint_path({"fingerprints": str(repo_script)}, None) == ""
    assert ctf_ai_next.existing_fingerprint_path({"fingerprints": str(valid_fp)}, manifest_path) == str(valid_fp.resolve())


def test_autopilot_marks_nonzero_subcommands_as_failed(tmp_path, monkeypatch):
    manifest_path = tmp_path / "ai_manifest.json"
    fp_path = tmp_path / "fingerprints.json"
    fp_path.write_text('{"fingerprints": []}', encoding="utf-8")
    cve_dir = tmp_path / "reports" / "cve"
    cve_dir.mkdir(parents=True)
    manifest = {
        "case": "fail-status",
        "target": {"url": "http://example.test/"},
        "paths": {
            "case": str(tmp_path),
            "exports": str(tmp_path / "exports"),
            "reports": str(tmp_path / "reports"),
        },
        "fingerprints": str(fp_path),
        "cve_reports": str(cve_dir),
        "evidence": [],
    }
    write_manifest(manifest_path, manifest)
    monkeypatch.setattr(
        ctf_autopilot,
        "run_command",
        lambda cmd, timeout: {"command": cmd, "exit_code": 1, "stdout": "", "stderr": "boom"},
    )

    r1 = ctf_autopilot.run_attack_executor(manifest, manifest_path, probes=["routes"], timeout=5)
    assert r1["status"] == "failed"

    r2 = ctf_autopilot.run_fingerprint_cve_pipeline(manifest, manifest_path, no_network_cve=True, timeout=5)
    assert r2["status"] == "failed"

    r3 = ctf_autopilot.rebuild_cve_graph_chain(manifest, manifest_path, timeout=5)
    assert r3["status"] == "failed"


def test_failed_cve_pipeline_does_not_pollute_cve_reports_or_infinite_loop(tmp_path, monkeypatch):
    import ctf_ai_next

    manifest_path = tmp_path / "ai_manifest.json"
    fp_path = tmp_path / "fingerprints.json"
    fp_path.write_text('{"fingerprints": []}', encoding="utf-8")
    manifest = {
        "schema": "reverselab.ctf_website.ai_manifest.v1",
        "case": "cve-fail-converge",
        "board": "ctf-website",
        "target": {"url": "http://example.test/"},
        "paths": {
            "case": str(tmp_path),
            "exports": str(tmp_path / "exports"),
            "reports": str(tmp_path / "reports"),
        },
        "fingerprints": str(fp_path),
        "baseline": {"status": 200, "headers": {}},
        "parsed": {"links": [f"http://example.test/p{i}" for i in range(6)], "scripts": [], "forms": []},
        "hypotheses": [{"id": "H-1", "status": "dead"}],
        "evidence": [],
        "dead_ends": [
            {"action": "Run deterministic client and redirect probes"},
            {"action": "Run deterministic SSRF and file-read probes"},
        ],
    }
    write_manifest(manifest_path, manifest)

    monkeypatch.setattr(
        ctf_autopilot,
        "run_command",
        lambda cmd, timeout: {"command": cmd, "exit_code": 1, "stdout": "", "stderr": "no candidate CVEs found"},
    )

    loop_res = ctf_autopilot.run_loop(
        manifest_path,
        max_rounds=0,  # Unlimited — must terminate via dead_end promotion + exhaustion, never spin forever
        max_actions=4,
        interval_seconds=0,
        execute=True,
        no_network_cve=True,
        command_timeout=10,
    )
    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert loop_res["round_count"] <= 4
    assert loop_res["stop_reason"] in {"exhausted", "no_executable_actions"}
    assert "cve_reports" not in updated
    assert updated["evidence"] == []
    assert any(
        isinstance(d, dict) and d.get("action") == "Run fingerprint-to-CVE graph and chain pipeline"
        for d in updated["dead_ends"]
    )

    # Progress signature ignores volatile timestamps and failed-command evidence records
    m_base = {
        "evidence": [{"type": "http_baseline", "status": 200, "time": "2026-01-01T00:00:00Z"}],
        "dead_ends": [{"action": "A", "time": "2026-01-01T00:00:00Z"}],
    }
    m_noisy = {
        "evidence": [
            {"type": "http_baseline", "status": 200, "time": "2026-01-02T00:00:00Z"},
            {"type": "cve_pipeline", "exit_code": 1, "time": "2026-01-02T00:00:01Z"},
            {"type": "cve_graph_chain", "graph_exit_code": 1, "chain_exit_code": 0, "time": "2026-01-02T00:00:02Z"},
        ],
        "dead_ends": [{"action": "A", "time": "2026-01-02T00:00:00Z"}],
    }
    assert ctf_autopilot._manifest_progress_signature(m_base) == ctf_autopilot._manifest_progress_signature(m_noisy)

    # String dead_ends entries are also honored by ctf_ai_next._completed_history
    completed_actions, _, _ = ctf_ai_next._completed_history({"dead_ends": ["Run targeted route discovery"]})
    assert "Run targeted route discovery" in completed_actions


def test_successful_cve_pipeline_sets_cve_reports_only_when_json_present(tmp_path, monkeypatch):
    manifest_path = tmp_path / "ai_manifest.json"
    fp_path = tmp_path / "fingerprints.json"
    fp_path.write_text('{"fingerprints": [{"product": "demo"}]}', encoding="utf-8")
    reports_dir = tmp_path / "reports"
    cve_dir = reports_dir / "cve"

    def _base_manifest() -> dict:
        return {
            "case": "cve-ok",
            "target": {"url": "http://example.test/"},
            "paths": {
                "case": str(tmp_path),
                "exports": str(tmp_path / "exports"),
                "reports": str(reports_dir),
            },
            "fingerprints": str(fp_path),
            "evidence": [],
        }

    # Exit 0 but empty cve_out -> must NOT set cve_reports
    m1 = _base_manifest()
    write_manifest(manifest_path, m1)
    monkeypatch.setattr(
        ctf_autopilot,
        "run_command",
        lambda cmd, timeout: {"command": cmd, "exit_code": 0, "stdout": "", "stderr": ""},
    )
    res1 = ctf_autopilot.run_fingerprint_cve_pipeline(m1, manifest_path, no_network_cve=True, timeout=5)
    assert res1["status"] == "executed"
    assert "cve_reports" not in m1

    # Exit 0 with real CVE-*.json -> sets cve_reports and records evidence
    cve_dir.mkdir(parents=True, exist_ok=True)
    (cve_dir / "CVE-2024-36401.json").write_text("{}", encoding="utf-8")
    m2 = _base_manifest()
    write_manifest(manifest_path, m2)
    res2 = ctf_autopilot.run_fingerprint_cve_pipeline(m2, manifest_path, no_network_cve=True, timeout=5)
    assert res2["status"] == "executed"
    assert m2["cve_reports"] == str(cve_dir)
    assert any(ev.get("type") == "cve_pipeline" for ev in m2["evidence"])
