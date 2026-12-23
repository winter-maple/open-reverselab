from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = ROOT / "scripts" / "ctf-website"
sys.path.insert(0, str(SCRIPT_DIR))

import ctf_ai_next  # noqa: E402
import ctf_autopilot  # noqa: E402


def write_manifest(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def base_manifest(tmp_path: Path, **overrides) -> dict:
    manifest = {
        "schema": "reverselab.ctf_website.ai_manifest.v1",
        "case": "focus-contract",
        "board": "ctf-website",
        "target": {"url": "http://example.test/"},
        "paths": {
            "case": str(tmp_path),
            "exports": str(tmp_path / "exports"),
            "reports": str(tmp_path / "reports"),
        },
        "baseline": {},
        "parsed": {"links": [], "scripts": [], "forms": []},
        "evidence": [],
        "dead_ends": [],
    }
    manifest.update(overrides)
    return manifest


def test_merge_focus_keeps_structured_entries_only():
    structured = {
        "action": "Probe boolean SQLi on /search?q",
        "trigger": "error-based probe returned 500 with SQL text",
        "expected_evidence": "boolean true/false response delta",
        "stop_condition": "no delta after 10 encoding variants",
        "priority": 1,
    }
    stale_planner = {"action": "Collect HTTP baseline", "priority": "P0", "reason": "old"}
    incoming = {"action": "Collect HTTP baseline", "priority": "P0", "reason": "new"}

    merged = ctf_autopilot.merge_focus([structured, stale_planner], [incoming])

    assert structured in merged
    assert incoming in merged
    # planner 条目每轮由 planner 重建：旧条目不能跨轮累积，否则 loop 永不收敛。
    assert stale_planner not in merged


def test_merge_focus_dedupes_by_action_key():
    structured = {"action": "Probe SQLi", "trigger": "error delta"}
    planner = {"action": "Probe SQLi", "priority": "P1", "reason": "planned"}
    merged = ctf_autopilot.merge_focus([structured], [planner])
    assert merged == [structured]


def test_reopen_reason_reschedules_dead_end_action():
    closed = {
        "target": {"url": "http://example.test/"},
        "paths": {},
        "baseline": {},
        "parsed": {"links": [], "scripts": [], "forms": []},
        "dead_ends": [{"action": "Collect HTTP baseline"}],
    }
    planned_closed = ctf_ai_next.plan(closed)
    assert all(a["action"] != "Collect HTTP baseline" for a in planned_closed["actions"])

    reopened = {
        "target": {"url": "http://example.test/"},
        "paths": {},
        "baseline": {},
        "parsed": {"links": [], "scripts": [], "forms": []},
        "dead_ends": [{"action": "Collect HTTP baseline", "reopen_reason": "new vhost found"}],
    }
    planned_reopened = ctf_ai_next.plan(reopened)
    assert any(a["action"] == "Collect HTTP baseline" for a in planned_reopened["actions"])


def test_run_round_preserves_structured_focus(tmp_path):
    structured = {
        "action": "Probe GraphQL alias amplification",
        "trigger": "introspection enabled",
        "expected_evidence": "batched alias response",
        "stop_condition": "no batch support",
        "priority": 1,
    }
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(manifest_path, base_manifest(tmp_path, next_round_focus=[structured]))

    ctf_autopilot.run_round(manifest_path, max_actions=1, execute=False, max_rounds=1)

    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert structured in updated["next_round_focus"]
