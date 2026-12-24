#!/usr/bin/env python3
"""Compute deterministic loop status for a Web CTF ai_manifest.json."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.manifest import (  # noqa: E402
    load_manifest,
    resolve_manifest_path as _core_resolve_manifest_path,
    save_manifest,
)


TERMINAL_HYPOTHESIS_STATES = {
    "dead",
    "failed",
    "false_positive",
    "confirmed-negative",
    "done",
    "rejected",
    "confirmed",
}
_REJECTED_EVIDENCE_STATES = {"rejected", "false_positive", "dead", "failed", "confirmed-negative"}
_FLAG_RE = re.compile(r"\b(?:flag|ctf|dasctf|nssctf|htb|picoctf)\{[^}\s]{3,}\}", re.I)


def parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def has_flag_evidence(manifest: dict[str, Any]) -> bool:
    raw_ev = manifest.get("evidence")
    if not isinstance(raw_ev, list):
        return False
    for item in raw_ev:
        if isinstance(item, str):
            if _FLAG_RE.search(item):
                return True
            continue
        if not isinstance(item, dict):
            continue
        ev_status = str(item.get("evidence_status") or item.get("status") or "").strip().lower()
        if ev_status in _REJECTED_EVIDENCE_STATES:
            continue
        item_type = str(item.get("type", "")).lower()
        if item_type in {"flag", "ctf_flag", "solve", "solved"}:
            return True
        text = json.dumps(item, ensure_ascii=False)
        if _FLAG_RE.search(text):
            return True
    return False


def round_count(manifest: dict[str, Any]) -> int:
    autopilot = manifest.get("autopilot")
    if not isinstance(autopilot, dict):
        return 0
    rounds = autopilot.get("rounds")
    return len(rounds) if isinstance(rounds, list) else 0


def _is_terminal_entry(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    return str(item.get("status", "")).lower() in TERMINAL_HYPOTHESIS_STATES


def paths_exhausted(manifest: dict[str, Any]) -> bool:
    raw_hyp = manifest.get("hypotheses")
    hypotheses = raw_hyp if isinstance(raw_hyp, list) else []
    raw_actions = manifest.get("next_actions")
    next_actions = [x for x in (raw_actions if isinstance(raw_actions, list) else []) if str(x).strip()]
    raw_focus = manifest.get("next_round_focus")
    next_round_focus = [x for x in (raw_focus if isinstance(raw_focus, list) else []) if x]
    raw_paths = manifest.get("attack_paths")
    attack_paths = [
        x for x in (raw_paths if isinstance(raw_paths, list) else []) if x and not _is_terminal_entry(x)
    ]
    if next_actions or next_round_focus or attack_paths:
        return False
    if hypotheses:
        return all(_is_terminal_entry(item) for item in hypotheses)
    raw_auto = manifest.get("autopilot")
    autopilot = raw_auto if isinstance(raw_auto, dict) else {}
    return round_count(manifest) > 0 and str(autopilot.get("status") or "").lower() == "running"


def evaluate_manifest(manifest: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    if has_flag_evidence(manifest):
        return {"status": "DONE", "reason": "flag or solved evidence recorded"}

    if paths_exhausted(manifest):
        return {"status": "EXHAUSTED", "reason": "all hypotheses and attack paths are exhausted"}

    raw_focus = manifest.get("next_round_focus")
    focus_count = len(raw_focus) if isinstance(raw_focus, list) else 0
    raw_actions = manifest.get("next_actions")
    action_count = len(raw_actions) if isinstance(raw_actions, list) else 0
    return {
        "status": "CONTINUE",
        "reason": f"pending focus/actions remain: focus={focus_count}, actions={action_count}",
    }


def resolve_manifest_path(raw_path: str) -> Path:
    return _core_resolve_manifest_path(raw_path, ROOT)


def load(path: Path) -> dict[str, Any]:
    return load_manifest(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute CTF loop status from ai_manifest.json.")
    parser.add_argument("manifest", help="Path to ai_manifest.json")
    parser.add_argument("--write", action="store_true", help="Write loop_status back to the manifest.")
    args = parser.parse_args(argv)

    manifest_path = resolve_manifest_path(args.manifest)
    manifest = load(manifest_path)
    status = evaluate_manifest(manifest)
    if args.write:
        manifest["loop_status"] = status
        save_manifest(manifest_path, manifest)
    print(json.dumps({"manifest": str(manifest_path), "loop_status": status}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
