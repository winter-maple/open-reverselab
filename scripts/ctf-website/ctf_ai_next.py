#!/usr/bin/env python3
"""
Generate an AI-friendly next-action plan from a Web CTF ai_manifest.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.manifest import (  # noqa: E402
    allowed_manifest_roots as _core_allowed_manifest_roots,
    load_manifest,
)
from reverselab_core.winlinks import safe_is_file  # noqa: E402

_ALLOWED_FINGERPRINT_TOP_DIRS: frozenset[str] = frozenset(
    {"cases", "exports", "reports", "tmp", "work"}
)


def load(path: Path) -> dict:
    return load_manifest(path)


def _is_allowed_fingerprint_path(candidate: Path, manifest_path: Path | None) -> bool:
    try:
        resolved = candidate.expanduser().resolve()
    except OSError:
        return False
    roots = _core_allowed_manifest_roots(ROOT)
    for allowed_root in roots:
        if resolved.is_relative_to(allowed_root):
            rel = resolved.relative_to(allowed_root)
            if len(rel.parts) >= 2 and rel.parts[0].lower() in _ALLOWED_FINGERPRINT_TOP_DIRS:
                return True
            return False
    if manifest_path is not None:
        try:
            manifest_dir = manifest_path.expanduser().resolve().parent
        except OSError:
            return False
        if not any(manifest_dir.is_relative_to(r) for r in roots):
            return resolved.is_relative_to(manifest_dir) and resolved != manifest_dir
    return False


def existing_fingerprint_path(manifest: dict, manifest_path: Path | None = None) -> str:
    """Return the best known fingerprint file path if the manifest/case already has one."""
    candidates: list[Path] = []
    raw_paths = manifest.get("paths")
    paths = raw_paths if isinstance(raw_paths, dict) else {}
    for raw in [
        manifest.get("fingerprints"),
        paths.get("fingerprints"),
    ]:
        if raw:
            p = Path(str(raw)).expanduser()
            if not p.is_absolute():
                p = ROOT / p
            candidates.append(p)

    case_path = paths.get("case")
    if case_path:
        cp = Path(str(case_path)).expanduser()
        if not cp.is_absolute():
            cp = ROOT / cp
        candidates.append(cp / "fingerprints.json")
    if manifest_path:
        candidates.append(manifest_path.parent / "fingerprints.json")

    for candidate in candidates:
        if not _is_allowed_fingerprint_path(candidate, manifest_path):
            continue
        try:
            if safe_is_file(candidate):
                return str(candidate.resolve())
        except OSError:
            continue
    return ""


def _completed_history(manifest: dict) -> tuple[set[str], set[str], bool]:
    """Return (completed_actions, completed_commands, has_executed_rounds) from prior rounds and dead_ends."""
    completed_actions: set[str] = set()
    completed_commands: set[str] = set()
    raw_autopilot = manifest.get("autopilot")
    autopilot = raw_autopilot if isinstance(raw_autopilot, dict) else {}
    raw_rounds = autopilot.get("rounds")
    rounds = raw_rounds if isinstance(raw_rounds, list) else []
    has_executed_rounds = False
    for round_rec in rounds:
        if not isinstance(round_rec, dict):
            continue
        if round_rec.get("execute"):
            has_executed_rounds = True
        raw_actions = round_rec.get("actions")
        for item in raw_actions if isinstance(raw_actions, list) else []:
            if not isinstance(item, dict):
                continue
            raw_exec = item.get("execution")
            exec_info = raw_exec if isinstance(raw_exec, dict) else {}
            if exec_info.get("status") in {"executed", "ok"}:
                action_name = str(item.get("action") or "").strip()
                cmd_text = str(item.get("command") or "").strip()
                if action_name:
                    completed_actions.add(action_name)
                if cmd_text:
                    completed_commands.add(cmd_text)
    raw_dead = manifest.get("dead_ends")
    for dead in raw_dead if isinstance(raw_dead, list) else []:
        if isinstance(dead, str):
            text = dead.strip()
            if text:
                completed_actions.add(text)
            continue
        if isinstance(dead, dict):
            if dead.get("reopen_reason"):
                continue
            action_name = str(dead.get("action") or "").strip()
            cmd_text = str(dead.get("command") or "").strip()
            if action_name:
                completed_actions.add(action_name)
            if cmd_text:
                completed_commands.add(cmd_text)
    return completed_actions, completed_commands, has_executed_rounds


def plan(manifest: dict, manifest_path: Path | None = None) -> dict:
    raw_parsed = manifest.get("parsed")
    parsed = raw_parsed if isinstance(raw_parsed, dict) else {}
    raw_baseline = manifest.get("baseline")
    baseline = raw_baseline if isinstance(raw_baseline, dict) else {}
    raw_target = manifest.get("target")
    target = raw_target if isinstance(raw_target, dict) else {}
    raw_paths = manifest.get("paths")
    paths = raw_paths if isinstance(raw_paths, dict) else {}
    actions: list[dict] = []
    completed_actions, completed_commands, has_executed_rounds = _completed_history(manifest)

    if not baseline:
        actions.append({
            "priority": "P0",
            "action": "Collect HTTP baseline",
            "command": f"python scripts/ctf-website/http_probe.py {target.get('url') or '<url>'}",
            "why": "No baseline response is recorded.",
            "kb_files": ["01-recon/recon-routing.md", "attack-network.md"],
        })

    scripts = parsed.get("scripts") or []
    if scripts:
        actions.append({
            "priority": "P0",
            "action": "Inspect JavaScript runtime and API routes",
            "command": f"python scripts/ctf-website/ctf_attack_executor.py {manifest_path or '<manifest>'} --probe javascript",
            "why": f"{len(scripts)} script asset(s) discovered.",
            "kb_files": ["07-client/js-runtime.md", "07-client/web-crypto-abuse.md"],
        })

    forms = parsed.get("forms") or []
    if forms:
        actions.append({
            "priority": "P1",
            "action": "Probe forms for auth/injection/state bugs",
            "command": f"python scripts/ctf-website/ctf_attack_executor.py {manifest_path or '<manifest>'} --probe sqli --probe xss",
            "why": f"{len(forms)} form(s) discovered.",
            "kb_files": ["03-injection/sqli-nosqli.md", "03-injection/ssti.md", "03-injection/hpp-crlf.md"],
        })

    links = parsed.get("links") or []
    if len(links) < 5:
        actions.append({
            "priority": "P1",
            "action": "Run targeted route discovery",
            "command": f"python scripts/ctf-website/ctf_attack_executor.py {manifest_path or '<manifest>'} --probe routes",
            "why": "Route map is sparse.",
        })
    if links or baseline:
        actions.append({
            "priority": "P1",
            "action": "Run deterministic client and redirect probes",
            "command": f"python scripts/ctf-website/ctf_attack_executor.py {manifest_path or '<manifest>'} --probe cors --probe open_redirect --probe xss",
            "why": "Client-side and redirect probes are always useful once a reachable target exists.",
            "kb_files": ["07-client/cors-csrf.md", "04-ssrf/open-redirect.md", "07-client/admin-bot-xss.md"],
        })
    if links:
        actions.append({
            "priority": "P1",
            "action": "Run deterministic SSRF and file-read probes",
            "command": f"python scripts/ctf-website/ctf_attack_executor.py {manifest_path or '<manifest>'} --probe ssrf --probe lfi",
            "why": "Links with parameters can expose URL/file parameters.",
            "kb_files": ["04-ssrf/ssrf.md", "06-file-attacks/file-upload-xxe-lfi.md"],
        })

    headers = baseline.get("headers") or {}
    header_text = json.dumps(headers).lower()
    if any(x in header_text for x in ["express", "next", "spring", "struts", "django", "flask", "laravel", "php"]):
        actions.append({
            "priority": "P1",
            "action": "Fingerprint framework version and build CVE chain candidates",
            "command": "Record product/version evidence into cases/<case>/fingerprints.json, then run scripts/ctf-website/fingerprint_cve_pipeline.py --fingerprints cases/<case>/fingerprints.json --per-fingerprint-limit 5 --max-cves 10.",
            "why": "Framework/product signal appears in headers.",
        })

    fingerprints = existing_fingerprint_path(manifest, manifest_path)
    if fingerprints:
        actions.append({
            "priority": "P0",
            "action": "Run fingerprint-to-CVE graph and chain pipeline",
            "command": f"python scripts/ctf-website/fingerprint_cve_pipeline.py --fingerprints {fingerprints} --per-fingerprint-limit 5 --max-cves 10",
            "why": f"Fingerprint evidence file exists: {fingerprints}",
        })
    elif baseline or parsed:
        actions.append({
            "priority": "P1",
            "action": "Create version fingerprint evidence file",
            "command": f"Copy templates/cases/fingerprints.json to {paths.get('case', '<case>')}/fingerprints.json and fill product/version/source/url/evidence.",
            "why": "Multi-CVE chaining needs explicit product/version evidence before CVE correlation.",
        })

    cve_reports = manifest.get("cve_reports") or paths.get("cve_reports")
    if cve_reports:
        actions.append({
            "priority": "P0",
            "action": "Rebuild CVE correlation graph and multi-CVE chain plan",
            "command": f"python scripts/ctf-website/cve_graph.py --from-dir {cve_reports}; python scripts/ctf-website/cve_chain_planner.py --from-dir {cve_reports}",
            "why": "CVE enrichment artifacts are already present; prioritize exploit-chain validation over more broad recon.",
        })

    if completed_actions or completed_commands:
        actions = [
            item
            for item in actions
            if str(item.get("action") or "").strip() not in completed_actions
            and str(item.get("command") or "").strip() not in completed_commands
        ]

    if not has_executed_rounds or actions:
        actions.append({
            "priority": "P2",
            "action": "Update evidence and dead-end log",
            "command": f"Edit {paths.get('case', '<case>')}/ai_manifest.json and case notes after each decisive test.",
            "why": "Keeps the AI state machine aligned with runtime evidence.",
        })

    priority_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    actions = sorted(
        actions,
        key=lambda item: (priority_order.get(str(item.get("priority")), 99), str(item.get("action", ""))),
    )

    return {
        "case": manifest.get("case"),
        "target": target,
        "action_count": len(actions),
        "actions": actions,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", help="Path to ai_manifest.json")
    parser.add_argument("--out", default="", help="Optional markdown output path")
    args = parser.parse_args(argv)
    manifest_path = Path(args.manifest)
    result = plan(load(manifest_path), manifest_path)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.out:
        lines = [f"# AI Next Plan: {result.get('case')}", ""]
        for item in result["actions"]:
            lines += [
                f"## {item['priority']} - {item['action']}",
                "",
                f"- Why: {item['why']}",
                f"- Command/Method: `{item['command']}`",
                "",
            ]
        Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
