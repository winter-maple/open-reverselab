#!/usr/bin/env python3
"""
Stateful Web CTF autopilot controller.

The controller turns ctf_ai_next.py's advisory plan into repeatable rounds with
checkpoint and manifest write-back.  It deliberately executes only a
small allowlist of deterministic actions; everything else is recorded as a
next-round AI task.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

import ctf_ai_next
import ctf_intake
import ctf_loop_status


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.manifest import (  # noqa: E402
    allowed_manifest_roots as _core_allowed_manifest_roots,
    load_manifest,
    resolve_manifest_path as _core_resolve_manifest_path,
    resolve_workspace_subdir,
    save_manifest,
)
from reverselab_core.toolchain import discover_data_root  # noqa: E402, F401

SCHEMA = "reverselab.ctf_website.ai_manifest.v1"
AUTOPILOT_SCHEMA = "reverselab.ctf_website.autopilot.v1"
MAX_CONSECUTIVE_ACTION_FAILURES = 2


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _allowed_manifest_roots() -> list[Path]:
    return _core_allowed_manifest_roots(ROOT)


def resolve_manifest_path(raw_path: str) -> Path:
    return _core_resolve_manifest_path(raw_path, ROOT)


def resolve_workspace_path(
    raw_path: str,
    fallback: Path,
    *,
    manifest_path: Path | None = None,
    allow_manifest_parent: bool = False,
    allowed_subdir: str | tuple[str, ...] | None = None,
) -> Path:
    candidate: str | Path = raw_path.strip() if isinstance(raw_path, str) and raw_path.strip() else fallback
    roots = _allowed_manifest_roots()
    scoped_subdirs = (
        (allowed_subdir,)
        if isinstance(allowed_subdir, str)
        else tuple(allowed_subdir)
        if allowed_subdir
        else ()
    )
    for allowed_root in roots:
        try:
            resolved = resolve_workspace_subdir(candidate, allowed_root, allow_root=False)
        except ValueError:
            continue
        if scoped_subdirs:
            if not any(
                resolved.is_relative_to((allowed_root / sub).resolve())
                and resolved != (allowed_root / sub).resolve()
                for sub in scoped_subdirs
            ):
                continue
        return resolved
    if manifest_path is not None:
        resolved_manifest = manifest_path.resolve()
        if not any(resolved_manifest.is_relative_to(r) for r in roots):
            return resolve_workspace_subdir(
                candidate,
                resolved_manifest.parent,
                allow_root=allow_manifest_parent,
            )
    raise ValueError(f"path escapes workspace root: {candidate}")


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path.resolve())


def ensure_manifest_shape(manifest: dict[str, Any], manifest_path: Path) -> None:
    manifest.setdefault("schema", SCHEMA)
    manifest.setdefault("case", manifest_path.parent.name)
    manifest.setdefault("board", "ctf-website")
    if not isinstance(manifest.get("target"), dict):
        manifest["target"] = {}
    if not isinstance(manifest.get("paths"), dict):
        manifest["paths"] = {}
    if not isinstance(manifest.get("baseline"), dict):
        manifest["baseline"] = {}
    if not isinstance(manifest.get("parsed"), dict):
        manifest["parsed"] = {"links": [], "scripts": [], "forms": []}
    if not isinstance(manifest.get("hypotheses"), list):
        manifest["hypotheses"] = []
    if not isinstance(manifest.get("next_actions"), list):
        manifest["next_actions"] = []
    if not isinstance(manifest.get("next_round_focus"), list):
        manifest["next_round_focus"] = []
    if not isinstance(manifest.get("attack_paths"), list):
        manifest["attack_paths"] = []
    if not isinstance(manifest.get("loop_status"), dict):
        manifest["loop_status"] = {"status": "CONTINUE", "reason": "manifest shape initialized"}
    if not isinstance(manifest.get("evidence"), list):
        manifest["evidence"] = []
    if not isinstance(manifest.get("dead_ends"), list):
        manifest["dead_ends"] = []

    paths = manifest["paths"]
    paths.setdefault("case", str(manifest_path.parent))
    case_slug = str(manifest.get("case") or manifest_path.parent.name)
    paths.setdefault("exports", str(ROOT / "exports" / "ctf-website" / case_slug))
    paths.setdefault("reports", str(ROOT / "reports" / "ctf-website" / case_slug))
    resolve_workspace_path(
        str(paths.get("case") or ""),
        manifest_path.parent,
        manifest_path=manifest_path,
        allow_manifest_parent=True,
        allowed_subdir="cases",
    )
    resolve_workspace_path(
        str(paths.get("exports") or ""),
        ROOT / "exports" / "ctf-website" / case_slug,
        manifest_path=manifest_path,
        allowed_subdir="exports",
    )
    resolve_workspace_path(
        str(paths.get("reports") or ""),
        ROOT / "reports" / "ctf-website" / case_slug,
        manifest_path=manifest_path,
        allowed_subdir="reports",
    )


def append_evidence(manifest: dict[str, Any], evidence: dict[str, Any]) -> None:
    if not isinstance(manifest.get("evidence"), list):
        manifest["evidence"] = []
    manifest["evidence"].append(
        {
            "time": utc_now(),
            "source": "ctf_autopilot",
            **evidence,
        }
    )


def _manifest_dict(manifest: dict[str, Any], key: str) -> dict[str, Any]:
    raw = manifest.get(key)
    return raw if isinstance(raw, dict) else {}


def case_path(manifest: dict[str, Any], manifest_path: Path) -> Path:
    return resolve_workspace_path(
        str(_manifest_dict(manifest, "paths").get("case", "")),
        manifest_path.parent,
        manifest_path=manifest_path,
        allow_manifest_parent=True,
        allowed_subdir="cases",
    )


def reports_path(manifest: dict[str, Any], manifest_path: Path) -> Path:
    fallback = ROOT / "reports" / "ctf-website" / str(manifest.get("case") or manifest_path.parent.name)
    path = resolve_workspace_path(
        str(_manifest_dict(manifest, "paths").get("reports", "")),
        fallback,
        manifest_path=manifest_path,
        allowed_subdir="reports",
    )
    path.mkdir(parents=True, exist_ok=True)
    return path


def collect_http_baseline(manifest: dict[str, Any], manifest_path: Path) -> dict[str, Any]:
    target_url = str(_manifest_dict(manifest, "target").get("url") or "").strip()
    if not target_url:
        return {"status": "skipped", "reason": "target.url is empty"}

    baseline = ctf_intake.fetch(target_url)
    parser = ctf_intake.LinkParser()
    parser.feed(baseline.get("body_text", ""))
    base = baseline.get("final_url") or target_url
    manifest["baseline"] = {k: v for k, v in baseline.items() if k != "body_text"}
    manifest["parsed"] = {
        "links": sorted({urllib.parse.urljoin(base, value) for value in parser.links}),
        "scripts": sorted({urllib.parse.urljoin(base, value) for value in parser.scripts}),
        "forms": parser.forms,
    }
    manifest["error"] = ""

    exports_dir = resolve_workspace_path(
        str(_manifest_dict(manifest, "paths").get("exports", "")),
        ROOT / "exports" / "ctf-website" / str(manifest.get("case") or manifest_path.parent.name),
        manifest_path=manifest_path,
        allowed_subdir="exports",
    )
    exports_dir.mkdir(parents=True, exist_ok=True)
    body_path = exports_dir / "baseline_body.html"
    if baseline.get("body_text"):
        body_path.write_text(baseline["body_text"], encoding="utf-8")

    append_evidence(
        manifest,
        {
            "type": "http_baseline",
            "url": target_url,
            "status_code": baseline.get("status"),
            "elapsed_ms": baseline.get("elapsed_ms"),
            "body_size": baseline.get("body_size"),
            "artifact": display_path(body_path) if body_path.exists() else "",
        },
    )
    save_manifest(manifest_path, manifest)
    return {
        "status": "executed",
        "handler": "collect_http_baseline",
        "status_code": baseline.get("status"),
        "links": len(manifest["parsed"]["links"]),
        "scripts": len(manifest["parsed"]["scripts"]),
        "forms": len(manifest["parsed"]["forms"]),
    }


def create_fingerprint_template(manifest: dict[str, Any], manifest_path: Path) -> dict[str, Any]:
    out_path = case_path(manifest, manifest_path) / "fingerprints.json"
    if out_path.exists():
        return {"status": "skipped", "handler": "create_fingerprint_template", "reason": "already exists", "path": str(out_path)}

    template_path = ROOT / "templates" / "cases" / "fingerprints.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if template_path.exists():
        data = json.loads(template_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {"target": "", "url": "", "timestamp": "", "fingerprints": []}
    else:
        data = {"target": "", "url": "", "timestamp": "", "fingerprints": []}

    target_url = str(_manifest_dict(manifest, "target").get("url") or "")
    data["target"] = manifest.get("case", "")
    data["url"] = target_url
    data["timestamp"] = utc_now()
    tmp = out_path.with_name(f".{out_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, out_path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    manifest["fingerprints"] = str(out_path)
    append_evidence(
        manifest,
        {
            "type": "fingerprint_template",
            "artifact": display_path(out_path),
            "note": "Fill product/version evidence before running CVE correlation.",
        },
    )
    save_manifest(manifest_path, manifest)
    return {"status": "executed", "handler": "create_fingerprint_template", "path": str(out_path)}


def run_command(cmd: list[str], timeout: int) -> dict[str, Any]:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    result = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=timeout,
    )
    return {
        "command": cmd,
        "exit_code": result.returncode,
        "stdout": result.stdout[-8192:],
        "stderr": result.stderr[-4096:],
    }


def run_attack_executor(
    manifest: dict[str, Any],
    manifest_path: Path,
    *,
    probes: list[str],
    timeout: int,
) -> dict[str, Any]:
    # Flush in-memory baseline/evidence updates before spawning subprocess so reloading
    # manifest_path afterwards does not clobber earlier actions in the same round.
    save_manifest(manifest_path, manifest)
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "ctf-website" / "ctf_attack_executor.py"),
        str(manifest_path),
    ]
    for probe in probes:
        cmd.extend(["--probe", probe])
    result = run_command(cmd, timeout)
    try:
        refreshed = load_manifest(manifest_path)
        manifest.clear()
        manifest.update(refreshed)
    except Exception:
        pass
    status = "executed" if result.get("exit_code") == 0 else "failed"
    return {"status": status, "handler": "run_attack_executor", "probes": probes, **result}


def run_fingerprint_cve_pipeline(
    manifest: dict[str, Any],
    manifest_path: Path,
    *,
    no_network_cve: bool,
    timeout: int,
) -> dict[str, Any]:
    fingerprint_path = ctf_ai_next.existing_fingerprint_path(manifest, manifest_path)
    if not fingerprint_path:
        return {"status": "skipped", "handler": "run_fingerprint_cve_pipeline", "reason": "fingerprints.json is missing"}

    report_dir = reports_path(manifest, manifest_path)
    cve_out = report_dir / "cve"
    graph_out = report_dir / "cve-graph"
    chain_out = report_dir / "cve-chain"
    pipeline_out = report_dir / "fingerprint-cve"
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "ctf-website" / "fingerprint_cve_pipeline.py"),
        "--fingerprints",
        fingerprint_path,
        "--cve-out",
        str(cve_out),
        "--graph-out",
        str(graph_out),
        "--chain-out",
        str(chain_out),
        "--pipeline-out",
        str(pipeline_out),
        "--per-fingerprint-limit",
        "5",
        "--max-cves",
        "10",
    ]
    if no_network_cve:
        cmd.append("--no-network")

    result = run_command(cmd, timeout)
    ok = result.get("exit_code") == 0
    has_cve_reports = ok and cve_out.is_dir() and any(cve_out.glob("CVE-*.json"))
    if has_cve_reports:
        manifest["cve_reports"] = str(cve_out)
    if ok:
        append_evidence(
            manifest,
            {
                "type": "cve_pipeline",
                "fingerprints": str(Path(fingerprint_path).resolve()),
                "exit_code": result["exit_code"],
                "reports": display_path(report_dir),
            },
        )
    status = "executed" if ok else "failed"
    return {"status": status, "handler": "run_fingerprint_cve_pipeline", **result}


def rebuild_cve_graph_chain(manifest: dict[str, Any], manifest_path: Path, *, timeout: int) -> dict[str, Any]:
    cve_reports = str(manifest.get("cve_reports") or _manifest_dict(manifest, "paths").get("cve_reports") or "")
    if not cve_reports:
        return {"status": "skipped", "handler": "rebuild_cve_graph_chain", "reason": "cve_reports path is missing"}

    report_dir = reports_path(manifest, manifest_path)
    cve_reports_dir = resolve_workspace_path(
        cve_reports,
        report_dir / "cve",
        manifest_path=manifest_path,
        allowed_subdir=("reports", "exports", "cases"),
    )
    graph_out = report_dir / "cve-graph"
    chain_out = report_dir / "cve-chain"
    graph = run_command(
        [
            sys.executable,
            str(ROOT / "scripts" / "ctf-website" / "cve_graph.py"),
            "--from-dir",
            str(cve_reports_dir),
            "--out",
            str(graph_out),
        ],
        timeout,
    )
    chain = run_command(
        [
            sys.executable,
            str(ROOT / "scripts" / "ctf-website" / "cve_chain_planner.py"),
            "--from-dir",
            str(cve_reports_dir),
            "--out",
            str(chain_out),
        ],
        timeout,
    )
    ok = graph.get("exit_code") == 0 and chain.get("exit_code") == 0
    if ok:
        append_evidence(
            manifest,
            {
                "type": "cve_graph_chain",
                "cve_reports": cve_reports,
                "graph_exit_code": graph["exit_code"],
                "chain_exit_code": chain["exit_code"],
            },
        )
    status = "executed" if ok else "failed"
    return {"status": status, "handler": "rebuild_cve_graph_chain", "graph": graph, "chain": chain}


def execute_action(
    action: dict[str, Any],
    manifest: dict[str, Any],
    manifest_path: Path,
    *,
    no_network_cve: bool,
    command_timeout: int,
) -> dict[str, Any]:
    action_name = str(action.get("action") or "")
    try:
        if action_name == "Collect HTTP baseline":
            return collect_http_baseline(manifest, manifest_path)
        if action_name == "Run targeted route discovery":
            return run_attack_executor(manifest, manifest_path, probes=["routes"], timeout=command_timeout)
        if action_name == "Inspect JavaScript runtime and API routes":
            return run_attack_executor(manifest, manifest_path, probes=["javascript"], timeout=command_timeout)
        if action_name == "Probe forms for auth/injection/state bugs":
            return run_attack_executor(manifest, manifest_path, probes=["sqli", "xss"], timeout=command_timeout)
        if action_name == "Run deterministic client and redirect probes":
            return run_attack_executor(manifest, manifest_path, probes=["cors", "open_redirect", "xss"], timeout=command_timeout)
        if action_name == "Run deterministic SSRF and file-read probes":
            return run_attack_executor(manifest, manifest_path, probes=["ssrf", "lfi"], timeout=command_timeout)
        if action_name == "Create version fingerprint evidence file":
            return create_fingerprint_template(manifest, manifest_path)
        if action_name == "Run fingerprint-to-CVE graph and chain pipeline":
            return run_fingerprint_cve_pipeline(
                manifest,
                manifest_path,
                no_network_cve=no_network_cve,
                timeout=command_timeout,
            )
        if action_name == "Rebuild CVE correlation graph and multi-CVE chain plan":
            return rebuild_cve_graph_chain(manifest, manifest_path, timeout=command_timeout)
        return {
            "status": "agent_required",
            "reason": "no deterministic allowlist handler; queue for the next AI-driven attack round",
        }
    except subprocess.TimeoutExpired as exc:
        return {"status": "error", "error": f"timeout after {exc.timeout}s", "handler": action_name}
    except Exception as exc:
        return {"status": "error", "error": repr(exc), "handler": action_name}


def select_actions(plan_result: dict[str, Any], max_actions: int) -> list[dict[str, Any]]:
    actions = list(plan_result.get("actions") or [])
    if max_actions <= 0:
        return actions
    return actions[:max_actions]


def _focus_key(entry: Any) -> str:
    if isinstance(entry, str):
        return entry.strip().lower()
    if not isinstance(entry, dict):
        return ""
    for key in ("action", "claim", "trigger", "worker"):
        value = str(entry.get(key) or "").strip()
        if value:
            return value.lower()
    return ""


_STRUCTURED_FOCUS_KEYS = (
    "trigger",
    "expected_evidence",
    "stop_condition",
    "claim",
    "hypothesis",
    "reproduction",
)


def _is_structured_focus(entry: Any) -> bool:
    return isinstance(entry, dict) and any(
        str(entry.get(key) or "").strip() for key in _STRUCTURED_FOCUS_KEYS
    )


def merge_focus(existing: list[Any], incoming: list[Any]) -> list[Any]:
    """保留 agent 写入的结构化 focus，planner 条目每轮重建、不跨轮累积。

    ctf-24h-round 阶段四会写入带 trigger/expected_evidence/stop_condition 的
    结构化条目，这些条目 planner 无法重新生成，必须跨轮保留；而
    {action, priority, reason} 形状的 planner 条目每轮由 planner 重新推导，
    合并进来会让陈旧的 focus 永远非空，导致 loop 永不收敛到 EXHAUSTED。
    """
    kept = [entry for entry in existing if _is_structured_focus(entry)]
    merged: list[Any] = []
    seen: set[str] = set()
    for entry in kept + list(incoming):
        key = _focus_key(entry)
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        merged.append(entry)
    return merged


def _consecutive_action_failures(rounds: list[dict[str, Any]], action_name: str) -> int:
    """Count consecutive trailing executed rounds where `action_name` failed or errored."""
    streak = 0
    for round_rec in reversed(rounds):
        if not isinstance(round_rec, dict) or not round_rec.get("execute"):
            continue
        raw_actions = round_rec.get("actions")
        matched = [
            item
            for item in (raw_actions if isinstance(raw_actions, list) else [])
            if isinstance(item, dict) and str(item.get("action") or "").strip() == action_name
        ]
        if not matched:
            continue
        statuses = {
            str((item["execution"] if isinstance(item.get("execution"), dict) else {}).get("status") or "").lower()
            for item in matched
        }
        if statuses & {"executed", "ok"}:
            break
        if statuses <= {"failed", "error"}:
            streak += 1
        else:
            break
    return streak


def _promote_repeated_failures_to_dead_ends(
    manifest: dict[str, Any],
    round_record: dict[str, Any],
    *,
    max_failures: int = MAX_CONSECUTIVE_ACTION_FAILURES,
) -> set[str]:
    """Promote deterministically failing actions to `dead_ends` after `max_failures` consecutive rounds."""
    if not isinstance(round_record, dict) or not round_record.get("execute"):
        return set()
    autopilot = _manifest_dict(manifest, "autopilot")
    raw_rounds = autopilot.get("rounds")
    rounds = [r for r in raw_rounds if isinstance(r, dict)] if isinstance(raw_rounds, list) else []
    if not isinstance(manifest.get("dead_ends"), list):
        manifest["dead_ends"] = []
    dead_ends = manifest["dead_ends"]
    active_dead = {
        str(entry.get("action") or "").strip()
        for entry in dead_ends
        if isinstance(entry, dict) and not entry.get("reopen_reason")
    }
    promoted: set[str] = set()
    raw_actions = round_record.get("actions")
    for item in raw_actions if isinstance(raw_actions, list) else []:
        if not isinstance(item, dict):
            continue
        exec_info = item.get("execution") if isinstance(item.get("execution"), dict) else {}
        if str(exec_info.get("status") or "").lower() not in {"failed", "error"}:
            continue
        action_name = str(item.get("action") or "").strip()
        if not action_name:
            continue
        streak = _consecutive_action_failures(rounds, action_name)
        if streak < max_failures:
            continue
        promoted.add(action_name)
        if action_name in active_dead:
            continue
        cmd_text = str(item.get("command") or "").strip()
        err_detail = str(exec_info.get("error") or exec_info.get("stderr") or "").strip()[:240]
        reason = f"failed {streak} consecutive rounds"
        if err_detail:
            reason = f"{reason}: {err_detail}"
        dead_ends.append(
            {
                "time": utc_now(),
                "source": "ctf_autopilot",
                "action": action_name,
                "command": cmd_text,
                "reason": reason,
                "consecutive_failures": streak,
            }
        )
        active_dead.add(action_name)
    return promoted


def update_autopilot_state(
    manifest: dict[str, Any],
    *,
    round_record: dict[str, Any],
    max_rounds: int,
    execute: bool,
) -> None:
    if not isinstance(manifest.get("autopilot"), dict):
        manifest["autopilot"] = {}
    state = manifest["autopilot"]
    state.setdefault("schema", AUTOPILOT_SCHEMA)
    state.setdefault("started_at", round_record["started_at"])
    state["updated_at"] = utc_now()
    state["status"] = "running" if execute else "dry_run"
    state["loop"] = {
        "max_rounds": max_rounds,
        "execute": execute,
    }
    if not isinstance(state.get("rounds"), list):
        state["rounds"] = []
    state["rounds"].append(round_record)
    state["last_round_id"] = round_record["round_id"]
    promoted_dead = _promote_repeated_failures_to_dead_ends(manifest, round_record)
    raw_actions = round_record.get("actions")
    action_items = [item for item in raw_actions if isinstance(item, dict)] if isinstance(raw_actions, list) else []
    manifest["next_actions"] = [
        item.get("action", "")
        for item in action_items
        if item.get("action") and str(item.get("action") or "").strip() not in promoted_dead
    ]
    planner_focus = [
        {
            "action": item.get("action", ""),
            "priority": item.get("priority", ""),
            "reason": item.get("why", ""),
        }
        for item in action_items
        if (item["execution"] if isinstance(item.get("execution"), dict) else {}).get("status")
        in {"agent_required", "planned", "error"}
        and str(item.get("action") or "").strip() not in promoted_dead
    ]
    raw_existing_focus = manifest.get("next_round_focus")
    existing_focus = raw_existing_focus if isinstance(raw_existing_focus, list) else []
    manifest["next_round_focus"] = merge_focus(existing_focus, planner_focus)
    manifest["loop_status"] = ctf_loop_status.evaluate_manifest(manifest)


def run_round(
    manifest_path: Path,
    *,
    max_actions: int = 0,
    execute: bool = False,
    no_network_cve: bool = True,
    command_timeout: int = 600,
    max_rounds: int = 0,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    ensure_manifest_shape(manifest, manifest_path)

    plan_result = ctf_ai_next.plan(manifest, manifest_path)
    selected = select_actions(plan_result, max_actions)
    started_at = utc_now()
    round_id = "R-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
    action_records: list[dict[str, Any]] = []

    for action in selected:
        execution = (
            execute_action(
                action,
                manifest,
                manifest_path,
                no_network_cve=no_network_cve,
                command_timeout=command_timeout,
            )
            if execute
            else {
                "status": "planned",
                "handler_available": str(action.get("action") or "")
                in {
                    "Collect HTTP baseline",
                    "Run targeted route discovery",
                    "Inspect JavaScript runtime and API routes",
                    "Probe forms for auth/injection/state bugs",
                    "Run deterministic client and redirect probes",
                    "Run deterministic SSRF and file-read probes",
                    "Create version fingerprint evidence file",
                    "Run fingerprint-to-CVE graph and chain pipeline",
                    "Rebuild CVE correlation graph and multi-CVE chain plan",
                },
            }
        )
        action_records.append({**action, "execution": execution})

    round_record = {
        "round_id": round_id,
        "started_at": started_at,
        "finished_at": utc_now(),
        "execute": execute,
        "action_count": len(action_records),
        "actions": action_records,
    }
    update_autopilot_state(
        manifest,
        round_record=round_record,
        max_rounds=max_rounds,
        execute=execute,
    )
    save_manifest(manifest_path, manifest)

    return {
        "manifest": str(manifest_path),
        "case": manifest.get("case"),
        "round": round_record,
        "plan_action_count": plan_result.get("action_count", 0),
        "selected_action_count": len(action_records),
        "execute": execute,
    }


_VOLATILE_RECORD_KEYS = frozenset({"time", "time_ms", "timestamp"})


def _is_failed_evidence(entry: dict[str, Any]) -> bool:
    status = str(entry.get("status") or "").strip().lower()
    if status in {"failed", "error"}:
        return True
    for code_key in ("exit_code", "graph_exit_code", "chain_exit_code"):
        val = entry.get(code_key)
        if val is not None and val != 0:
            return True
    return False


def _canonical_records_for_signature(records: Any, *, drop_failures: bool = False) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for item in records or []:
        if isinstance(item, dict):
            if drop_failures and _is_failed_evidence(item):
                continue
            cleaned = {k: v for k, v in item.items() if k not in _VOLATILE_RECORD_KEYS}
            key = json.dumps(cleaned, ensure_ascii=False, sort_keys=True, default=str)
            if drop_failures and key in seen:
                continue
            seen.add(key)
            out.append(cleaned)
        else:
            out.append(item)
    return out


def _manifest_progress_signature(manifest: dict[str, Any]) -> str:
    """Stable digest of meaningful manifest state (excluding timestamps and failure noise)."""
    snapshot = {
        "baseline": manifest.get("baseline"),
        "parsed": manifest.get("parsed"),
        "evidence": _canonical_records_for_signature(manifest.get("evidence"), drop_failures=True),
        "dead_ends": _canonical_records_for_signature(manifest.get("dead_ends")),
        "fingerprints": manifest.get("fingerprints"),
        "cve_reports": manifest.get("cve_reports"),
        "hypotheses": manifest.get("hypotheses"),
        "next_actions": manifest.get("next_actions"),
        "next_round_focus": manifest.get("next_round_focus"),
        "loop_status": manifest.get("loop_status"),
    }
    return json.dumps(snapshot, ensure_ascii=False, sort_keys=True, default=str)


def _executed_action_count(round_result: dict[str, Any]) -> int:
    actions = (round_result.get("round") or {}).get("actions") or []
    return sum(
        1
        for item in actions
        if (item.get("execution") or {}).get("status") == "executed"
    )


def run_loop(
    manifest_path: Path,
    *,
    max_rounds: int,
    max_actions: int,
    interval_seconds: int,
    execute: bool,
    no_network_cve: bool,
    command_timeout: int,
) -> dict[str, Any]:
    rounds: list[dict[str, Any]] = []
    stop_reason = "max_rounds"
    idle_streak = 0

    try:
        prev_sig = _manifest_progress_signature(load_manifest(manifest_path))
    except Exception:
        prev_sig = ""

    index = 0
    while max_rounds <= 0 or index < max_rounds:
        result = run_round(
            manifest_path,
            max_actions=max_actions,
            execute=execute,
            no_network_cve=no_network_cve,
            command_timeout=command_timeout,
            max_rounds=max_rounds,
        )
        rounds.append(result)
        index += 1
        try:
            latest = load_manifest(manifest_path)
            loop_state = str((latest.get("loop_status") or {}).get("status") or "").upper()
            if loop_state in {"DONE", "EXHAUSTED"}:
                stop_reason = loop_state.lower()
                break
            curr_sig = _manifest_progress_signature(latest)
            if _executed_action_count(result) == 0 and curr_sig == prev_sig:
                idle_streak += 1
            else:
                idle_streak = 0
            prev_sig = curr_sig
            if idle_streak >= 2:
                stop_reason = "no_executable_actions"
                break
        except Exception:
            pass
        if max_rounds > 0 and index >= max_rounds:
            break
        time.sleep(max(0, interval_seconds))

    return {
        "manifest": str(manifest_path),
        "round_count": len(rounds),
        "stop_reason": stop_reason,
        "execute": execute,
        "rounds": rounds,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run a stateful Web CTF autopilot round or fallback loop.")
    parser.add_argument("manifest", help="Path to cases/<case>/ai_manifest.json")
    parser.add_argument("--loop", action="store_true", help="Run repeated fallback rounds until --max-rounds is reached.")
    parser.add_argument("--max-rounds", type=int, default=0, help="Optional local fallback round limit. 0 means unlimited.")
    parser.add_argument("--max-actions", type=int, default=0, help="Optional action limit per round. 0 means all planned actions.")
    parser.add_argument("--interval-seconds", type=int, default=900, help="Sleep between loop rounds.")
    parser.add_argument("--execute", action="store_true", help="Execute allowlisted actions; default records a dry-run plan.")
    parser.add_argument("--allow-network-cve", action="store_true", help="Allow live CVE enrichment network calls.")
    parser.add_argument("--command-timeout", type=int, default=600, help="Timeout for each subprocess action.")
    args = parser.parse_args(argv)

    manifest_path = resolve_manifest_path(args.manifest)
    if args.loop:
        result = run_loop(
            manifest_path,
            max_rounds=args.max_rounds,
            max_actions=args.max_actions,
            interval_seconds=args.interval_seconds,
            execute=args.execute,
            no_network_cve=not args.allow_network_cve,
            command_timeout=args.command_timeout,
        )
    else:
        result = run_round(
            manifest_path,
            max_actions=args.max_actions,
            execute=args.execute,
            no_network_cve=not args.allow_network_cve,
            command_timeout=args.command_timeout,
            max_rounds=1,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
