"""Execution runner and Markdown report export for the Autonomous RE Loop."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..case_ledger import (
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from ..manifest import build_base_manifest, load_manifest, save_manifest
from ..plugins import AdapterPlugin, discover_adapter_plugins
from ._planner import _ADAPTER_TO_BOARD, _plan_adapters
from ._signals import _mine_signals_and_claims, _route_kb_signals

RE_LOOP_SCHEMA = "reverselab.re_loop.v1"


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _repo_root_default() -> Path:
    return Path(__file__).resolve().parents[2]


def _make_evidence_id(adapter: str, target_name: str, findings: dict[str, Any]) -> str:
    raw = json.dumps({"target": target_name, "adapter": adapter, "findings": findings}, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    safe = "".join(c if c.isalnum() else "_" for c in adapter).strip("_")[:32] or "adapter"
    return f"ev_auto_{safe}_{digest}"


def run_autonomous_re_loop(
    target_path: str | Path,
    *,
    workspace_root: Path | None = None,
    repo_root: Path | None = None,
    case_slug: str = "",
    adapters: list[str] | None = None,
    write_report: bool = True,
    include_entry_points: bool = True,
    include_findings: bool = False,
    evidence_recorder: Any | None = None,
) -> dict[str, Any]:
    """Run one complete zero-dependency autonomous reverse-engineering round on any binary/archive."""
    resolved_target = Path(target_path).expanduser().resolve()
    if not resolved_target.is_file():
        raise FileNotFoundError(f"target file does not exist: {resolved_target}")

    resolved_repo = (repo_root or _repo_root_default()).resolve()
    resolved_ws = (workspace_root or resolved_repo).resolve()

    discovery = discover_adapter_plugins(
        include_builtins=True,
        entry_points_fn=None if include_entry_points else (lambda group="": []),
    )
    plugins: dict[str, AdapterPlugin] = discovery["plugins"]
    planned = _plan_adapters(resolved_target, plugins, explicit_adapters=adapters)

    ext_part = resolved_target.suffix.lstrip(".").strip().lower()
    default_slug = f"auto-{resolved_target.stem}-{ext_part}" if ext_part else f"auto-{resolved_target.stem}"
    raw_slug = case_slug.strip() if case_slug else default_slug
    safe_slug_raw = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_slug).strip(".-_") or "auto-sample"
    clean_slug = normalize_case_slug(safe_slug_raw[:64])

    primary_board = _ADAPTER_TO_BOARD.get(planned[0], "general") if planned else "general"
    manifest_path = resolved_ws / "cases" / clean_slug / "ai_manifest.json"
    if manifest_path.is_file():
        manifest = load_manifest(manifest_path)
        ensure_case_ledger(manifest)
    else:
        manifest = build_base_manifest(
            board=primary_board,
            case=clean_slug,
            name=clean_slug,
            slug=clean_slug,
            paths={"case_dir": f"cases/{clean_slug}", "manifest": f"cases/{clean_slug}/ai_manifest.json"},
            target={"sample": str(resolved_target)},
        )

    adapter_runs: list[dict[str, Any]] = []
    all_signals: list[dict[str, str]] = []
    all_next_actions: list[str] = []
    attached_evidence_ids: list[str] = []

    for adapter_name in planned:
        try:
            findings = plugins[adapter_name].inspect_fn(resolved_target)
        except Exception as exc:
            adapter_runs.append({"adapter": adapter_name, "status": "error", "error": str(exc)})
            continue

        op_name = f"re_loop_{adapter_name}"
        if evidence_recorder is not None:
            ev_id = str(
                evidence_recorder(
                    target=resolved_target.name,
                    operation=op_name,
                    data=findings,
                    metadata={"adapter": adapter_name, "case": clean_slug, "sha256": findings.get("sha256", "")},
                )
            )
        else:
            ev_id = _make_evidence_id(adapter_name, resolved_target.name, findings)

        attached_evidence_ids.append(ev_id)
        unknowns_from_adapter = [
            u for u in (findings.get("unknowns") or []) if isinstance(u, dict)
        ]
        attach_evidence(
            manifest,
            evidence_id=ev_id,
            source="reverselab",
            operation=op_name,
            summary=f"Autonomous RE Loop static inspection via `{adapter_name}` on {resolved_target.name}",
            artifact_path=str(resolved_target),
            target=resolved_target.name,
            unknowns=unknowns_from_adapter,
        )

        sigs, claims, actions = _mine_signals_and_claims(adapter_name, findings)
        all_signals.extend(sigs)
        all_next_actions.extend(actions)

        existing_statements = {
            str(h.get("statement") or "")
            for h in (manifest.get("hypotheses") or [])
            if isinstance(h, dict)
        }
        for cl in claims:
            if cl["text"] not in existing_statements:
                upsert_claim(
                    manifest,
                    kind="hypothesis",
                    action="add",
                    text=cl["text"],
                    status="confirmed",
                    evidence_ids=[ev_id],
                    confidence=cl.get("confidence", "high"),
                )
                existing_statements.add(cl["text"])

        run_entry: dict[str, Any] = {
            "adapter": adapter_name,
            "status": "ok",
            "evidence_id": ev_id,
            "unknown_count": len(unknowns_from_adapter),
            "signals_found": len(sigs),
        }
        if include_findings:
            run_entry["findings"] = findings
        adapter_runs.append(run_entry)

    kb_hits = _route_kb_signals(all_signals, resolved_repo)

    dedup_actions = list(dict.fromkeys([*(manifest.get("next_actions") or []), *all_next_actions]))
    manifest["next_actions"] = dedup_actions[:20]

    ledger_summary = summarize_case_ledger(manifest)
    open_unknowns = int(ledger_summary["counts"]["unknowns"]["open"])
    has_adapter_error = any(r.get("status") == "error" for r in adapter_runs)
    loop_status = (
        "DONE"
        if (open_unknowns == 0 and not all_next_actions and attached_evidence_ids and not has_adapter_error)
        else "CONTINUE"
    )
    round_id = datetime.now(UTC).strftime("re-%Y%m%dT%H%M%S%fZ")
    autopilot = manifest.setdefault("autopilot", {})
    if isinstance(autopilot, dict):
        autopilot["last_round_id"] = round_id
        autopilot["status"] = loop_status
        autopilot["adapters_executed"] = [r["adapter"] for r in adapter_runs if r["status"] == "ok"]
        autopilot["kb_hits_count"] = len(kb_hits)

    save_manifest(manifest_path, manifest)

    report_path_str = ""
    if write_report:
        report_dir = resolved_ws / "reports" / primary_board
        report_dir.mkdir(parents=True, exist_ok=True)
        report_file = report_dir / f"{clean_slug}_re_report.md"
        md_sections = [render_case_report(manifest).rstrip()]
        if kb_hits:
            md_sections.append("\n## Recommended KB Attack-Network Guides\n")
            for hit in kb_hits[:10]:
                first_file = hit["files"][0] if hit["files"] else ""
                md_sections.append(
                    f"- **[{hit['board']}] `{hit['id']}`** (score={hit['score']}, signal=`{hit['signal_category']}`): `{first_file}`"
                )
        _atomic_write_text(report_file, "\n".join(md_sections) + "\n")
        report_path_str = str(report_file)

    return {
        "schema": RE_LOOP_SCHEMA,
        "status": loop_status,
        "round_id": round_id,
        "case": clean_slug,
        "board": primary_board,
        "target": str(resolved_target),
        "manifest_path": str(manifest_path),
        "report_path": report_path_str,
        "planned_adapters": planned,
        "adapter_runs": adapter_runs,
        "evidence_ids": attached_evidence_ids,
        "signals": all_signals,
        "kb_hits": kb_hits,
        "next_actions": manifest["next_actions"],
        "ledger_counts": ledger_summary["counts"],
    }
