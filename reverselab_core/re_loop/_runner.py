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
from ..manifest import build_base_manifest, load_manifest, manifest_lock, save_manifest
from ..plugins import AdapterPlugin, discover_adapter_plugins
from ._planner import _ADAPTER_TO_BOARD, _plan_adapters
from ._signals import _mine_signals_and_claims, _route_kb_signals

RE_LOOP_SCHEMA = "reverselab.re_loop.v1"

_ADAPTER_POSITIVE_FLAGS: dict[str, str] = {
    "pe": "is_pe",
    "go": "is_go",
    "rust": "is_rust",
    "electron": "is_electron",
    "wasm": "is_wasm",
    "pcap": "is_pcap",
    "maldoc": "is_delivery_artifact",
    "script_stager": "is_script_artifact",
    "minidump": "is_minidump",
}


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


def _derive_auto_case_slug(resolved_target: Path) -> str:
    ext_part = resolved_target.suffix.lstrip(".").strip().lower()
    raw_default = f"auto-{resolved_target.stem}-{ext_part}" if ext_part else f"auto-{resolved_target.stem}"
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_default)
    sanitized = re.sub(r"\.{2,}", "-", sanitized).strip(".-_")
    needs_hash = (sanitized != raw_default) or len(sanitized) > 55 or not sanitized
    if not sanitized:
        sanitized = "auto-sample"
    if needs_hash:
        short_hash = hashlib.sha256(resolved_target.name.encode("utf-8")).hexdigest()[:8]
        sanitized = f"{sanitized[:54].rstrip('.-_') or 'auto-sample'}-{short_hash}"
    return normalize_case_slug(sanitized[:64].rstrip("."))


def _stringify_action(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        return str(item.get("action") or item.get("detail") or item.get("title") or json.dumps(item, sort_keys=True)).strip()
    return str(item or "").strip()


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

    # Validate explicit case_slug directly (never silently rewrite traversal or truncate 65..96 char slugs)
    if case_slug and case_slug.strip():
        clean_slug = normalize_case_slug(case_slug)
    else:
        clean_slug = _derive_auto_case_slug(resolved_target)

    primary_board = _ADAPTER_TO_BOARD.get(planned[0], "general") if planned else "general"

    # Run all read-only static adapters BEFORE acquiring the case manifest lock
    staged_runs: list[dict[str, Any]] = []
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

        if not isinstance(findings, dict):
            adapter_runs.append(
                {"adapter": adapter_name, "status": "error", "error": f"adapter returned non-dict ({type(findings).__name__})"}
            )
            continue
        if findings.get("error"):
            adapter_runs.append(
                {"adapter": adapter_name, "status": "error", "error": str(findings["error"])}
            )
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

        unknowns_from_adapter = [
            u for u in (findings.get("unknowns") or []) if isinstance(u, dict)
        ]
        pos_flag = _ADAPTER_POSITIVE_FLAGS.get(adapter_name)
        if pos_flag and findings.get(pos_flag) is False:
            unknowns_from_adapter.append(
                {
                    "scope": f"{adapter_name}_format_mismatch",
                    "detail": f"Adapter `{adapter_name}` reported {pos_flag}=False for {resolved_target.name}; inspect raw headers or specify another adapter.",
                }
            )

        sigs, claims, actions = _mine_signals_and_claims(adapter_name, findings)
        all_signals.extend(sigs)
        all_next_actions.extend(actions)
        attached_evidence_ids.append(ev_id)

        staged_runs.append(
            {
                "adapter_name": adapter_name,
                "op_name": op_name,
                "ev_id": ev_id,
                "unknowns": unknowns_from_adapter,
                "claims": claims,
            }
        )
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

    manifest_path = resolved_ws / "cases" / clean_slug / "ai_manifest.json"
    with manifest_lock(manifest_path):
        if manifest_path.is_file():
            manifest = load_manifest(manifest_path)
            ensure_case_ledger(manifest)
            effective_board = str(manifest.get("board") or primary_board)
        else:
            effective_board = primary_board
            manifest = build_base_manifest(
                board=effective_board,
                case=clean_slug,
                name=clean_slug,
                slug=clean_slug,
                paths={"case_dir": f"cases/{clean_slug}", "manifest": f"cases/{clean_slug}/ai_manifest.json"},
                target={"sample": str(resolved_target)},
            )

        for stg in staged_runs:
            attach_evidence(
                manifest,
                evidence_id=stg["ev_id"],
                source="reverselab",
                operation=stg["op_name"],
                summary=f"Autonomous RE Loop static inspection via `{stg['adapter_name']}` on {resolved_target.name}",
                artifact_path=str(resolved_target),
                target=resolved_target.name,
                unknowns=stg["unknowns"],
            )
            existing_statements = {
                str(h.get("statement") or "")
                for h in (manifest.get("hypotheses") or [])
                if isinstance(h, dict)
            }
            for cl in stg["claims"]:
                if cl["text"] not in existing_statements:
                    upsert_claim(
                        manifest,
                        kind="hypothesis",
                        action="add",
                        text=cl["text"],
                        status="confirmed",
                        evidence_ids=[stg["ev_id"]],
                        confidence=cl.get("confidence", "high"),
                    )
                    existing_statements.add(cl["text"])

        existing_actions = [_stringify_action(a) for a in (manifest.get("next_actions") or [])]
        dedup_actions = list(dict.fromkeys(a for a in [*existing_actions, *all_next_actions] if a))
        manifest["next_actions"] = dedup_actions[:20]

        ledger_summary = summarize_case_ledger(manifest)
        open_unknowns = int(ledger_summary["counts"]["unknowns"]["open"])
        has_adapter_error = any(r.get("status") == "error" for r in adapter_runs)
        loop_status = (
            "DONE"
            if (open_unknowns == 0 and not all_next_actions and attached_evidence_ids and not has_adapter_error)
            else "CONTINUE"
        )
        loop_reason = (
            "all planned adapters completed with no open unknowns or pending actions"
            if loop_status == "DONE"
            else (
                "adapter errors encountered"
                if has_adapter_error
                else f"{open_unknowns} open unknown(s), {len(all_next_actions)} next action(s)"
            )
        )
        round_id = datetime.now(UTC).strftime("re-%Y%m%dT%H%M%S%fZ")
        manifest["loop_status"] = {"status": loop_status, "reason": loop_reason}
        autopilot = manifest.setdefault("autopilot", {})
        if isinstance(autopilot, dict):
            autopilot["last_round_id"] = round_id
            autopilot["status"] = loop_status
            autopilot["adapters_executed"] = [r["adapter"] for r in adapter_runs if r["status"] == "ok"]
            autopilot["kb_hits_count"] = len(kb_hits)

        save_manifest(manifest_path, manifest)

        report_path_str = ""
        if write_report:
            report_dir = resolved_ws / "reports" / effective_board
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
        "board": effective_board,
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
