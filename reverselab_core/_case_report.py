"""Markdown investigation report renderer for `reverselab_core.case_ledger`."""

from __future__ import annotations

from typing import Any


def _md_escape(text: Any) -> str:
    return str(text or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _valid_id_list(raw: Any, registered_ids: set[str]) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for eid in raw:
        if isinstance(eid, str):
            clean = eid.strip()
            if clean and clean in registered_ids and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return out


def render_case_report(manifest: dict[str, Any]) -> str:
    """Render an evidence-backed Markdown investigation report from a case manifest."""
    from .case_ledger import ensure_case_ledger

    ensure_case_ledger(manifest)
    case_name = str(manifest.get("case") or manifest.get("name") or "unnamed-case")
    board = str(manifest.get("board") or "general")
    created_at = str(manifest.get("created_at") or "")
    updated_at = str(manifest.get("updated_at") or created_at)
    loop_status = manifest.get("loop_status") or {}
    target = manifest.get("target") or {}

    evidence_by_id: dict[str, dict[str, Any]] = {}
    for ev in manifest["evidence"]:
        if isinstance(ev, dict):
            ev_id = str(ev.get("evidence_id") or ev.get("id") or "").strip()
            if ev_id:
                evidence_by_id[ev_id] = ev
    registered_ids = set(evidence_by_id)

    confirmed: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    for hyp in manifest["hypotheses"]:
        if not isinstance(hyp, dict):
            unverified.append({"id": "-", "statement": str(hyp), "status": "open", "evidence_ids": []})
            continue
        st = str(hyp.get("status") or "open").lower()
        valid_eids = _valid_id_list(hyp.get("evidence_ids"), registered_ids)
        if st == "confirmed" and valid_eids:
            confirmed.append({**hyp, "evidence_ids": valid_eids})
        elif st == "refuted":
            refuted.append({**hyp, "evidence_ids": valid_eids})
        else:
            entry = {**hyp, "evidence_ids": valid_eids}
            if st == "confirmed" and not valid_eids:
                entry["_quarantined"] = True
            unverified.append(entry)

    open_unknowns: list[dict[str, Any]] = []
    resolved_unknowns: list[dict[str, Any]] = []
    for unk in manifest["unknowns"]:
        if not isinstance(unk, dict):
            open_unknowns.append({"id": "-", "scope": "general", "question": str(unk), "status": "open"})
            continue
        st = str(unk.get("status") or "open").lower()
        valid_eids = _valid_id_list(unk.get("evidence_ids"), registered_ids)
        origin_eids = _valid_id_list(unk.get("origin_evidence_ids"), registered_ids)
        if st == "resolved" and valid_eids and not (origin_eids and set(valid_eids) <= set(origin_eids)):
            resolved_unknowns.append({**unk, "evidence_ids": valid_eids})
        else:
            entry = {**unk, "evidence_ids": valid_eids}
            if st == "resolved":
                entry["status"] = "unverified_resolution"
            open_unknowns.append(entry)

    lines: list[str] = [
        f"# Investigation Report: {case_name}",
        "",
        "## 1. Case Metadata",
        "",
        f"- **Case**: `{case_name}`",
        f"- **Board**: `{board}`",
        f"- **Status**: `{loop_status.get('status', 'CONTINUE')}` — {loop_status.get('reason', '')}",
        f"- **Created**: `{created_at}`",
        f"- **Updated**: `{updated_at}`",
    ]
    if target:
        for k, v in target.items():
            if v not in ("", None, [], {}):
                lines.append(f"- **Target {k}**: `{v}`")

    lines.extend(["", "## 2. Confirmed Findings (Evidence-Backed)", ""])
    if confirmed:
        for hyp in confirmed:
            ev_ids = hyp.get("evidence_ids") or []
            ev_badges = ", ".join(f"`{eid}`" for eid in ev_ids)
            conf = f" *(confidence: {hyp['confidence']})*" if hyp.get("confidence") else ""
            lines.append(f"- **[{hyp.get('id', '-')}]** {hyp.get('statement', '')}{conf}")
            lines.append(f"  - Evidence: {ev_badges}")
            for eid in ev_ids:
                ev = evidence_by_id.get(eid)
                if ev and ev.get("artifact_path"):
                    lines.append(f"  - Artifact (`{eid}`): `{ev['artifact_path']}`")
    else:
        lines.append("_No confirmed evidence-backed findings recorded yet._")

    lines.extend(["", "## 3. Unverified Hypotheses & Refuted Claims", ""])
    if unverified or refuted:
        for hyp in unverified:
            ev_ids = hyp.get("evidence_ids") or []
            cite = f" (partial refs: {', '.join(f'`{e}`' for e in ev_ids)})" if ev_ids else " *(no evidence bound)*"
            lines.append(f"- **[OPEN {hyp.get('id', '-')}]** {hyp.get('statement', '')}{cite}")
        for hyp in refuted:
            ev_ids = hyp.get("evidence_ids") or []
            cite = f" (refuted by: {', '.join(f'`{e}`' for e in ev_ids)})" if ev_ids else ""
            lines.append(f"- **[REFUTED {hyp.get('id', '-')}]** ~~{hyp.get('statement', '')}~~{cite}")
    else:
        lines.append("_None._")

    lines.extend(["", "## 4. Unknowns & Coverage Gaps", ""])
    if open_unknowns:
        lines.append("### Open / Blocked")
        lines.append("")
        for unk in open_unknowns:
            st = str(unk.get("status") or "open").upper()
            lines.append(
                f"- **[{st} {unk.get('id', '-')}]** (`{unk.get('scope', 'general')}`) {unk.get('question', '')}"
            )
        lines.append("")
    if resolved_unknowns:
        lines.append("### Resolved")
        lines.append("")
        for unk in resolved_unknowns:
            ev_badges = ", ".join(f"`{eid}`" for eid in (unk.get("evidence_ids") or []))
            res_text = f" — {unk['resolution']}" if unk.get("resolution") else ""
            lines.append(
                f"- **[RESOLVED {unk.get('id', '-')}]** (`{unk.get('scope', 'general')}`) "
                f"{unk.get('question', '')}{res_text} (evidence: {ev_badges})"
            )
        lines.append("")
    if not open_unknowns and not resolved_unknowns:
        lines.append("_No unknowns recorded._")
        lines.append("")

    lines.extend(["## 5. Evidence Provenance Ledger", ""])
    if manifest["evidence"]:
        lines.append("| Evidence ID | Source | Operation | Summary | Artifact |")
        lines.append("|---|---|---|---|---|")
        for ev in manifest["evidence"]:
            if not isinstance(ev, dict):
                lines.append(f"| - | legacy | - | {_md_escape(ev)} | - |")
                continue
            eid = _md_escape(ev.get("evidence_id") or ev.get("id") or "-")
            src = _md_escape(ev.get("source") or "-")
            op = _md_escape(ev.get("operation") or "-")
            summary = _md_escape(ev.get("summary") or ev.get("detail") or "-")
            art = _md_escape(ev.get("artifact_path") or "-")
            lines.append(f"| `{eid}` | `{src}` | `{op}` | {summary} | `{art}` |")
    else:
        lines.append("_No evidence attached yet._")

    lines.extend(["", "## 6. Dead Ends & Next Actions", ""])
    if manifest["dead_ends"]:
        lines.append("### Dead Ends")
        lines.append("")
        for item in manifest["dead_ends"]:
            lines.append(f"- {item}")
        lines.append("")
    if manifest["next_actions"]:
        lines.append("### Next Actions")
        lines.append("")
        for item in manifest["next_actions"]:
            lines.append(f"- [ ] {item}")
        lines.append("")
    if not manifest["dead_ends"] and not manifest["next_actions"]:
        lines.append("_None recorded._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
