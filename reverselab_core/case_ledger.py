"""Zero-dependency Case Investigation Ledger built on top of `ai_manifest.json`.

Provides deterministic state transitions for evidence provenance, hypotheses,
unknowns (coverage gaps), and evidence-backed Markdown report rendering.

Core anti-hallucination invariant:
  - A hypothesis cannot transition to `confirmed` without at least one registered `evidence_id`.
  - An unknown cannot transition to `resolved` without at least one registered `evidence_id`.
  - Any `evidence_id` cited by a claim must already exist in the case's `evidence` ledger.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

EVIDENCE_SOURCES: frozenset[str] = frozenset(
    {"reverselab", "ida", "ghidra", "rizin", "frida", "rea", "manual", "external"}
)
HYPOTHESIS_STATUSES: frozenset[str] = frozenset({"open", "confirmed", "refuted"})
UNKNOWN_STATUSES: frozenset[str] = frozenset({"open", "resolved", "blocked"})
CLAIM_KINDS: frozenset[str] = frozenset({"hypothesis", "unknown"})
CLAIM_ACTIONS: frozenset[str] = frozenset({"add", "update"})
CONFIDENCE_LEVELS: frozenset[str] = frozenset({"", "low", "medium", "high"})

_CASE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_ID_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RESERVED_CASE_NAMES: frozenset[str] = frozenset({"_archive", "_incoming", "_templates", ".", ".."})


def _utc_now(now: str | None = None) -> str:
    return now if now else datetime.now(UTC).isoformat()


def normalize_case_slug(raw: str) -> str:
    """Validate and normalize a case directory identifier under `cases/`."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("case name is required")
    if "\x00" in text or "/" in text or "\\" in text or ".." in text:
        raise ValueError(f"invalid case name (path characters forbidden): {raw!r}")
    if text.lower() in _RESERVED_CASE_NAMES or not _CASE_SLUG_RE.fullmatch(text):
        raise ValueError(
            f"invalid case name {raw!r}; use 1-96 alphanumeric/._- characters starting with alphanumeric"
        )
    return text


def _validate_id_token(raw: str, label: str) -> str:
    text = (raw or "").strip()
    if not text or "\x00" in text or "/" in text or "\\" in text or ".." in text:
        raise ValueError(f"invalid {label}: {raw!r}")
    if not _ID_TOKEN_RE.fullmatch(text):
        raise ValueError(f"invalid {label} format: {raw!r}")
    return text


def ensure_case_ledger(manifest: dict[str, Any]) -> dict[str, Any]:
    """Ensure canonical ledger containers exist on a manifest without breaking legacy fields."""
    if not isinstance(manifest.get("evidence"), list):
        manifest["evidence"] = []
    if not isinstance(manifest.get("hypotheses"), list):
        manifest["hypotheses"] = []
    if not isinstance(manifest.get("unknowns"), list):
        manifest["unknowns"] = []
    if not isinstance(manifest.get("dead_ends"), list):
        manifest["dead_ends"] = []
    if not isinstance(manifest.get("next_actions"), list):
        manifest["next_actions"] = []
    if not isinstance(manifest.get("loop_status"), dict):
        manifest["loop_status"] = {"status": "CONTINUE", "reason": ""}
    if not isinstance(manifest.get("target"), dict):
        manifest["target"] = {}
    return manifest


def collect_evidence_ids(manifest: dict[str, Any]) -> set[str]:
    """Return all registered evidence IDs present in `manifest['evidence']`."""
    ensure_case_ledger(manifest)
    ids: set[str] = set()
    for item in manifest["evidence"]:
        if not isinstance(item, dict):
            continue
        ev_id = str(item.get("evidence_id") or item.get("id") or "").strip()
        if ev_id:
            ids.add(ev_id)
    return ids


def _next_claim_id(items: list[Any], prefix: str) -> str:
    existing = {
        str(item.get("id", "")).strip()
        for item in items
        if isinstance(item, dict) and item.get("id")
    }
    seq = 1
    while True:
        candidate = f"{prefix}_{seq:03d}"
        if candidate not in existing:
            return candidate
        seq += 1


def _normalize_evidence_ids(
    evidence_ids: list[str] | None,
    registered_ids: set[str],
) -> list[str]:
    if not evidence_ids:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in evidence_ids:
        ev_id = _validate_id_token(raw, "evidence_id")
        if ev_id not in registered_ids:
            raise ValueError(
                f"evidence_id {ev_id!r} is not attached to this case; attach it first via case_attach_evidence"
            )
        if ev_id not in seen:
            seen.add(ev_id)
            out.append(ev_id)
    return out


def _extract_unknown_spec(item: Any) -> tuple[str, str]:
    if isinstance(item, dict):
        question = str(
            item.get("question") or item.get("detail") or item.get("message") or ""
        ).strip()
        scope = str(item.get("scope") or "general").strip() or "general"
        return question, scope
    return str(item or "").strip(), "general"


def attach_evidence(
    manifest: dict[str, Any],
    *,
    evidence_id: str,
    summary: str,
    operation: str = "",
    source: str = "reverselab",
    artifact_path: str = "",
    target: str = "",
    unknowns: list[Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Attach or update an evidence reference on a case manifest and ingest companion unknowns."""
    ensure_case_ledger(manifest)
    clean_id = _validate_id_token(evidence_id, "evidence_id")
    clean_summary = (summary or "").strip()
    if not clean_summary:
        raise ValueError("summary is required when attaching evidence")
    clean_source = (source or "reverselab").strip().lower()
    if clean_source not in EVIDENCE_SOURCES:
        raise ValueError(
            f"unsupported evidence source {source!r}; expected one of {sorted(EVIDENCE_SOURCES)}"
        )
    ts = _utc_now(now)

    existing_entry: dict[str, Any] | None = None
    for item in manifest["evidence"]:
        if isinstance(item, dict) and str(item.get("evidence_id") or item.get("id") or "") == clean_id:
            existing_entry = item
            break

    created = existing_entry is None
    if existing_entry is None:
        entry: dict[str, Any] = {
            "evidence_id": clean_id,
            "source": clean_source,
            "operation": (operation or "").strip(),
            "summary": clean_summary,
            "artifact_path": (artifact_path or "").strip(),
            "target": (target or "").strip(),
            "created_at": ts,
            "updated_at": ts,
        }
        manifest["evidence"].append(entry)
    else:
        entry = existing_entry
        entry["evidence_id"] = clean_id
        entry["source"] = clean_source
        if operation:
            entry["operation"] = operation.strip()
        entry["summary"] = clean_summary
        if artifact_path:
            entry["artifact_path"] = artifact_path.strip()
        if target:
            entry["target"] = target.strip()
        entry["updated_at"] = ts

    added_unknowns: list[dict[str, Any]] = []
    if unknowns:
        existing_questions = {
            (
                str(u.get("scope", "general")).strip().lower(),
                str(u.get("question", "")).strip().lower(),
            )
            for u in manifest["unknowns"]
            if isinstance(u, dict)
        }
        for raw_unknown in unknowns:
            question, scope = _extract_unknown_spec(raw_unknown)
            if not question:
                continue
            dedupe_key = (scope.lower(), question.lower())
            if dedupe_key in existing_questions:
                continue
            existing_questions.add(dedupe_key)
            res = upsert_claim(
                manifest,
                kind="unknown",
                action="add",
                text=question,
                status="open",
                scope=scope,
                evidence_ids=[clean_id],
                now=ts,
            )
            added_unknowns.append(res["entry"])

    manifest["updated_at"] = ts
    return {
        "entry": entry,
        "created": created,
        "added_unknowns": added_unknowns,
    }


def upsert_claim(
    manifest: dict[str, Any],
    *,
    kind: str,
    action: str = "add",
    claim_id: str = "",
    text: str = "",
    status: str = "",
    scope: str = "general",
    evidence_ids: list[str] | None = None,
    resolution: str = "",
    confidence: str = "",
    now: str | None = None,
) -> dict[str, Any]:
    """Add or update a hypothesis or unknown while enforcing evidence-backed resolution rules."""
    ensure_case_ledger(manifest)
    clean_kind = (kind or "").strip().lower()
    if clean_kind not in CLAIM_KINDS:
        raise ValueError(f"kind must be one of {sorted(CLAIM_KINDS)}, got {kind!r}")
    clean_action = (action or "add").strip().lower()
    if clean_action not in CLAIM_ACTIONS:
        raise ValueError(f"action must be one of {sorted(CLAIM_ACTIONS)}, got {action!r}")

    clean_confidence = (confidence or "").strip().lower()
    if clean_confidence not in CONFIDENCE_LEVELS:
        raise ValueError(f"confidence must be one of {sorted(CONFIDENCE_LEVELS - {''})}, got {confidence!r}")

    is_hypothesis = clean_kind == "hypothesis"
    allowed_statuses = HYPOTHESIS_STATUSES if is_hypothesis else UNKNOWN_STATUSES
    container_key = "hypotheses" if is_hypothesis else "unknowns"
    text_key = "statement" if is_hypothesis else "question"
    id_prefix = "hyp" if is_hypothesis else "unk"
    items: list[Any] = manifest[container_key]

    registered_ids = collect_evidence_ids(manifest)
    validated_new_ids = _normalize_evidence_ids(evidence_ids, registered_ids)
    ts = _utc_now(now)

    if clean_action == "add":
        clean_text = (text or "").strip()
        if not clean_text:
            raise ValueError(f"{text_key} text is required when adding a {clean_kind}")
        target_status = (status or "open").strip().lower()
        if target_status not in allowed_statuses:
            raise ValueError(
                f"invalid {clean_kind} status {status!r}; expected one of {sorted(allowed_statuses)}"
            )
        if is_hypothesis and target_status == "confirmed" and not validated_new_ids:
            raise ValueError(
                "cannot confirm hypothesis without at least one registered evidence_id"
            )
        if (not is_hypothesis) and target_status == "resolved" and not validated_new_ids:
            raise ValueError(
                "cannot resolve unknown without at least one registered evidence_id"
            )
        if claim_id:
            clean_claim_id = _validate_id_token(claim_id, "claim_id")
            if any(isinstance(i, dict) and i.get("id") == clean_claim_id for i in items):
                raise ValueError(f"{clean_kind} id already exists: {clean_claim_id}")
        else:
            clean_claim_id = _next_claim_id(items, id_prefix)

        entry: dict[str, Any] = {
            "id": clean_claim_id,
            text_key: clean_text,
            "status": target_status,
            "evidence_ids": validated_new_ids,
            "created_at": ts,
            "updated_at": ts,
        }
        if is_hypothesis:
            if clean_confidence:
                entry["confidence"] = clean_confidence
        else:
            entry["scope"] = (scope or "general").strip() or "general"
            entry["resolution"] = (resolution or "").strip()
        items.append(entry)
        manifest["updated_at"] = ts
        return {"entry": entry, "kind": clean_kind, "action": "add"}

    # action == "update"
    clean_claim_id = _validate_id_token(claim_id, "claim_id")
    existing: dict[str, Any] | None = None
    for item in items:
        if isinstance(item, dict) and str(item.get("id", "")).strip() == clean_claim_id:
            existing = item
            break
    if existing is None:
        raise ValueError(f"{clean_kind} not found: {clean_claim_id}")

    prior_ids = [
        str(eid).strip()
        for eid in (existing.get("evidence_ids") or [])
        if str(eid).strip() in registered_ids
    ]
    merged_ids: list[str] = list(prior_ids)
    for eid in validated_new_ids:
        if eid not in merged_ids:
            merged_ids.append(eid)

    next_status = str(status or existing.get("status") or "open").strip().lower()
    if next_status not in allowed_statuses:
        raise ValueError(
            f"invalid {clean_kind} status {status!r}; expected one of {sorted(allowed_statuses)}"
        )
    if is_hypothesis and next_status == "confirmed" and not merged_ids:
        raise ValueError(
            f"cannot confirm hypothesis {clean_claim_id!r} without at least one registered evidence_id"
        )
    if (not is_hypothesis) and next_status == "resolved" and not merged_ids:
        raise ValueError(
            f"cannot resolve unknown {clean_claim_id!r} without at least one registered evidence_id"
        )

    if (text or "").strip():
        existing[text_key] = text.strip()
    existing["status"] = next_status
    existing["evidence_ids"] = merged_ids
    if is_hypothesis:
        if clean_confidence:
            existing["confidence"] = clean_confidence
    else:
        if (scope or "").strip() and scope != "general":
            existing["scope"] = scope.strip()
        if (resolution or "").strip():
            existing["resolution"] = resolution.strip()
    existing["updated_at"] = ts
    manifest["updated_at"] = ts
    return {"entry": existing, "kind": clean_kind, "action": "update"}


def summarize_case_ledger(manifest: dict[str, Any]) -> dict[str, Any]:
    """Build a compact, context-friendly summary of case investigation state."""
    ensure_case_ledger(manifest)
    hyp_counts = {"open": 0, "confirmed": 0, "refuted": 0}
    open_hypotheses: list[dict[str, Any]] = []
    confirmed_hypotheses: list[dict[str, Any]] = []
    for item in manifest["hypotheses"]:
        if isinstance(item, dict):
            st = str(item.get("status") or "open").lower()
            if st in hyp_counts:
                hyp_counts[st] += 1
            if st == "open":
                open_hypotheses.append(item)
            elif st == "confirmed":
                confirmed_hypotheses.append(item)
        else:
            hyp_counts["open"] += 1

    unk_counts = {"open": 0, "resolved": 0, "blocked": 0}
    open_unknowns: list[dict[str, Any]] = []
    for item in manifest["unknowns"]:
        if isinstance(item, dict):
            st = str(item.get("status") or "open").lower()
            if st in unk_counts:
                unk_counts[st] += 1
            if st in {"open", "blocked"}:
                open_unknowns.append(item)
        else:
            unk_counts["open"] += 1

    recent_evidence = [
        {
            "evidence_id": str(ev.get("evidence_id") or ev.get("id") or ""),
            "source": str(ev.get("source") or ""),
            "operation": str(ev.get("operation") or ""),
            "summary": str(ev.get("summary") or ev.get("detail") or "")[:160],
        }
        for ev in manifest["evidence"][-10:]
        if isinstance(ev, dict)
    ]

    return {
        "case": manifest.get("case", ""),
        "board": manifest.get("board", ""),
        "schema": manifest.get("schema", ""),
        "target": manifest.get("target", {}),
        "loop_status": manifest.get("loop_status", {}),
        "counts": {
            "evidence": len(manifest["evidence"]),
            "hypotheses": hyp_counts,
            "unknowns": unk_counts,
            "dead_ends": len(manifest["dead_ends"]),
            "next_actions": len(manifest["next_actions"]),
        },
        "confirmed_hypotheses": confirmed_hypotheses,
        "open_hypotheses": open_hypotheses,
        "open_unknowns": open_unknowns,
        "recent_evidence": recent_evidence,
    }


def _md_escape(text: Any) -> str:
    return str(text or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_case_report(manifest: dict[str, Any]) -> str:
    """Render an evidence-backed Markdown investigation report from a case manifest."""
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

    confirmed: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    for hyp in manifest["hypotheses"]:
        if not isinstance(hyp, dict):
            unverified.append({"id": "-", "statement": str(hyp), "status": "open", "evidence_ids": []})
            continue
        st = str(hyp.get("status") or "open").lower()
        if st == "confirmed":
            confirmed.append(hyp)
        elif st == "refuted":
            refuted.append(hyp)
        else:
            unverified.append(hyp)

    open_unknowns: list[dict[str, Any]] = []
    resolved_unknowns: list[dict[str, Any]] = []
    for unk in manifest["unknowns"]:
        if not isinstance(unk, dict):
            open_unknowns.append({"id": "-", "scope": "general", "question": str(unk), "status": "open"})
            continue
        if str(unk.get("status") or "open").lower() == "resolved":
            resolved_unknowns.append(unk)
        else:
            open_unknowns.append(unk)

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
