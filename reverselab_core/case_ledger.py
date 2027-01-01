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

from ._case_html import render_case_report_html as render_case_report_html
from ._case_report import _md_escape as _md_escape, render_case_report as render_case_report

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
_WINDOWS_RESERVED_CASE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)


def _utc_now(now: str | None = None) -> str:
    return now if now else datetime.now(UTC).isoformat()


def normalize_case_slug(raw: str) -> str:
    """Validate and normalize a case directory identifier under `cases/`."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("case name is required")
    if "\x00" in text or "/" in text or "\\" in text or ".." in text:
        raise ValueError(f"invalid case name (path characters forbidden): {raw!r}")
    if text.endswith("."):
        raise ValueError(f"invalid case name (trailing dot forbidden on Windows): {raw!r}")
    if text.split(".", 1)[0].upper() in _WINDOWS_RESERVED_CASE_NAMES:
        raise ValueError(f"invalid case name (reserved device name): {raw!r}")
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
                f"evidence_id {ev_id!r} is not attached to this case; attach it first via "
                "case_attach_evidence or 'open-reverselab case --attach-evidence'"
            )
        if ev_id not in seen:
            seen.add(ev_id)
            out.append(ev_id)
    return out


def _extract_unknown_spec(item: Any) -> tuple[str, str]:
    if isinstance(item, dict):
        question = str(
            item.get("question")
            or item.get("detail")
            or item.get("message")
            or item.get("reason")
            or ""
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
        if isinstance(item, dict) and str(item.get("evidence_id") or item.get("id") or "").strip() == clean_id:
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
                evidence_ids=None,
                origin_evidence_ids=[clean_id],
                now=ts,
            )
            added_unknowns.append(res["entry"])

    manifest["updated_at"] = ts
    return {
        "entry": entry,
        "created": created,
        "added_unknowns": added_unknowns,
    }


def _extract_valid_evidence_id_list(raw: Any, registered_ids: set[str]) -> list[str]:
    """Return validated list of registered evidence IDs from a possibly malformed claim field."""
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for eid in raw:
        if not isinstance(eid, str):
            continue
        clean = eid.strip()
        if clean and clean in registered_ids and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def upsert_claim(
    manifest: dict[str, Any],
    *,
    kind: str,
    action: str = "add",
    claim_id: str = "",
    text: str = "",
    status: str = "",
    scope: str | None = None,
    evidence_ids: list[str] | None = None,
    origin_evidence_ids: list[str] | None = None,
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
    validated_origin_ids = _normalize_evidence_ids(origin_evidence_ids, registered_ids)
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
            if validated_origin_ids:
                entry["origin_evidence_ids"] = validated_origin_ids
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

    prior_ids = _extract_valid_evidence_id_list(existing.get("evidence_ids"), registered_ids)
    origin_ids = _extract_valid_evidence_id_list(existing.get("origin_evidence_ids"), registered_ids)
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
    if not is_hypothesis and next_status == "resolved":
        if not merged_ids:
            raise ValueError(
                f"cannot resolve unknown {clean_claim_id!r} without at least one registered evidence_id"
            )
        if origin_ids and set(merged_ids) <= set(origin_ids):
            raise ValueError(
                f"cannot resolve auto-ingested unknown {clean_claim_id!r} using only its gap-raising "
                f"origin_evidence_ids ({origin_ids}); attach new resolving evidence first"
            )

    if (text or "").strip():
        existing[text_key] = text.strip()
    existing["status"] = next_status
    existing["evidence_ids"] = merged_ids
    if is_hypothesis:
        if clean_confidence:
            existing["confidence"] = clean_confidence
    else:
        if scope is not None and scope.strip():
            existing["scope"] = scope.strip()
        if (resolution or "").strip():
            existing["resolution"] = resolution.strip()
    existing["updated_at"] = ts
    manifest["updated_at"] = ts
    return {"entry": existing, "kind": clean_kind, "action": "update"}


def summarize_case_ledger(manifest: dict[str, Any]) -> dict[str, Any]:
    """Build a compact, context-friendly summary while auditing loaded claims against registered evidence."""
    ensure_case_ledger(manifest)
    registered_ids = collect_evidence_ids(manifest)
    invariant_violations: list[dict[str, Any]] = []

    hyp_counts = {"open": 0, "confirmed": 0, "refuted": 0}
    open_hypotheses: list[dict[str, Any]] = []
    confirmed_hypotheses: list[dict[str, Any]] = []
    for item in manifest["hypotheses"]:
        if isinstance(item, dict):
            st = str(item.get("status") or "open").lower()
            valid_eids = _extract_valid_evidence_id_list(item.get("evidence_ids"), registered_ids)
            if st == "confirmed" and not valid_eids:
                # Quarantine unbacked pre-populated/tampered claims rather than trusting them as confirmed
                invariant_violations.append(
                    {
                        "kind": "hypothesis",
                        "id": str(item.get("id") or "-"),
                        "reason": "confirmed hypothesis has no valid registered evidence_id",
                    }
                )
                hyp_counts["open"] += 1
                open_hypotheses.append(item)
                continue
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
            valid_eids = _extract_valid_evidence_id_list(item.get("evidence_ids"), registered_ids)
            origin_eids = _extract_valid_evidence_id_list(item.get("origin_evidence_ids"), registered_ids)
            if st == "resolved" and (not valid_eids or (origin_eids and set(valid_eids) <= set(origin_eids))):
                invariant_violations.append(
                    {
                        "kind": "unknown",
                        "id": str(item.get("id") or "-"),
                        "reason": "resolved unknown lacks valid resolving registered evidence_id",
                    }
                )
                unk_counts["open"] += 1
                open_unknowns.append(item)
                continue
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
            "invariant_violations": len(invariant_violations),
        },
        "confirmed_hypotheses": confirmed_hypotheses,
        "open_hypotheses": open_hypotheses,
        "open_unknowns": open_unknowns,
        "invariant_violations": invariant_violations,
        "recent_evidence": recent_evidence,
    }

