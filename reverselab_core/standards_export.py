"""Zero-dependency industry-standard security exporters: STIX 2.1 Bundle & SARIF 2.1.0.

Provides deterministic, specification-compliant interchange formats for SOC/CTI & CI pipelines:
  - `export_stix_bundle(ioc_payload)`: converts `reverselab-ioc-v1` (single artifact or
    campaign scan) into a STIX 2.1 JSON Bundle (`identity`, `malware`, `indicator` SDOs with
    valid STIX Patterning expressions, `indicates` `relationship` SDOs, and `note` metadata)
  - `export_sarif_log(manifest)`: converts a Case Investigation Ledger (`ai_manifest.json`)
    into a SARIF 2.1.0 log (`runs[].tool.driver.rules` + `runs[].results` covering confirmed
    findings, anti-hallucination quarantined claims, open hypotheses, and coverage unknowns)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any

from ._case_report import _valid_id_list
from .ioc import _COMMON_DLLS, _is_local_network_indicator, _is_note_only_item

STIX_SPEC_VERSION = "2.1"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_OPEN_REVERSELAB_IDENTITY_ID = "identity--6e3c9b72-4d1f-5a8b-9c2e-1f4a7b8c9d0e"


def _stix_id(sdo_type: str, seed: str) -> str:
    return f"{sdo_type}--{uuid.uuid5(uuid.NAMESPACE_URL, f'reverselab:stix21:{sdo_type}:{seed}')}"


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(category: str, value: str) -> str:
    esc = _stix_escape(value)
    if category == "urls":
        return f"[url:value = '{esc}']"
    if category == "domains":
        return f"[domain-name:value = '{esc}']"
    if category == "ipv4s":
        return f"[ipv4-addr:value = '{esc}']"
    if category == "emails":
        return f"[email-addr:value = '{esc}']"
    if category == "registry_paths":
        return f"[windows-registry-key:key = '{esc}']"
    if category == "file_paths":
        return f"[file:name = '{esc}']"
    if category == "file_artifacts":
        return f"[file:name = '{esc}']"
    if category == "sha256":
        return f"[file:hashes.'SHA-256' = '{esc}']"
    return ""


def _utc_z(ts: str = "") -> str:
    if ts and ts.strip():
        s = ts.strip()
        if s.endswith("+00:00"):
            return s[:-6] + "Z"
        return s
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def export_stix_bundle(
    ioc_payload: dict[str, Any],
    *,
    campaign_name: str = "",
    created_at: str = "",
) -> dict[str, Any]:
    """Export a `reverselab-ioc-v1` (or refined) payload as a deterministic STIX 2.1 Bundle."""
    if not isinstance(ioc_payload, dict):
        raise ValueError("ioc_payload must be a dict")

    sample_name = campaign_name.strip() or str(ioc_payload.get("sample_name") or "sample").strip() or "sample"
    sha256 = str(ioc_payload.get("program_sha256") or "").strip().lower()
    ev_id = str(ioc_payload.get("evidence_id") or "").strip()
    tags = [str(t).strip() for t in (ioc_payload.get("behavior_tags") or []) if str(t).strip()]
    ts = _utc_z(created_at)

    objects: list[dict[str, Any]] = []
    identity_obj: dict[str, Any] = {
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": _OPEN_REVERSELAB_IDENTITY_ID,
        "created": ts,
        "modified": ts,
        "name": "Open-ReverseLab",
        "identity_class": "system",
    }
    objects.append(identity_obj)

    malware_id = _stix_id("malware", f"{sample_name.lower()}|{sha256}")
    malware_obj: dict[str, Any] = {
        "type": "malware",
        "spec_version": STIX_SPEC_VERSION,
        "id": malware_id,
        "created_by_ref": _OPEN_REVERSELAB_IDENTITY_ID,
        "created": ts,
        "modified": ts,
        "name": sample_name,
        "is_family": str(ioc_payload.get("artifact_format") or "").lower() == "campaign",
        "malware_types": ["unknown"],
    }
    if tags:
        malware_obj["labels"] = tags[:16]
    objects.append(malware_obj)

    raw_cats = ioc_payload.get("refined_categories")
    if not isinstance(raw_cats, dict):
        raw_cats = ioc_payload.get("categories")
    categories = raw_cats if isinstance(raw_cats, dict) else {}

    indicator_ids: list[str] = []
    seen_patterns: set[str] = set()

    def _add_indicator(cat: str, val: str, name_label: str) -> None:
        pattern = _stix_pattern(cat, val)
        if not pattern or pattern in seen_patterns:
            return
        seen_patterns.add(pattern)
        ind_id = _stix_id("indicator", f"{sample_name.lower()}|{pattern}")
        ind_obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": STIX_SPEC_VERSION,
            "id": ind_id,
            "created_by_ref": _OPEN_REVERSELAB_IDENTITY_ID,
            "created": ts,
            "modified": ts,
            "name": name_label,
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": ts,
            "labels": [f"reverselab:{cat}", *(f"behavior:{t}" for t in tags[:6])],
        }
        objects.append(ind_obj)
        indicator_ids.append(ind_id)

        rel_id = _stix_id("relationship", f"{ind_id}|indicates|{malware_id}")
        objects.append(
            {
                "type": "relationship",
                "spec_version": STIX_SPEC_VERSION,
                "id": rel_id,
                "created_by_ref": _OPEN_REVERSELAB_IDENTITY_ID,
                "created": ts,
                "modified": ts,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": malware_id,
            }
        )

    if len(sha256) == 64 and all(c in "0123456789abcdef" for c in sha256):
        _add_indicator("sha256", sha256, f"Sample SHA-256 ({sample_name})")

    for cat in ("urls", "domains", "ipv4s", "emails", "registry_paths", "file_paths", "file_artifacts"):
        items = categories.get(cat)
        if not isinstance(items, list):
            continue
        for item in items[:50]:
            if not isinstance(item, dict) or _is_note_only_item(item):
                continue
            val = str(item.get("value") or "").strip()
            if not val:
                continue
            if cat in {"domains", "ipv4s"} and _is_local_network_indicator(val):
                continue
            if cat == "file_artifacts" and PureWindowsPath(val.replace("/", "\\")).name.lower() in _COMMON_DLLS:
                continue
            _add_indicator(cat, val, f"{cat}: {val[:96]}")

    # Attach provenance note linking STIX objects back to Open-ReverseLab evidence_id
    if ev_id or tags:
        note_id = _stix_id("note", f"{sample_name.lower()}|{ev_id}|{len(indicator_ids)}")
        objects.append(
            {
                "type": "note",
                "spec_version": STIX_SPEC_VERSION,
                "id": note_id,
                "created_by_ref": _OPEN_REVERSELAB_IDENTITY_ID,
                "created": ts,
                "modified": ts,
                "abstract": f"Open-ReverseLab provenance for {sample_name}",
                "content": (
                    f"source_schema={ioc_payload.get('source_schema', '')}; "
                    f"evidence_id={ev_id or 'none'}; "
                    f"behavior_tags={','.join(tags) or 'none'}; "
                    f"indicators={len(indicator_ids)}"
                ),
                "object_refs": [malware_id, *indicator_ids[:32]],
            }
        )

    bundle_id = _stix_id("bundle", f"{sample_name.lower()}|{sha256}|{ev_id}|{len(indicator_ids)}")
    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }


def _safe_artifact_uri(raw_path: str, fallback: str) -> str:
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return fallback or "sample"
    # Never leak absolute host directory paths into portable SARIF reports; keep filename or relative subpath
    p = Path(cleaned.replace("\\", "/"))
    if p.is_absolute():
        return p.name or fallback or "sample"
    return p.as_posix().lstrip("/") or fallback or "sample"


_SARIF_RULES: list[dict[str, Any]] = [
    {
        "id": "RLAB-HYP-CONFIRMED",
        "name": "ConfirmedReverseEngineeringFinding",
        "shortDescription": {"text": "Evidence-backed confirmed reverse-engineering finding"},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "RLAB-CLAIM-QUARANTINED",
        "name": "QuarantinedUngroundedClaim",
        "shortDescription": {"text": "Anti-hallucination guard quarantined an unbacked confirmed/resolved claim"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "RLAB-HYP-OPEN",
        "name": "OpenReverseEngineeringHypothesis",
        "shortDescription": {"text": "Unverified open reverse-engineering hypothesis requiring evidence"},
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "RLAB-UNK-OPEN",
        "name": "OpenStaticCoverageGap",
        "shortDescription": {"text": "Open or blocked reverse-engineering coverage unknown"},
        "defaultConfiguration": {"level": "note"},
    },
]


def export_sarif_log(
    manifest: dict[str, Any],
    *,
    tool_version: str = "3.14.0",
) -> dict[str, Any]:
    """Export a Case Investigation Ledger (`ai_manifest.json`) as a valid SARIF 2.1.0 log."""
    from .case_ledger import ensure_case_ledger, summarize_case_ledger

    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a dict")
    ensure_case_ledger(manifest)
    summary = summarize_case_ledger(manifest)

    case_name = str(manifest.get("case") or manifest.get("name") or "unnamed-case")
    board = str(manifest.get("board") or "general")
    target = manifest.get("target") if isinstance(manifest.get("target"), dict) else {}
    target_raw = str(target.get("name") or target.get("sample") or target.get("value") or target.get("path") or "").strip()
    default_uri = _safe_artifact_uri(target_raw, fallback=case_name)

    evidence_by_id: dict[str, dict[str, Any]] = {}
    for ev in manifest["evidence"]:
        if isinstance(ev, dict):
            eid = str(ev.get("evidence_id") or ev.get("id") or "").strip()
            if eid:
                evidence_by_id[eid] = ev
    registered_ids = set(evidence_by_id)

    _sidecar_exts = {".json", ".yar", ".yara", ".yml", ".yaml", ".md", ".html", ".sarif"}

    def _location_for(ev_ids: list[str]) -> list[dict[str, Any]]:
        if target_raw:
            return [{"physicalLocation": {"artifactLocation": {"uri": default_uri}}}]
        uri = default_uri
        for eid in ev_ids:
            art = str((evidence_by_id.get(eid) or {}).get("artifact_path") or "").strip()
            if art:
                cand = _safe_artifact_uri(art, fallback=default_uri)
                if Path(cand).suffix.lower() not in _sidecar_exts:
                    uri = cand
                    break
                if uri == default_uri:
                    uri = cand
        return [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]

    results: list[dict[str, Any]] = []

    for hyp in manifest["hypotheses"]:
        if not isinstance(hyp, dict):
            continue
        hid = str(hyp.get("id") or "-")
        stmt = str(hyp.get("statement") or "").strip() or "(empty hypothesis)"
        st = str(hyp.get("status") or "open").lower()
        conf = str(hyp.get("confidence") or "").lower()
        valid_eids = _valid_id_list(hyp.get("evidence_ids"), registered_ids)

        if st == "confirmed" and valid_eids:
            level = "error" if conf == "high" else "warning"
            results.append(
                {
                    "ruleId": "RLAB-HYP-CONFIRMED",
                    "level": level,
                    "message": {"text": f"[{hid}] {stmt}"},
                    "locations": _location_for(valid_eids),
                    "properties": {
                        "case": case_name,
                        "board": board,
                        "claim_id": hid,
                        "kind": "hypothesis",
                        "status": "confirmed",
                        "confidence": conf or "medium",
                        "evidence_ids": valid_eids,
                    },
                }
            )
        elif st == "confirmed" and not valid_eids:
            results.append(
                {
                    "ruleId": "RLAB-CLAIM-QUARANTINED",
                    "level": "error",
                    "message": {
                        "text": f"[QUARANTINED {hid}] Confirmed hypothesis lacks registered evidence_id: {stmt}"
                    },
                    "locations": _location_for([]),
                    "properties": {
                        "case": case_name,
                        "board": board,
                        "claim_id": hid,
                        "kind": "hypothesis",
                        "status": "quarantined",
                        "evidence_ids": [],
                    },
                }
            )
        elif st != "refuted":
            results.append(
                {
                    "ruleId": "RLAB-HYP-OPEN",
                    "level": "note",
                    "message": {"text": f"[{hid}] {stmt}"},
                    "locations": _location_for(valid_eids),
                    "properties": {
                        "case": case_name,
                        "board": board,
                        "claim_id": hid,
                        "kind": "hypothesis",
                        "status": st,
                        "evidence_ids": valid_eids,
                    },
                }
            )

    for unk in manifest["unknowns"]:
        if not isinstance(unk, dict):
            continue
        uid = str(unk.get("id") or "-")
        scope = str(unk.get("scope") or "general")
        question = str(unk.get("question") or "").strip() or "(empty unknown)"
        st = str(unk.get("status") or "open").lower()
        valid_eids = _valid_id_list(unk.get("evidence_ids"), registered_ids)
        origin_eids = _valid_id_list(unk.get("origin_evidence_ids"), registered_ids)

        if st == "resolved":
            if not valid_eids or (origin_eids and set(valid_eids) <= set(origin_eids)):
                results.append(
                    {
                        "ruleId": "RLAB-CLAIM-QUARANTINED",
                        "level": "error",
                        "message": {
                            "text": f"[QUARANTINED {uid}] Resolved unknown ({scope}) lacks resolving evidence_id: {question}"
                        },
                        "locations": _location_for(origin_eids),
                        "properties": {
                            "case": case_name,
                            "board": board,
                            "claim_id": uid,
                            "kind": "unknown",
                            "scope": scope,
                            "status": "quarantined",
                            "evidence_ids": valid_eids,
                        },
                    }
                )
            continue

        results.append(
            {
                "ruleId": "RLAB-UNK-OPEN",
                "level": "warning" if st == "blocked" else "note",
                "message": {"text": f"[{uid}] ({scope}) {question}"},
                "locations": _location_for(origin_eids or valid_eids),
                "properties": {
                    "case": case_name,
                    "board": board,
                    "claim_id": uid,
                    "kind": "unknown",
                    "scope": scope,
                    "status": st,
                    "evidence_ids": origin_eids or valid_eids,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Open-ReverseLab",
                        "version": tool_version,
                        "informationUri": "https://winter-maple.github.io/open-reverselab",
                        "rules": _SARIF_RULES,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": len(summary["invariant_violations"]) == 0,
                        "properties": {
                            "case": case_name,
                            "board": board,
                            "counts": summary["counts"],
                            "invariant_violation_count": len(summary["invariant_violations"]),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


__all__ = [
    "SARIF_SCHEMA_URL",
    "SARIF_VERSION",
    "STIX_SPEC_VERSION",
    "export_sarif_log",
    "export_stix_bundle",
]
