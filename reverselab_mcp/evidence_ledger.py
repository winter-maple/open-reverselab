"""
Evidence Ledger and View Slicing Architecture.
Inspired by REA (Reverse Engineer Anything).
Provides session-backed storage for oversized analysis records and pagination views
to prevent large JSON structures from exhausting Agent context budgets.
"""

from __future__ import annotations

from datetime import datetime, UTC
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

from .artifact_edges import SUMMARY_ACCEPTED_FORMATS
from .config import REVERSE_ROOT
from .errors import ToolError
from .paths import ensure_child_path, resolve_summary, validate_export_schema
from .utils import slug

EVIDENCE_DIR = REVERSE_ROOT / "exports" / "evidence"
MAX_EVIDENCE_RECORDS = 500
_MAX_SUMMARY_BYTES = 128 * 1024 * 1024
_BARE_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _safe_mtime_ns(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return -1


def _prune_old_evidence(max_records: int | None = None) -> None:
    limit = MAX_EVIDENCE_RECORDS if max_records is None else max_records
    if limit <= 0 or not EVIDENCE_DIR.exists():
        return
    try:
        candidates = [
            p for p in EVIDENCE_DIR.glob("ev_*.json") if not p.name.endswith(".meta.json")
        ]
    except OSError:
        return
    if len(candidates) <= limit:
        return
    ordered = sorted(candidates, key=lambda p: (_safe_mtime_ns(p), p.name), reverse=True)
    for stale in ordered[limit:]:
        meta_path = stale.with_name(f"{stale.stem}.meta.json")
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            meta_path.unlink(missing_ok=True)
        except OSError:
            pass


def _generate_evidence_id(target: str, operation: str, data: Any) -> str:
    serialized = json.dumps({"target": target, "data": data}, sort_keys=True, default=str)
    h = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
    sanitized_op = "".join(c if c.isalnum() else "_" for c in operation).strip("_")[:48] or "op"
    return f"ev_{sanitized_op}_{h}"


def record_evidence(
    target: str,
    operation: str,
    data: Any,
    metadata: dict[str, Any] | None = None,
) -> str:
    """Stores an analysis result in the evidence ledger, returning its unique evidence_id."""
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    evidence_id = _generate_evidence_id(target, operation, data)
    safe_id = slug(evidence_id)
    file_path = ensure_child_path(EVIDENCE_DIR, f"{safe_id}.json", label="evidence_file")

    facets = []
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, (list, dict)):
                facets.append(k)

    record = {
        "evidence_id": evidence_id,
        "created_at": datetime.now(UTC).isoformat(),
        "target": target,
        "operation": operation,
        "facets": facets,
        "metadata": metadata or {},
        "data": data,
    }

    meta_record = {
        "evidence_id": evidence_id,
        "created_at": record["created_at"],
        "target": target,
        "operation": operation,
        "facets": facets,
    }

    temp_path = ensure_child_path(EVIDENCE_DIR, f"{safe_id}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}", label="evidence_temp")
    meta_path = ensure_child_path(EVIDENCE_DIR, f"{safe_id}.meta.json", label="evidence_meta")
    temp_meta = ensure_child_path(EVIDENCE_DIR, f"{safe_id}.meta.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}", label="evidence_meta_temp")
    try:
        temp_path.write_text(json.dumps(record, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        temp_path.replace(file_path)
        temp_meta.write_text(json.dumps(meta_record, ensure_ascii=False, default=str), encoding="utf-8")
        temp_meta.replace(meta_path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        temp_meta.unlink(missing_ok=True)
        raise

    _prune_old_evidence()
    return evidence_id


def get_evidence(evidence_id: str) -> dict[str, Any] | None:
    """Retrieves an evidence record by evidence_id."""
    if not EVIDENCE_DIR.exists():
        return None
    raw = evidence_id.strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        return None
    clean_id = raw if raw.startswith("ev_") else f"ev_{raw}"

    safe_id = slug(clean_id)
    try:
        path = ensure_child_path(EVIDENCE_DIR, f"{safe_id}.json", label="evidence_file")
    except ToolError:
        return None

    if not path.is_file():
        return None

    try:
        parsed = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def list_evidence(limit: int = 30) -> list[dict[str, Any]]:
    """Lists recent evidence ledger records without loading oversized data payloads."""
    if isinstance(limit, bool):
        raise ToolError("limit must be an integer")
    safe_limit = max(0, limit)
    if safe_limit == 0 or not EVIDENCE_DIR.exists():
        return []
    records: list[dict[str, Any]] = []
    try:
        candidates = [
            p for p in EVIDENCE_DIR.glob("ev_*.json") if not p.name.endswith(".meta.json")
        ]
    except OSError:
        return []
    files = sorted(
        candidates,
        key=lambda p: (_safe_mtime_ns(p), p.name),
        reverse=True,
    )
    for p in files:
        if len(records) >= safe_limit:
            break
        meta_path = p.with_name(f"{p.stem}.meta.json")
        read_target = meta_path if meta_path.is_file() else p
        try:
            raw = json.loads(read_target.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(raw, dict):
                continue
            records.append({
                "evidence_id": raw.get("evidence_id", p.stem),
                "created_at": raw.get("created_at"),
                "target": raw.get("target"),
                "operation": raw.get("operation"),
                "facets": raw.get("facets", []),
            })
        except Exception:
            continue
    return records


def _load_source_data(source_ref: str) -> tuple[str, dict[str, Any]]:
    """Loads payload from an evidence_id OR a Ghidra/IDA summary path."""
    cleaned = source_ref.strip()
    if not cleaned:
        raise ToolError("source_ref is required")

    is_bare_id = bool(_BARE_EVIDENCE_ID_RE.fullmatch(cleaned))
    if is_bare_id:
        rec = get_evidence(cleaned)
        if rec and "data" in rec:
            return str(rec.get("evidence_id") or cleaned), rec["data"]

    try:
        summary_candidate = resolve_summary(cleaned)
    except ToolError as exc:
        if not is_bare_id:
            raise
        raise ToolError(f"Evidence or summary not found for reference: {source_ref}") from exc

    if summary_candidate.is_file():
        try:
            st_size = summary_candidate.stat().st_size
        except OSError as exc:
            raise ToolError(f"failed to stat summary {summary_candidate.name}: {exc}") from exc
        if st_size > _MAX_SUMMARY_BYTES:
            raise ToolError(
                f"summary JSON exceeds max supported size ({st_size} > {_MAX_SUMMARY_BYTES} bytes): {summary_candidate.name}"
            )
        try:
            data = json.loads(summary_candidate.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ToolError(f"summary is not JSON: {summary_candidate}") from exc
        if not isinstance(data, dict):
            raise ToolError(f"summary JSON root is not an object: {summary_candidate}")
        validate_export_schema(data, SUMMARY_ACCEPTED_FORMATS, "summary", summary_candidate.name)
        return summary_candidate.name, data

    raise ToolError(f"Evidence or summary not found for reference: {source_ref}")


def inspect_analysis_view(
    source_ref: str,
    facet: str = "summary",
    offset: int = 0,
    limit: int = 50,
    filter_query: str = "",
) -> dict[str, Any]:
    """Paginates and slices large analysis records without context explosion."""
    evidence_id, payload = _load_source_data(source_ref)
    if not isinstance(payload, dict):
        raise ToolError(f"Evidence {evidence_id} payload is not an object (got {type(payload).__name__})")

    if isinstance(offset, bool) or isinstance(limit, bool):
        raise ToolError("offset and limit must be integers")
    if offset < 0:
        offset = 0
    limit = max(1, min(200, limit))

    # Available facets
    available_facets = [k for k, v in payload.items() if isinstance(v, (list, dict))]

    if facet == "summary":
        summary_info: dict[str, Any] = {
            "evidence_id": evidence_id,
            "facet": "summary",
            "available_facets": available_facets,
            "facet_counts": {},
        }
        for f in available_facets:
            val = payload[f]
            summary_info["facet_counts"][f] = len(val) if isinstance(val, (list, dict)) else 1
        return summary_info

    if facet not in payload:
        raise ToolError(
            f"Facet {facet!r} not found in evidence {evidence_id}. "
            f"Available facets: {available_facets}"
        )

    target_data = payload[facet]

    if isinstance(target_data, dict):
        # Dictionary facet
        all_items = [{"key": k, "value": v} for k, v in target_data.items()]
    elif isinstance(target_data, list):
        all_items = target_data
    else:
        all_items = [target_data]

    # Filter query
    if filter_query:
        q = filter_query.lower()
        filtered_items = [
            item for item in all_items if q in json.dumps(item, ensure_ascii=False, default=str).lower()
        ]
    else:
        filtered_items = all_items

    total_available = len(all_items)
    total_filtered = len(filtered_items)

    sliced = filtered_items[offset : offset + limit]
    has_more = (offset + limit) < total_filtered
    next_offset = (offset + limit) if has_more else None

    return {
        "evidence_id": evidence_id,
        "facet": facet,
        "offset": offset,
        "limit": limit,
        "total_available": total_available,
        "total_filtered": total_filtered,
        "has_more": has_more,
        "next_offset": next_offset,
        "items": sliced,
    }
