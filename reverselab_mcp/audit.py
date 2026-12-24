from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from .config import AUDIT_LOG
from .errors import ToolError

_AUDIT_LOCK = threading.Lock()

def new_operation_id() -> str:
    return str(uuid.uuid4())


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def append_audit(record: dict[str, Any]) -> dict[str, Any]:
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    normalized = {
        "operation_id": record.get("operation_id") or new_operation_id(),
        "timestamp": record.get("timestamp") or utc_now(),
        **record,
    }
    with _AUDIT_LOCK:
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(normalized, ensure_ascii=False, sort_keys=True) + "\n")
    return normalized


def audit_log_path() -> Path:
    return AUDIT_LOG


def _read_tail_lines(path: Path, limit: int, chunk_size: int = 8192) -> list[str]:
    if limit <= 0:
        return []
    with path.open("rb") as f:
        f.seek(0, 2)
        remaining = f.tell()
        if remaining == 0:
            return []
        chunks: list[bytes] = []
        newline_count = 0
        while remaining > 0 and newline_count <= limit:
            step = min(chunk_size, remaining)
            remaining -= step
            f.seek(remaining)
            block = f.read(step)
            chunks.append(block)
            newline_count += block.count(b"\n")
        raw = b"".join(reversed(chunks))
    lines = raw.decode("utf-8", errors="replace").splitlines()
    return lines[-limit:]


def read_audit_tail(limit: int = 50) -> dict[str, Any]:
    if isinstance(limit, bool):
        raise ToolError("limit must be an integer")
    if not AUDIT_LOG.exists():
        return {"audit_log": str(AUDIT_LOG), "records": [], "records_total_returned": 0}
    selected = _read_tail_lines(AUDIT_LOG, limit) if limit > 0 else []
    records = []
    for line in selected:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            records.append({"raw": line})
    return {
        "audit_log": str(AUDIT_LOG),
        "records": records,
        "records_total_returned": len(records),
    }


def read_audit_records() -> list[dict[str, Any]]:
    if not AUDIT_LOG.exists():
        return []
    records = []
    for line in AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records
