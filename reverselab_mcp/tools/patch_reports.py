from __future__ import annotations

from datetime import datetime
from typing import Any

from ..audit import audit_log_path, read_audit_records
from ..config import REPORTS_DIR
from ..errors import ToolError
from ..paths import anchor_path, ensure_under, is_root_itself
from ..utils import slug
from ..registry import _tool
from ..effects import WRITES_ARTIFACT
from ..profiles import SHARED_PATCHING


PATCH_ACTIONS = {"patch_bytes", "patch_pe_bytes", "patch_pattern", "rizin_write_bytes", "rizin_assemble_patch"}


def _matches_filter(record: dict[str, Any], source_contains: str, destination_contains: str) -> bool:
    if source_contains and source_contains.lower() not in str(record.get("source_path", "")).lower():
        return False
    if destination_contains and destination_contains.lower() not in str(record.get("destination_path", "")).lower():
        return False
    return True


def _parse_int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _md_cell(value: Any) -> str:
    return (
        str(value)
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("`", "'")
        .replace("|", r"\|")
    )


def _record_line(record: dict[str, Any]) -> str:
    action = _md_cell(record.get("action", ""))
    op = _md_cell(record.get("operation_id", ""))
    source = _md_cell(record.get("source_path", ""))
    destination = _md_cell(record.get("destination_path", ""))
    offset: Any = record.get("file_offset", record.get("offset", ""))
    old_bytes = _md_cell(record.get("old_bytes_hex", ""))
    new_bytes = _md_cell(record.get("new_bytes_hex", ""))
    address: Any = record.get("address")
    address_type = _md_cell(record.get("address_type", ""))
    section = _md_cell(record.get("section", ""))
    details = []
    addr_int = _parse_int_or_none(address)
    if addr_int is not None:
        details.append(f"address `{address_type}:0x{addr_int:X}`")
    off_int = _parse_int_or_none(offset)
    if off_int is not None:
        details.append(f"file offset `0x{off_int:X}`")
    if section:
        details.append(f"section `{section}`")
    detail_text = "; ".join(details) if details else "-"
    return (
        f"| `{action}` | `{op}` | `{source}` | `{destination}` | "
        f"{detail_text} | `{old_bytes}` | `{new_bytes}` |"
    )


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_PATCHING)
def generate_patch_report(
    output_path: str = "",
    source_contains: str = "",
    destination_contains: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """从 mutation audit log 生成 Markdown patch report。"""
    all_audit = read_audit_records()
    delegated_patch_ids = {
        record["patch_bytes_operation_id"]
        for record in all_audit
        if record.get("patch_bytes_operation_id")
    }
    delegated_rizin_ids = {
        record["rizin_write_operation_id"]
        for record in all_audit
        if record.get("rizin_write_operation_id")
    }
    records = [
        record
        for record in all_audit
        if record.get("action") in PATCH_ACTIONS
        and not (record.get("action") == "patch_bytes" and record.get("operation_id") in delegated_patch_ids)
        and not (record.get("action") == "rizin_write_bytes" and record.get("operation_id") in delegated_rizin_ids)
        and _matches_filter(record, source_contains, destination_contains)
    ]
    selected = records[-limit:] if limit > 0 else []

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path:
        out = ensure_under(anchor_path(output_path), [REPORTS_DIR], "patch report output")
        if is_root_itself(out, [REPORTS_DIR]):
            raise ToolError(f"refusing to write patch report to reports root itself: {out}")
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        name_part = slug(source_contains or destination_contains or "patches")
        out = REPORTS_DIR / f"patch-report-{name_part}-{stamp}.md"

    lines = [
        "# Patch Report",
        "",
        f"- Audit log: `{audit_log_path()}`",
        f"- Records matched: `{len(records)}`",
        f"- Records included: `{len(selected)}`",
        f"- Source filter: `{source_contains}`",
        f"- Destination filter: `{destination_contains}`",
        "",
        "| Action | Operation ID | Source | Destination | Location | Old Bytes | New Bytes |",
        "|---|---|---|---|---|---|---|",
    ]
    for record in selected:
        lines.append(_record_line(record))

    if not selected:
        lines.append("| - | - | - | - | - | - | - |")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "report_path": str(out),
        "audit_log": str(audit_log_path()),
        "records_matched": len(records),
        "records_included": len(selected),
        "source_contains": source_contains,
        "destination_contains": destination_contains,
    }
