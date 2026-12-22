"""Case Investigation Ledger MCP tools.

Unifies `reverselab_core.manifest` (`cases/<case>/ai_manifest.json`) with
`reverselab_mcp.evidence_ledger` so any reverse-engineering workflow (PE, APK,
ELF, Web CTF, or external REA/IDA/Ghidra providers) can persist evidence,
hypotheses, unknowns, and evidence-backed reports across sessions.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

from reverselab_core.boards import WORKSPACE_BOARDS
from reverselab_core.case_ledger import (
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from reverselab_core.manifest import build_base_manifest, load_manifest, save_manifest

from .. import config as mcp_config
from .. import evidence_ledger
from ..contracts.envelope import Coverage, ok
from ..errors import ToolError
from ..paths import anchor_path, ensure_child_path, ensure_under, is_junction_path, is_root_itself
from ..registry import _tool
from ..schemas import (
    CaseAttachEvidenceResult,
    CaseExportReportResult,
    CaseRecordClaimResult,
    CaseStateResult,
)
from ..utils import slug

_BOARD_NORMALIZATION: dict[str, str] = {
    "web": "ctf-website",
    "ctf": "ctf-website",
    "ctf-website": "ctf-website",
    "apk": "android",
    "apk-reverse": "android",
    "android": "android",
    "pe": "windows",
    "pe-reverse": "windows",
    "windows": "windows",
    "general": "general",
    "misc": "misc",
}


def _normalize_workspace_board(board: str) -> str:
    raw = (board or "general").strip().lower()
    mapped = _BOARD_NORMALIZATION.get(raw, raw)
    if mapped not in WORKSPACE_BOARDS:
        raise ToolError(
            f"unsupported board {board!r}; expected one of {sorted(WORKSPACE_BOARDS)}"
        )
    return mapped


def _case_manifest_path(case: str) -> tuple[str, Path]:
    try:
        case_slug = normalize_case_slug(case)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    cases_root = mcp_config.REVERSE_ROOT / "cases"
    case_dir = ensure_child_path(cases_root, case_slug, label="case")
    manifest_path = ensure_child_path(case_dir, "ai_manifest.json", label="manifest")
    return case_slug, manifest_path


def _load_existing_case(case: str) -> tuple[str, Path, dict[str, Any]]:
    case_slug, manifest_path = _case_manifest_path(case)
    if not manifest_path.is_file():
        raise ToolError(
            f"case manifest not found: {manifest_path}. "
            f"Call case_state(case={case_slug!r}, create=True) first."
        )
    try:
        manifest = load_manifest(manifest_path)
    except Exception as exc:
        raise ToolError(f"failed to load case manifest {manifest_path}: {exc}") from exc
    ensure_case_ledger(manifest)
    return case_slug, manifest_path, manifest


def _resolve_optional_artifact(raw_path: str) -> str:
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return ""
    anchored = anchor_path(cleaned)
    root = mcp_config.REVERSE_ROOT.resolve()
    allowed = [
        root / "cases",
        root / "exports",
        root / "notes",
        root / "patches",
        root / "projects",
        root / "reports",
        root / "samples",
    ]
    resolved = ensure_under(anchored, allowed, "artifact_path")
    return str(resolved)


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


@_tool(audit=True)
def case_state(
    case: str,
    board: str = "general",
    target: str = "",
    create: bool = False,
) -> CaseStateResult:
    """打开或初始化指定 Case 的证据与假设账本（cases/<case>/ai_manifest.json），返回精简状态摘要。"""
    case_slug, manifest_path = _case_manifest_path(case)
    created = False

    if manifest_path.is_file():
        try:
            manifest = load_manifest(manifest_path)
        except Exception as exc:
            raise ToolError(f"failed to load case manifest {manifest_path}: {exc}") from exc
        ensure_case_ledger(manifest)
    elif create:
        norm_board = _normalize_workspace_board(board)
        case_dir = manifest_path.parent
        paths = {
            "case_dir": f"cases/{case_slug}",
            "manifest": f"cases/{case_slug}/ai_manifest.json",
            "exports_dir": f"exports/{norm_board}",
            "notes_dir": f"notes/{norm_board}",
            "reports_dir": f"reports/{norm_board}",
        }
        target_dict: dict[str, Any] = {"value": target.strip()} if (target or "").strip() else {}
        manifest = build_base_manifest(
            board=norm_board,
            case=case_slug,
            name=case_slug,
            slug=case_slug,
            paths=paths,
            target=target_dict,
            loop_reason="initialized via case_state",
        )
        case_dir.mkdir(parents=True, exist_ok=True)
        save_manifest(manifest_path, manifest)
        created = True
    else:
        raise ToolError(
            f"case manifest not found: {manifest_path}. Pass create=True to initialize it."
        )

    summary = summarize_case_ledger(manifest)
    envelope = ok(
        "case_state",
        engine="case_ledger",
        target={"case": case_slug, "board": summary["board"], "manifest_path": str(manifest_path)},
        findings=summary,
        coverage=Coverage(scope="case manifest", complete=True),
        unknowns=summary["open_unknowns"],
        metadata={"created": created},
    )
    result: CaseStateResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "case_state",
        "engine": "case_ledger",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": "",
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "case": case_slug,
        "manifest_path": str(manifest_path),
        "created": created,
        "counts": summary["counts"],
    }
    return result


@_tool(audit=True)
def case_attach_evidence(
    case: str,
    evidence_id: str = "",
    summary: str = "",
    source: str = "reverselab",
    operation: str = "",
    artifact_path: str = "",
    unknowns: list[str] | None = None,
) -> CaseAttachEvidenceResult:
    """将工具证据（evidence_id 或外部/手工证据）挂载到 Case 账本，并自动吸收伴随的 unknowns。"""
    case_slug, manifest_path, manifest = _load_existing_case(case)

    clean_ev_id = (evidence_id or "").strip()
    clean_summary = (summary or "").strip()
    clean_operation = (operation or "").strip()
    clean_artifact = _resolve_optional_artifact(artifact_path)
    target_hint = ""
    inferred_unknowns: list[Any] = list(unknowns) if unknowns else []

    ledger_record = evidence_ledger.get_evidence(clean_ev_id) if clean_ev_id else None
    if ledger_record is not None:
        clean_ev_id = str(ledger_record.get("evidence_id") or clean_ev_id)
        if not clean_operation:
            clean_operation = str(ledger_record.get("operation") or "")
        target_hint = str(ledger_record.get("target") or "")
        if not clean_artifact:
            ev_file = evidence_ledger.EVIDENCE_DIR / f"{slug(clean_ev_id)}.json"
            if ev_file.is_file():
                clean_artifact = str(ev_file)
        if not clean_summary:
            clean_summary = f"{clean_operation or 'analysis'} on {target_hint or case_slug}"
        if not inferred_unknowns:
            payload = ledger_record.get("data")
            if isinstance(payload, dict) and isinstance(payload.get("unknowns"), list):
                inferred_unknowns = list(payload["unknowns"])
    elif not clean_ev_id:
        if not clean_summary:
            raise ToolError("summary is required when evidence_id is omitted")
        clean_ev_id = evidence_ledger.record_evidence(
            target=case_slug,
            operation=clean_operation or f"{source}_note",
            data={
                "source": source,
                "summary": clean_summary,
                "artifact_path": clean_artifact,
                "unknowns": inferred_unknowns,
            },
            metadata={"case": case_slug, "source": source},
        )
        if not clean_artifact:
            ev_file = evidence_ledger.EVIDENCE_DIR / f"{slug(clean_ev_id)}.json"
            if ev_file.is_file():
                clean_artifact = str(ev_file)

    try:
        attached = attach_evidence(
            manifest,
            evidence_id=clean_ev_id,
            summary=clean_summary,
            operation=clean_operation,
            source=source,
            artifact_path=clean_artifact,
            target=target_hint,
            unknowns=inferred_unknowns,
        )
    except ValueError as exc:
        raise ToolError(str(exc)) from exc

    save_manifest(manifest_path, manifest)
    summary_state = summarize_case_ledger(manifest)
    envelope = ok(
        "case_attach_evidence",
        engine="case_ledger",
        target={"case": case_slug, "manifest_path": str(manifest_path)},
        findings={
            "entry": attached["entry"],
            "created": attached["created"],
            "added_unknowns": attached["added_unknowns"],
            "counts": summary_state["counts"],
        },
        evidence_ref=clean_ev_id,
        coverage=Coverage(scope="case evidence", complete=True),
        unknowns=summary_state["open_unknowns"],
    )
    result: CaseAttachEvidenceResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "case_attach_evidence",
        "engine": "case_ledger",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": clean_ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "case": case_slug,
        "manifest_path": str(manifest_path),
        "evidence_id": clean_ev_id,
        "created": bool(attached["created"]),
        "added_unknowns": attached["added_unknowns"],
    }
    return result


@_tool(audit=True)
def case_record_claim(
    case: str,
    kind: str,
    action: str = "add",
    claim_id: str = "",
    text: str = "",
    status: str = "",
    scope: str = "general",
    evidence_ids: list[str] | None = None,
    resolution: str = "",
    confidence: str = "",
) -> CaseRecordClaimResult:
    """在 Case 账本中新增或更新假设（hypothesis）与未知项（unknown）；确认假设或解决未知项强制绑定已登记 evidence_id。"""
    case_slug, manifest_path, manifest = _load_existing_case(case)
    try:
        updated = upsert_claim(
            manifest,
            kind=kind,
            action=action,
            claim_id=claim_id,
            text=text,
            status=status,
            scope=scope,
            evidence_ids=evidence_ids,
            resolution=resolution,
            confidence=confidence,
        )
    except ValueError as exc:
        raise ToolError(str(exc)) from exc

    save_manifest(manifest_path, manifest)
    summary_state = summarize_case_ledger(manifest)
    entry = updated["entry"]
    bound_ids = entry.get("evidence_ids") or []
    envelope = ok(
        "case_record_claim",
        engine="case_ledger",
        target={"case": case_slug, "manifest_path": str(manifest_path)},
        findings={
            "claim": entry,
            "kind": updated["kind"],
            "action": updated["action"],
            "counts": summary_state["counts"],
        },
        evidence_ref=str(bound_ids[0]) if bound_ids else "",
        coverage=Coverage(scope="case claim", complete=True),
        unknowns=summary_state["open_unknowns"],
    )
    result: CaseRecordClaimResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "case_record_claim",
        "engine": "case_ledger",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": str(bound_ids[0]) if bound_ids else "",
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "case": case_slug,
        "manifest_path": str(manifest_path),
        "claim_id": str(entry["id"]),
        "kind": str(updated["kind"]),
        "status": str(entry["status"]),
        "claim": entry,
    }
    return result


@_tool(audit=True)
def case_export_report(
    case: str,
    output_path: str = "",
) -> CaseExportReportResult:
    """从 Case 账本导出带证据溯源表的 Markdown 调查报告（严格区分已证实结论、未验证假设与未解 Unknowns）。"""
    case_slug, manifest_path, manifest = _load_existing_case(case)
    board = _normalize_workspace_board(str(manifest.get("board") or "general"))

    root = mcp_config.REVERSE_ROOT.resolve()
    reports_root = root / "reports"
    cases_root = root / "cases"
    if (output_path or "").strip():
        candidate = anchor_path(output_path)
        dest = ensure_under(candidate, [reports_root, cases_root], "output_path")
        if is_root_itself(dest, [reports_root, cases_root]):
            raise ToolError(f"refusing to write report to root directory itself: {dest}")
        if is_junction_path(dest):
            raise ToolError(f"refusing to overwrite junction or symlink: {dest}")
    else:
        dest = ensure_under(
            reports_root / board / f"{case_slug}_investigation_report.md",
            [reports_root],
            "output_path",
        )

    markdown = render_case_report(manifest)
    _atomic_write_text(dest, markdown)

    summary_state = summarize_case_ledger(manifest)
    counts = summary_state["counts"]
    envelope = ok(
        "case_export_report",
        engine="case_ledger",
        target={"case": case_slug, "manifest_path": str(manifest_path)},
        findings={
            "report_path": str(dest),
            "bytes_written": len(markdown.encode("utf-8")),
            "counts": counts,
        },
        coverage=Coverage(
            scope="case investigation report",
            complete=counts["unknowns"]["open"] == 0 and counts["unknowns"]["blocked"] == 0,
            reason=""
            if (counts["unknowns"]["open"] == 0 and counts["unknowns"]["blocked"] == 0)
            else f"{counts['unknowns']['open']} open and {counts['unknowns']['blocked']} blocked unknowns remain",
        ),
        unknowns=summary_state["open_unknowns"],
    )
    result: CaseExportReportResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "case_export_report",
        "engine": "case_ledger",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": "",
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "case": case_slug,
        "manifest_path": str(manifest_path),
        "report_path": str(dest),
        "counts": counts,
    }
    return result
