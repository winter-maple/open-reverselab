"""Case Investigation Ledger MCP tools.

Unifies `reverselab_core.manifest` (`cases/<case>/ai_manifest.json`) with
`reverselab_mcp.evidence_ledger` so any reverse-engineering workflow (PE, APK,
ELF, Web CTF, or external REA/IDA/Ghidra providers) can persist evidence,
hypotheses, unknowns, and evidence-backed reports across sessions.
"""

from __future__ import annotations

import json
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
    render_case_report_html,
    summarize_case_ledger,
    upsert_claim,
)
from reverselab_core.manifest import build_base_manifest, load_manifest, manifest_lock, save_manifest
from reverselab_core.re_loop import run_autonomous_re_loop
from reverselab_core.standards_export import export_sarif_log
from reverselab_core.winlinks import has_reparse_ancestor, is_reparse_point

from .. import config as mcp_config
from .. import evidence_ledger
from ..contracts.envelope import Coverage, ok
from ..errors import ToolError
from ..paths import (
    anchor_path,
    check_not_protected_ledger_or_audit,
    ensure_child_path,
    ensure_under,
    is_junction_path,
    is_root_itself,
    resolve_file,
)
from ..registry import _tool
from ..effects import WRITES_ARTIFACT
from ..profiles import INVESTIGATION_PROFILES, SHARED_BINARY_ANALYSIS
from ..schemas import (
    CaseAttachEvidenceResult,
    CaseExportReportResult,
    CaseRecordClaimResult,
    CaseStateResult,
    ReAutopilotRunResult,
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
    raw_case_dir = cases_root / case_slug
    raw_manifest = raw_case_dir / "ai_manifest.json"
    if is_reparse_point(raw_case_dir) or is_reparse_point(raw_manifest):
        raise ToolError(f"refusing to access symlink/reparse case path: {raw_case_dir}")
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
    subdirs = ("cases", "exports", "notes", "patches", "projects", "reports", "samples")
    roots = [mcp_config.REVERSE_ROOT.resolve()]
    if mcp_config.DATA_ROOT is not None:
        data_root = mcp_config.DATA_ROOT.resolve()
        if data_root not in roots:
            roots.append(data_root)
    allowed = [base / name for base in roots for name in subdirs]
    resolved = ensure_under(anchored, allowed, "artifact_path")
    return str(resolved)


def _stop_at_for_report_path(raw_candidate: Path, reports_root: Path, cases_root: Path, root: Path) -> Path:
    cand_norm = os.path.normcase(os.path.normpath(str(raw_candidate)))
    for boundary in (reports_root, cases_root, root):
        b_norm = os.path.normcase(os.path.normpath(str(boundary)))
        if cand_norm == b_norm or cand_norm.startswith(b_norm + os.sep):
            return boundary
    return root


def _validate_report_write_target(
    raw_candidate: Path,
    allowed_roots: list[Path],
    *,
    reports_root: Path,
    cases_root: Path,
    root: Path,
    label: str,
) -> Path:
    stop_at = _stop_at_for_report_path(raw_candidate, reports_root, cases_root, root)
    if (
        is_junction_path(raw_candidate)
        or is_reparse_point(raw_candidate)
        or has_reparse_ancestor(raw_candidate, stop_at=stop_at)
    ):
        raise ToolError(f"refusing to write through junction or symlink: {raw_candidate}")
    dest = ensure_under(raw_candidate, allowed_roots, label)
    if is_root_itself(dest, allowed_roots):
        raise ToolError(f"refusing to write report to root directory itself: {dest}")
    if is_junction_path(dest) or is_reparse_point(dest):
        raise ToolError(f"refusing to overwrite junction or symlink: {dest}")
    if dest.name.lower() in {"ai_manifest.json", ".ai_manifest.json.lock"}:
        raise ToolError(f"refusing to overwrite protected case manifest file: {dest}")
    check_not_protected_ledger_or_audit(dest, "write")
    return dest


def _atomic_write_text(path: Path, content: str) -> None:
    if path.name.lower() in {"ai_manifest.json", ".ai_manifest.json.lock"}:
        raise ToolError(f"refusing to overwrite protected case manifest file: {path}")
    if is_reparse_point(path):
        raise ToolError(f"refusing to write through symlink/reparse point: {path}")
    check_not_protected_ledger_or_audit(path, "write")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_bytes(content.encode("utf-8"))
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=INVESTIGATION_PROFILES)
def case_state(
    case: str,
    board: str = "general",
    target: str = "",
    create: bool = False,
) -> CaseStateResult:
    """打开或初始化指定 Case 的证据与假设账本（cases/<case>/ai_manifest.json），返回精简状态摘要。"""
    if not isinstance(create, bool):
        raise ToolError("create must be a boolean")
    case_slug, manifest_path = _case_manifest_path(case)
    created = False

    def _load_or_init() -> dict[str, Any]:
        nonlocal created
        if manifest_path.is_file():
            try:
                loaded = load_manifest(manifest_path)
            except Exception as exc:
                raise ToolError(f"failed to load case manifest {manifest_path}: {exc}") from exc
            ensure_case_ledger(loaded)
            return loaded
        if create:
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
            built = build_base_manifest(
                board=norm_board,
                case=case_slug,
                name=case_slug,
                slug=case_slug,
                paths=paths,
                target=target_dict,
                loop_reason="initialized via case_state",
            )
            case_dir.mkdir(parents=True, exist_ok=True)
            save_manifest(manifest_path, built)
            created = True
            return built
        raise ToolError(
            f"case manifest not found: {manifest_path}. Pass create=True to initialize it."
        )

    if create:
        with manifest_lock(manifest_path):
            manifest = _load_or_init()
    else:
        manifest = _load_or_init()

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


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=INVESTIGATION_PROFILES)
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
    case_slug, manifest_path = _case_manifest_path(case)

    clean_ev_id = (evidence_id or "").strip()
    clean_summary = (summary or "").strip()
    clean_operation = (operation or "").strip()
    clean_artifact = _resolve_optional_artifact(artifact_path)
    target_hint = ""
    inferred_unknowns: list[Any] = list(unknowns) if unknowns else []

    with manifest_lock(manifest_path):
        _, _, manifest = _load_existing_case(case)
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


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=INVESTIGATION_PROFILES)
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
    case_slug, manifest_path = _case_manifest_path(case)
    with manifest_lock(manifest_path):
        _, _, manifest = _load_existing_case(case)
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


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=INVESTIGATION_PROFILES)
def case_export_report(
    case: str,
    output_path: str = "",
    include_html: bool = False,
    include_sarif: bool = False,
) -> CaseExportReportResult:
    """从 Case 账本导出带证据溯源表的 Markdown 调查报告（可选同步导出单文件离线交互式 HTML 报告与 SARIF 2.1.0 报告）。"""
    if not isinstance(include_html, bool) or not isinstance(include_sarif, bool):
        raise ToolError("include_html and include_sarif must be booleans")
    case_slug, manifest_path = _case_manifest_path(case)
    with manifest_lock(manifest_path):
        _, _, manifest = _load_existing_case(case)
    board = _normalize_workspace_board(str(manifest.get("board") or "general"))

    root = mcp_config.REVERSE_ROOT.resolve()
    reports_root = root / "reports"
    cases_root = root / "cases"
    if (output_path or "").strip():
        candidate = anchor_path(output_path)
        dest = _validate_report_write_target(
            candidate,
            [reports_root, cases_root],
            reports_root=reports_root,
            cases_root=cases_root,
            root=root,
            label="output_path",
        )
    else:
        dest = _validate_report_write_target(
            reports_root / board / f"{case_slug}_investigation_report.md",
            [reports_root],
            reports_root=reports_root,
            cases_root=cases_root,
            root=root,
            label="output_path",
        )
    if dest == manifest_path:
        raise ToolError(f"refusing to overwrite protected case manifest file: {dest}")

    markdown = render_case_report(manifest)
    _atomic_write_text(dest, markdown)

    html_report_path = ""
    html_bytes = 0
    if include_html:
        html_candidate = dest.with_suffix(".html") if dest.suffix.lower() == ".md" else dest.with_name(f"{dest.name}.html")
        html_dest = _validate_report_write_target(
            html_candidate,
            [reports_root, cases_root],
            reports_root=reports_root,
            cases_root=cases_root,
            root=root,
            label="html_report_path",
        )
        html_text = render_case_report_html(manifest)
        _atomic_write_text(html_dest, html_text)
        html_report_path = str(html_dest)
        html_bytes = len(html_text.encode("utf-8"))

    sarif_report_path = ""
    sarif_bytes = 0
    if include_sarif:
        sarif_candidate = (
            dest.with_suffix(".sarif.json") if dest.suffix.lower() == ".md" else dest.with_name(f"{dest.name}.sarif.json")
        )
        sarif_dest = _validate_report_write_target(
            sarif_candidate,
            [reports_root, cases_root],
            reports_root=reports_root,
            cases_root=cases_root,
            root=root,
            label="sarif_report_path",
        )
        sarif_text = json.dumps(export_sarif_log(manifest), ensure_ascii=False, indent=2) + "\n"
        _atomic_write_text(sarif_dest, sarif_text)
        sarif_report_path = str(sarif_dest)
        sarif_bytes = len(sarif_text.encode("utf-8"))

    summary_state = summarize_case_ledger(manifest)
    counts = summary_state["counts"]
    findings_payload: dict[str, Any] = {
        "report_path": str(dest),
        "bytes_written": len(markdown.encode("utf-8")),
        "counts": counts,
    }
    if html_report_path:
        findings_payload["html_report_path"] = html_report_path
        findings_payload["html_bytes_written"] = html_bytes
    if sarif_report_path:
        findings_payload["sarif_report_path"] = sarif_report_path
        findings_payload["sarif_bytes_written"] = sarif_bytes
    envelope = ok(
        "case_export_report",
        engine="case_ledger",
        target={"case": case_slug, "manifest_path": str(manifest_path)},
        findings=findings_payload,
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
        "html_report_path": html_report_path,
        "sarif_report_path": sarif_report_path,
        "counts": counts,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def re_autopilot_run(
    path: str,
    case: str = "",
    adapters: str = "",
    write_report: bool = True,
) -> ReAutopilotRunResult:
    """通用二进制自治逆向闭环编排：自动识别格式并调度零依赖适配器、路由 KB 攻击网、写入 Case 证据账本与未知项，并输出下一步分析计划与溯源报告。"""
    if not isinstance(write_report, bool):
        raise ToolError("write_report must be a boolean")
    resolved = resolve_file(path)
    clean_case = (case or "").strip()
    if clean_case:
        clean_case, _ = _case_manifest_path(clean_case)

    adapter_list = [item.strip() for item in (adapters or "").split(",") if item.strip()] or None
    kb_repo_root = mcp_config.REVERSE_ROOT if (mcp_config.REVERSE_ROOT / "kb").is_dir() else None

    def _record_loop_evidence(
        *,
        target: str,
        operation: str,
        data: Any,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        return evidence_ledger.record_evidence(
            target=target,
            operation=operation,
            data=data,
            metadata=metadata,
        )

    try:
        loop_data = run_autonomous_re_loop(
            resolved,
            workspace_root=mcp_config.REVERSE_ROOT,
            repo_root=kb_repo_root,
            case_slug=clean_case,
            adapters=adapter_list,
            write_report=write_report,
            evidence_recorder=_record_loop_evidence,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    evidence_ids = list(loop_data.get("evidence_ids") or [])
    primary_ev_id = str(evidence_ids[0]) if evidence_ids else ""
    ledger_counts = loop_data.get("ledger_counts") or {}
    open_unknowns = int((ledger_counts.get("unknowns") or {}).get("open", 0))
    status = str(loop_data.get("status") or "CONTINUE")

    envelope = ok(
        "re_autopilot_run",
        engine="reverselab_core.re_loop",
        target={
            "path": str(resolved),
            "case": loop_data["case"],
            "board": loop_data["board"],
            "adapters": loop_data["planned_adapters"],
        },
        findings=loop_data,
        evidence_ref=primary_ev_id,
        coverage=Coverage(
            scope="universal zero-dep autonomous re loop",
            complete=status == "DONE",
            reason="" if status == "DONE" else f"status={status}, open_unknowns={open_unknowns}",
        ),
        unknowns=[
            {
                "scope": "next_action",
                "detail": act,
            }
            for act in (loop_data.get("next_actions") or [])
        ],
        metadata={
            "round_id": loop_data["round_id"],
            "view_hint": (
                f"Use inspect_analysis_view(source_ref='{primary_ev_id}') to paginate primary adapter payload."
                if primary_ev_id
                else ""
            ),
        },
    )
    result: ReAutopilotRunResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "re_autopilot_run",
        "engine": "reverselab_core.re_loop",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": primary_ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "case": str(loop_data["case"]),
        "board": str(loop_data["board"]),
        "status": status,
        "round_id": str(loop_data["round_id"]),
        "manifest_path": str(loop_data["manifest_path"]),
        "report_path": str(loop_data.get("report_path") or ""),
        "planned_adapters": list(loop_data.get("planned_adapters") or []),
        "evidence_ids": evidence_ids,
        "kb_hits": list(loop_data.get("kb_hits") or []),
        "next_actions": list(loop_data.get("next_actions") or []),
        "ledger_counts": ledger_counts,
    }
    return result
