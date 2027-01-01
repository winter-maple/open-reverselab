"""Adversarial & concurrency hardening tests for v3.13.1 (MCP layer).

Covers Batch 3 MCP findings:
- case_export_report refusing to overwrite ai_manifest.json or traverse symlinked subdirs
- native_formats _atomic_write_text / _safe_artifact_dest audit/evidence/reparse protection
- manifest_lock concurrency protection across parallel case_attach_evidence / case_record_claim calls
- Strict boolean & positive-integer parameter validation across case_ledger & native_formats tools
"""

from __future__ import annotations

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from reverselab_core.bench.fixtures import build_elf64_fixture, build_pe_dotnet_fixture
from reverselab_mcp import config as mcp_config
from reverselab_mcp import evidence_ledger
from reverselab_mcp import paths as mcp_paths
from reverselab_mcp.errors import ToolError
from reverselab_mcp.tools import case_ledger as mcp_case
from reverselab_mcp.tools import native_formats as mcp_native


def _create_dir_link(link_path: Path, target_dir: Path) -> bool:
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode == 0
        return False


def _isolate_mcp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for sub in (
        "samples",
        "cases",
        "reports",
        "exports/general",
        "exports/windows/iocs",
        "exports/evidence",
        "exports/misc/audit",
    ):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "EXPORTS_DIR", tmp_path / "exports")
    monkeypatch.setattr(mcp_config, "AUDIT_DIR", tmp_path / "exports" / "misc" / "audit")
    monkeypatch.setattr(mcp_config, "AUDIT_LOG", tmp_path / "exports" / "misc" / "audit" / "mcp_audit.jsonl")
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", (tmp_path.resolve(),))
    monkeypatch.setattr(mcp_paths, "AUDIT_DIR", tmp_path / "exports" / "misc" / "audit")
    monkeypatch.setattr(mcp_paths, "AUDIT_LOG", tmp_path / "exports" / "misc" / "audit" / "mcp_audit.jsonl")
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")
    return tmp_path


def test_case_export_report_blocks_manifest_overwrite_and_symlink_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _isolate_mcp_root(tmp_path, monkeypatch)
    mcp_case.case_state(case="alpha", board="windows", create=True)
    mcp_case.case_state(case="beta", board="windows", create=True)

    # 1) Cannot overwrite own ai_manifest.json or another case's ai_manifest.json
    with pytest.raises(ToolError, match="protected case manifest"):
        mcp_case.case_export_report(case="alpha", output_path="cases/alpha/ai_manifest.json")
    with pytest.raises(ToolError, match="protected case manifest"):
        mcp_case.case_export_report(case="alpha", output_path="cases/beta/ai_manifest.json")

    # 2) Cannot write through a symlinked/junctioned subdirectory inside reports/ or cases/
    outside = root / "exports" / "misc" / "audit"
    sym_dir = root / "reports" / "sneaky_link"
    if _create_dir_link(sym_dir, outside):
        with pytest.raises(ToolError, match="junction or symlink"):
            mcp_case.case_export_report(case="alpha", output_path="reports/sneaky_link/hijack.md")
        assert not (outside / "hijack.md").exists()

    # 3) Legitimate export with include_html=True works cleanly
    res = mcp_case.case_export_report(case="alpha", include_html=True)
    assert res["ok"] is True
    assert Path(res["report_path"]).is_file()
    assert Path(res["html_report_path"]).is_file()


def test_native_formats_atomic_write_protects_audit_and_rejects_symlink_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _isolate_mcp_root(tmp_path, monkeypatch)

    # 1) Protected audit / evidence / ai_manifest.json paths rejected directly
    with pytest.raises(ToolError, match="protected audit/evidence"):
        mcp_native._atomic_write_text(root / "exports" / "misc" / "audit" / "forged.json", "{}")
    with pytest.raises(ToolError, match="protected audit/evidence"):
        mcp_native._atomic_write_text(root / "exports" / "evidence" / "ev_fake.json", "{}")
    with pytest.raises(ToolError, match="protected case manifest"):
        mcp_native._atomic_write_text(root / "cases" / "alpha" / "ai_manifest.json", "{}")

    # 2) Symlinked exports/general directory rejected when triage_elf writes GDB script
    elf_file = root / "samples" / "demo.elf"
    elf_file.write_bytes(build_elf64_fixture())
    gen_dir = root / "exports" / "general"
    gen_dir.rmdir()
    if _create_dir_link(gen_dir, root / "exports" / "misc" / "audit"):
        with pytest.raises(ToolError, match="symlink/reparse"):
            mcp_native.triage_elf(str(elf_file), write_gdb_script=True)


def test_mcp_case_concurrent_attach_evidence_no_lost_updates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_mcp_root(tmp_path, monkeypatch)
    mcp_case.case_state(case="conc-case", board="general", create=True)

    def _worker(idx: int) -> str:
        res = mcp_case.case_attach_evidence(
            case="conc-case",
            evidence_id=f"ev_thread_{idx:02d}",
            summary=f"Concurrent observation {idx}",
            source="reverselab",
            operation="parallel_test",
        )
        return str(res["evidence_id"])

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, range(12)))

    assert len(results) == 12
    state = mcp_case.case_state(case="conc-case")
    assert state["counts"]["evidence"] == 12


def test_mcp_parameter_type_and_bound_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _isolate_mcp_root(tmp_path, monkeypatch)
    pe_file = root / "samples" / "app.exe"
    pe_file.write_bytes(build_pe_dotnet_fixture())

    with pytest.raises(ToolError, match="boolean"):
        mcp_case.case_state(case="guard-case", create=1)  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="boolean"):
        mcp_case.re_autopilot_run(str(pe_file), write_report=1)  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="boolean"):
        mcp_native.triage_elf(str(pe_file), write_gdb_script=1)  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="boolean"):
        mcp_native.scan_sample_directory(str(root / "samples"), recursive="yes")  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="positive integer"):
        mcp_native.scan_sample_directory(str(root / "samples"), max_files=0)
    with pytest.raises(ToolError, match=">= 4"):
        mcp_native.extract_obfuscated_strings(str(pe_file), min_length=2)
    with pytest.raises(ToolError, match="positive integer"):
        mcp_native.diff_binary_artifacts(str(pe_file), str(pe_file), max_items=0)
