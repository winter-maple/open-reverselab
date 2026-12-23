"""Regression tests for P1-18..P1-22: metadata gate fail-closed checks, release/CI workflows, prepush & uv.lock invariants."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
EXA_ROOT = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP"


def _load_metadata_check():
    return load_script_module("scripts/misc/lab_metadata_check.py", "lab_metadata_check_p1_test")


def _load_prepush_check():
    return load_script_module("scripts/misc/prepush_check.py", "prepush_check_p1_test")


def _valid_error_response(
    message: str = "file does not exist: probe",
    *,
    category: str = "invalid_input",
    remediation: str = "check path and retry",
    include_structured_detail: bool = True,
    envelope: bool = False,
) -> dict[str, Any]:
    detail = {"category": category, "message": message, "remediation": remediation}
    if envelope:
        payload: dict[str, Any] = {
            "schema": "reverselab.envelope.v1",
            "ok": False,
            "error": {"kind": "not_found", "message": message},
            "error_detail": detail,
        }
    else:
        payload = {"error": message, "error_detail": detail}
    structured = dict(payload)
    if not include_structured_detail:
        structured.pop("error_detail", None)
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": structured,
    }


def _all_valid_probe_responses(meta_mod: Any) -> dict[int, Any]:
    responses: dict[int, Any] = {}
    for idx, (tool_name, _args) in enumerate(meta_mod.PROBE_CASES, start=100):
        is_envelope = tool_name in {"dotnet_metadata", "dotnet_list_types", "pcap_summary", "wasm_info"}
        responses[idx] = _valid_error_response(envelope=is_envelope)
    return responses


# ── P1-18: lab_metadata_check.py fail-closed behavior & probe validity ──


def test_lab_metadata_probe_cases_replace_dead_list_samples_subdir_probe() -> None:
    meta = _load_metadata_check()
    from reverselab_mcp.effects import EFFECTS

    probes = list(meta.PROBE_CASES)
    # Dead probe (`list_samples` with subdir) must be removed; never replaced with `../outside`
    for tool_name, args in probes:
        if tool_name == "list_samples":
            assert "subdir" not in args, f"list_samples subdir probe must not be used: {args!r}"

    # Must include a pure read-only schema-bearing kb_router invalid-board probe
    kb_probes = [args for name, args in probes if name == "kb_router"]
    assert kb_probes, "expected schema-bearing read-only kb_router probe in PROBE_CASES"
    assert EFFECTS["kb_router"] == {}, "kb_router must be pure READ_ONLY"
    assert any(args.get("board") for args in kb_probes)

    # Every probe tool must remain strictly non-mutating / offline
    forbidden_effects = {
        "mutates_target",
        "writes_filesystem",
        "may_discard_data",
        "executes_foreign_code",
        "writes_to_device",
        "destroys_device_state",
        "accesses_network",
    }
    for tool_name, _args in probes:
        assert tool_name in EFFECTS, f"unknown tool in PROBE_CASES: {tool_name}"
        active = {k for k, v in EFFECTS[tool_name].items() if v}
        assert not (active & forbidden_effects), f"probe {tool_name} has forbidden effects: {active}"


def test_lab_metadata_check_fails_closed_on_non_error_probe_response() -> None:
    meta = _load_metadata_check()
    responses = _all_valid_probe_responses(meta)

    # Probe 100 returns a normal success payload (no error) -> MUST fail loudly, not skip
    responses[100] = {
        "content": [
            {"type": "text", "text": json.dumps({"root": "samples", "samples": [], "samples_returned": 0})}
        ],
        "structuredContent": {"root": "samples", "samples": [], "samples_returned": 0},
    }

    failures, notes = meta.check_error_detail_survives_schema(responses)
    assert failures, "non-error probe response must fail loudly instead of silently skipping"
    assert any("未触发错误" in f for f in failures), failures
    assert not any("跳过" in n for n in notes), notes


@pytest.mark.parametrize(
    "bad_response",
    [
        {"_jsonrpc_error": {"code": -32602, "message": "Invalid params"}},
        {"code": -32602, "message": "Invalid params"},
        {"jsonrpc": "2.0", "id": 100, "error": {"code": -32601, "message": "Method not found"}},
    ],
)
def test_lab_metadata_check_fails_closed_on_bare_jsonrpc_error(bad_response: dict[str, Any]) -> None:
    meta = _load_metadata_check()
    responses = _all_valid_probe_responses(meta)
    responses[100] = bad_response

    failures, _notes = meta.check_error_detail_survives_schema(responses)
    assert failures, f"bare JSON-RPC error must fail loudly: {bad_response!r}"
    assert any("JSON-RPC error" in f for f in failures), failures


def test_lab_metadata_check_rejects_malformed_or_internal_error_projections() -> None:
    meta = _load_metadata_check()

    # 1. Missing text block
    r_empty = _all_valid_probe_responses(meta)
    r_empty[100] = {"content": [], "structuredContent": {}}
    failures, _ = meta.check_error_detail_survives_schema(r_empty)
    assert failures

    # 2. Non-JSON text error
    r_text = _all_valid_probe_responses(meta)
    r_text[100] = {"content": [{"type": "text", "text": "Error executing tool hash_file"}], "isError": True}
    failures, _ = meta.check_error_detail_survives_schema(r_text)
    assert any("合法 JSON" in f for f in failures), failures

    # 3. Error without error_detail
    r_no_detail = _all_valid_probe_responses(meta)
    r_no_detail[100] = {
        "content": [{"type": "text", "text": json.dumps({"error": "missing file"})}],
        "structuredContent": {"error": "missing file"},
    }
    failures, _ = meta.check_error_detail_survives_schema(r_no_detail)
    assert any("没有 error_detail" in f for f in failures), failures

    # 4. internal_error category must be rejected
    r_internal = _all_valid_probe_responses(meta)
    r_internal[100] = _valid_error_response(category="internal_error")
    failures, _ = meta.check_error_detail_survives_schema(r_internal)
    assert any("category 异常" in f for f in failures), failures

    # 5. tools/list returning JSON-RPC error fails loudly
    list_failures, _ = meta.check_tools_advertised(
        {2: {"_jsonrpc_error": {"code": -32601, "message": "Method not found"}}}
    )
    assert any("JSON-RPC error" in f for f in list_failures), list_failures


def test_lab_metadata_check_passes_when_all_probes_return_projected_errors() -> None:
    meta = _load_metadata_check()
    responses = _all_valid_probe_responses(meta)
    # One probe with error_detail clipped from structuredContent but present in text is acceptable
    responses[101] = _valid_error_response(include_structured_detail=False)

    failures, notes = meta.check_error_detail_survives_schema(responses)
    assert failures == [], failures
    assert any("可接受" in n for n in notes), notes
    assert any(f"{len(meta.PROBE_CASES)} 个只读探针" in n for n in notes), notes


# ── P1-19: .github/workflows/release.yml split verify + publish-release ──


def test_release_workflow_split_permissions_pins_and_full_gates() -> None:
    release_wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    release_check = yaml.safe_load((ROOT / ".github" / "workflows" / "release-check.yml").read_text(encoding="utf-8"))
    deploy_wf = yaml.safe_load((ROOT / ".github" / "workflows" / "deploy-site.yml").read_text(encoding="utf-8"))

    assert release_wf["permissions"] == {"contents": "read"}
    jobs = release_wf["jobs"]
    assert "verify" in jobs and "publish-release" in jobs

    verify = jobs["verify"]
    pub = jobs["publish-release"]
    assert verify["permissions"] == {"contents": "read"}
    assert pub["permissions"] == {"contents": "write"}
    needs = pub.get("needs")
    assert needs == "verify" or (isinstance(needs, list) and "verify" in needs)

    # Every action in release.yml must be 40-char SHA pinned and match canonical SHAs from other workflows
    canonical_uses: set[str] = set()
    for wf in (release_check, deploy_wf):
        for job in wf["jobs"].values():
            for step in job.get("steps", []):
                if step.get("uses"):
                    canonical_uses.add(step["uses"])

    sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    for job_name, job in jobs.items():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses:
                assert sha_pin_re.match(uses), f"release.yml:{job_name} unpinned action: {uses!r}"
                assert uses in canonical_uses, f"release.yml:{job_name} action SHA not matching canonical workflows: {uses!r}"
            assert "${{ github." not in str(step.get("run", "")), (
                f"release.yml:{job_name} must pass github context via env, not inline shell interpolation"
            )

    verify_runs = "\n".join(str(s.get("run", "")) for s in verify["steps"])
    assert 'pip install -e ".[dev]"' not in verify_runs
    assert " --with " not in verify_runs, "release.yml must rely on locked uv.lock without --with"

    required_gates = (
        "tools/skills/mcp/ReverseLabToolsMCP/pyproject.toml",
        "tools/skills/mcp/ExaPoolMCP/pyproject.toml",
        "ruff check .",
        "pytest -rs",
        "uv sync --locked --project tools/skills/mcp/ReverseLabToolsMCP",
        "uv sync --locked --project tools/skills/mcp/ExaPoolMCP",
        "pyrefly check",
        "lab_metadata_check.py",
        "tests/mcp_server/test_p2_core_mcp_quality.py",
        "tests/mcp_server/test_audit_scripts_and_exapool.py",
        "public_release_check.py",
        "kb_doc_audit.py",
        "add_frontmatter.py --verify",
        "sync_kb_index_signals.py --check",
        "check_doc_counts.py",
        "check_dead_links.py",
        "npm ci",
        "npm run build",
        "verify-links",
    )
    for gate in required_gates:
        assert gate in verify_runs, f"release.yml verify job missing gate: {gate!r}"

    # publish-release job must stay minimal (only changelog extraction + gh release create)
    pub_runs = "\n".join(str(s.get("run", "")) for s in pub["steps"])
    assert "gh release view" in pub_runs
    assert "pip install" not in pub_runs
    assert "npm ci" not in pub_runs
    assert "pytest" not in pub_runs


# ── P1-20 & P1-21: release-check.yml, prepush_check.py, and MCP uv.lock invariants ──


def test_release_check_workflow_uses_locked_uv_no_with_and_includes_p2_mcp_quality() -> None:
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release-check.yml").read_text(encoding="utf-8"))
    for job_name in ("windows-smoke", "linux-smoke"):
        runs = "\n".join(str(s.get("run", "")) for s in wf["jobs"][job_name]["steps"])
        assert "tests/mcp_server/test_p2_core_mcp_quality.py" in runs, f"{job_name} must run test_p2_core_mcp_quality.py in uv"
        assert "tests/mcp_server/test_audit_scripts_and_exapool.py" in runs

        # Every uv sync / uv run command must pass --locked and never pass --with
        for line in runs.splitlines():
            stripped = line.strip()
            if "uv sync " in stripped:
                assert "--locked" in stripped, f"{job_name} uv sync missing --locked: {stripped}"
            if "uv run " in stripped:
                assert "--locked" in stripped, f"{job_name} uv run missing --locked: {stripped}"
                assert "--with" not in stripped, f"{job_name} uv run must not use --with: {stripped}"


def test_prepush_check_aligns_with_ci_mcp_suites_and_locked_uv(monkeypatch: pytest.MonkeyPatch) -> None:
    prepush = _load_prepush_check()
    monkeypatch.setattr(prepush.shutil, "which", lambda exe: exe)
    checks = prepush.build_checks(skip_site=True)
    by_name = {name: cmd for name, cmd, _cwd, _timeout in checks}

    assert "mcp pyrefly" in by_name
    assert "mcp metadata" in by_name
    assert "mcp live tests" in by_name
    assert "exapool live tests" in by_name

    for uv_check in ("mcp pyrefly", "mcp metadata", "mcp live tests", "exapool live tests"):
        cmd = by_name[uv_check]
        assert "--locked" in cmd, f"{uv_check} missing --locked: {cmd}"
        assert "--with" not in cmd, f"{uv_check} must not use --with: {cmd}"

    mcp_live = by_name["mcp live tests"]
    for required_test in (
        "tests/mcp_server/test_mcp_core_behavior.py",
        "tests/mcp_server/test_demo_walkthrough.py",
        "tests/mcp_server/test_p2_core_mcp_quality.py",
    ):
        assert required_test in mcp_live, f"prepush mcp live tests missing {required_test}"

    exa_live = by_name["exapool live tests"]
    assert "tests/mcp_server/test_audit_scripts_and_exapool.py" in exa_live
    assert "exapool" in exa_live


def test_prepush_check_fast_mode_skips_slow_live_and_site_gates(monkeypatch: pytest.MonkeyPatch) -> None:
    prepush = _load_prepush_check()
    monkeypatch.setattr(prepush.shutil, "which", lambda exe: exe)
    fast_checks = prepush.build_checks(skip_site=False, fast=True)
    by_name = {name: cmd for name, cmd, _cwd, _timeout in fast_checks}

    assert by_name["pytest"][-3:] == ["-m", "not slow", "-q"]
    assert "ruff" in by_name
    assert "mcp pyrefly" in by_name
    assert "mcp metadata" in by_name
    assert "mcp live tests" not in by_name
    assert "exapool live tests" not in by_name
    assert "site build" not in by_name


def test_mcp_projects_declare_dev_dependency_groups_in_pyproject_and_uv_lock() -> None:
    for project_dir, required_pkgs in (
        (MCP_ROOT, ("pytest", "pyyaml", "pyrefly")),
        (EXA_ROOT, ("pytest", "pyyaml", "pyrefly")),
    ):
        pyproject = tomllib.loads((project_dir / "pyproject.toml").read_text(encoding="utf-8"))
        dev_deps = pyproject.get("dependency-groups", {}).get("dev", [])
        dev_joined = "\n".join(dev_deps).lower()
        lock_text = (project_dir / "uv.lock").read_text(encoding="utf-8")
        for pkg in required_pkgs:
            assert pkg in dev_joined, f"{project_dir.name}/pyproject.toml [dependency-groups].dev missing {pkg}"
            assert f'name = "{pkg}"' in lock_text, f"{project_dir.name}/uv.lock missing locked package {pkg}"
