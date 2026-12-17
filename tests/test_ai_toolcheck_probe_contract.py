"""Command probe contract tests ported from upstream issue #33."""

from __future__ import annotations

import json
import sys

import pytest

from conftest import load_script_module

ai_toolcheck = load_script_module("scripts/misc/ai_toolcheck.py", "ai_toolcheck_probe_contract_test")


def run_probe(code: str, **options):
    return ai_toolcheck.check_tool({
        "command": sys.executable,
        "args": ["-c", code],
        "safe_probe": {"type": "command", "timeout_ms": 5000, **options},
    })


def test_expected_nonzero_exit_and_output_contract_are_found() -> None:
    result = run_probe(
        "import sys; print('usage', flush=True); print('   ok', file=sys.stderr); sys.exit(2)",
        expected_exit_codes=[1, 2],
        output_contains="  usage\r\n\tok ",
        output_not_contains="manifest error",
        allow_nonzero=True,
    )
    assert result["status"] == "FOUND"


@pytest.mark.parametrize(("options", "status"), [
    ({}, "FAIL"),
    ({"expected_exit_codes": [2]}, "FOUND"),
    ({"expected_exit_codes": [1]}, "FAIL"),
    ({"expected_exit_codes": [1], "allow_nonzero": True}, "FOUND_WITH_WARN"),
])
def test_nonzero_exit_policy(options: dict, status: str) -> None:
    assert run_probe("raise SystemExit(2)", **options)["status"] == status


def test_explicit_codes_can_exclude_zero() -> None:
    assert run_probe("pass", expected_exit_codes=[2], allow_nonzero=True)["status"] == "FAIL"


def test_rejected_probe_output_is_failure_even_when_nonzero_allowed() -> None:
    result = run_probe(
        r"print('manifest\r\n  error'); print('z' * 70000); raise SystemExit(1)",
        allow_nonzero=True,
        output_not_contains="manifest error",
    )
    assert result["status"] == "FAIL"
    assert "rejected output found" in result["detail"]


def test_required_marker_can_span_two_chunks() -> None:
    result = run_probe(r"print('x' * 65532 + 'ok  \t   ready')", output_contains="ok ready")
    assert result["status"] == "FOUND"


def test_missing_output_is_failure() -> None:
    result = run_probe("print('other')", output_contains="usage")
    assert result["status"] == "FAIL"
    assert "expected output missing" in result["detail"]


def test_probe_args_override_tool_usage_args(tmp_path) -> None:
    # 1) Non-empty probe args override failing tool args
    result = run_probe("raise SystemExit(9)", args=["-c", "print('probe ok')"], output_contains="probe ok")
    assert result["status"] == "FOUND"

    # 2) Explicit empty probe args (`args=[]`) override tool args without invoking Python 3.13 Windows NUL REPL
    if sys.platform == "win32":
        wrapper = tmp_path / "check_empty.cmd"
        wrapper.write_text("@echo off\r\nif \"%~1\"==\"\" (echo empty-ok & exit /b 0) else (exit /b 9)\r\n", encoding="utf-8")
    else:
        wrapper = tmp_path / "check_empty.sh"
        wrapper.write_text("#!/usr/bin/env sh\nif [ $# -eq 0 ]; then echo empty-ok; exit 0; else exit 9; fi\n", encoding="utf-8")
        wrapper.chmod(0o755)
    empty_res = ai_toolcheck.check_tool({
        "command": str(wrapper),
        "args": ["--should-not-be-passed"],
        "safe_probe": {"type": "command", "timeout_ms": 5000, "args": [], "output_contains": "empty-ok"},
    })
    assert empty_res["status"] == "FOUND"


def test_invalid_configs_fail_individually_before_launch(tmp_path, monkeypatch) -> None:
    registry = tmp_path / "registry.json"
    invalid = [
        ("args", "--version"), ("args", [1]), ("args", None), ("args", ["bad\0arg"]),
        ("expected_exit_codes", []), ("expected_exit_codes", 1), ("expected_exit_codes", [True]),
        ("expected_exit_codes", ["bad"]), ("output_contains", []), ("output_not_contains", False),
        ("timeout_ms", "invalid"), ("timeout_ms", -1),
    ]
    tools = [
        {"id": str(i), "command": sys.executable, "safe_probe": {"type": "command", key: value}}
        for i, (key, value) in enumerate(invalid)
    ]
    tools.append({"id": "last", "command": str(registry), "safe_probe": {"type": "file"}})
    registry.write_text(json.dumps({"tools": tools}), encoding="utf-8")
    monkeypatch.setattr(ai_toolcheck.subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected launch"))
    assert ai_toolcheck.main(["--registry", str(registry), "--out-dir", str(tmp_path)]) == 1
    report = next(tmp_path.glob("ai_toolcheck_*.json"))
    results = json.loads(report.read_text(encoding="utf-8"))["results"]
    assert results[-1]["status"] == "FOUND"
    for result, (field, _) in zip(results[:-1], invalid, strict=True):
        assert result["status"] == "FAIL"
        assert field in result["detail"]
