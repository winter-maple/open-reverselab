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


def test_sanitize_payload_and_main_redact_suggestions_and_all_user_path_variants(
    tmp_path, monkeypatch, capsys
) -> None:
    private_root = "D:" + "\\" + "SecretLabRoot"
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", private_root)

    win_bs = "C:" + "\\" + "Users" + "\\" + "alice1" + "\\" + "tool.py"
    win_esc = "C:" + "\\\\" + "Users" + "\\\\" + "bob2" + "\\\\" + "tool.py"
    win_fs = "C:" + "/" + "Users" + "/" + "carol3" + "/" + "tool.py"
    raw_detail = f"err {win_bs} {win_esc} {win_fs} {private_root}" + "\\" + "bin"

    raw_results = [
        {
            "id": "ctf.sqlmap",
            "board": "ctf-website",
            "name": "sqlmap",
            "status": "FAIL",
            "detail": raw_detail,
            "path": win_bs,
        }
    ]
    payload = {
        "registry": "tools/ai-tool-registry.json",
        "results": raw_results,
        "suggestions": ai_toolcheck.build_suggestions(raw_results),
    }
    sanitized = ai_toolcheck.sanitize_payload(payload)

    for section in (sanitized["results"][0]["detail"], sanitized["suggestions"][0]["detail"]):
        for secret in ("alice1", "bob2", "carol3", "SecretLabRoot"):
            assert secret not in section, f"leaked {secret!r} in {section!r}"
        assert "C:/<user>" not in section

    # End-to-end main() must also sanitize JSON report and stdout NextSteps
    registry = tmp_path / "registry.json"
    registry.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "id": "demo.fail",
                        "board": "misc",
                        "name": "DemoFail",
                        "launch_mode": "cli",
                        "command": sys.executable,
                        "args": ["-c", f"import sys; print({raw_detail!r}); sys.exit(1)"],
                        "safe_probe": {"type": "command", "timeout_ms": 5000},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert ai_toolcheck.main(["--registry", str(registry), "--out-dir", str(tmp_path)]) == 1
    stdout_text = capsys.readouterr().out
    report_text = next(tmp_path.glob("ai_toolcheck_*.json")).read_text(encoding="utf-8")
    for blob in (stdout_text, report_text):
        for secret in ("alice1", "bob2", "carol3", "SecretLabRoot"):
            assert secret not in blob


def test_private_root_variants_normalize_separators_and_sort_longest_first(monkeypatch) -> None:
    import os

    sample = (
        "D:" + "\\" + "SecretLabRoot" + "\\" + "a "
        + "D:/SecretLabRoot/b "
        + "D:" + "\\\\" + "SecretLabRoot" + "\\\\" + "c"
    )
    # Forward-slash, escaped-backslash, and trailing-slash env values must all redact all 3 forms
    for env_val in (
        "D:/SecretLabRoot",
        "D:/SecretLabRoot/",
        "D:" + "\\\\" + "SecretLabRoot",
        "D:" + "\\" + "SecretLabRoot" + "\\",
    ):
        monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", env_val)
        cleaned = ai_toolcheck.sanitize_text(sample)
        assert "SecretLabRoot" not in cleaned, f"env={env_val!r} leaked in {cleaned!r}"
        assert "<private-root>" in cleaned

    # Nested private roots must match longest-first so subpath names never leak
    nested_env = os.pathsep.join(
        ["D:" + "\\" + "Lab", "D:" + "\\" + "Lab" + "\\" + "Secret"]
    )
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", nested_env)
    nested_sample = (
        "D:" + "\\" + "Lab" + "\\" + "Secret" + "\\" + "x "
        + "D:/Lab/Secret/y "
        + "D:" + "\\\\" + "Lab" + "\\\\" + "Secret" + "\\\\" + "z "
        + "D:" + "\\" + "Lab" + "\\" + "other"
    )
    cleaned_nested = ai_toolcheck.sanitize_text(nested_sample)
    assert "Secret" not in cleaned_nested, cleaned_nested
    assert "Lab" not in cleaned_nested, cleaned_nested
    assert cleaned_nested == (
        "<private-root>" + "\\" + "x "
        + "<private-root>/y "
        + "<private-root>" + "\\\\" + "z "
        + "<private-root>" + "\\" + "other"
    )

    # sanitize_payload must propagate normalized private-root redaction to both results and suggestions
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", "D:/SecretLabRoot")
    raw_results = [
        {
            "id": "demo.fail",
            "board": "misc",
            "name": "Demo",
            "status": "FAIL",
            "detail": sample,
            "path": "D:" + "\\" + "SecretLabRoot" + "\\" + "tool.exe",
        }
    ]
    payload = ai_toolcheck.sanitize_payload(
        {
            "registry": "tools/ai-tool-registry.json",
            "results": raw_results,
            "suggestions": ai_toolcheck.build_suggestions(raw_results),
        }
    )
    for text in (
        payload["results"][0]["detail"],
        payload["results"][0]["path"],
        payload["suggestions"][0]["detail"],
    ):
        assert "SecretLabRoot" not in text, text

    # POSIX ':' pathsep must NOT split Windows drive letters (D:\... / D:/...) while still splitting real ':' lists
    monkeypatch.setattr(ai_toolcheck.os, "pathsep", ":")
    assert ai_toolcheck._split_private_roots(r"D:\SecretLabRoot") == [r"D:\SecretLabRoot"]
    assert ai_toolcheck._split_private_roots("D:/Lab:D:/Lab/Secret:/opt/secret") == [
        "D:/Lab",
        "D:/Lab/Secret",
        "/opt/secret",
    ]
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", "D:" + "\\\\" + "SecretLabRoot")
    assert "SecretLabRoot" not in ai_toolcheck.sanitize_text(sample)


def test_command_argv_blocks_python_bat_shim_with_cmd_metachars(tmp_path, monkeypatch) -> None:
    bat_shim = tmp_path / "python.bat"
    bat_shim.write_text("@echo off\r\necho shim\r\n", encoding="ascii")
    monkeypatch.setattr(ai_toolcheck.os, "name", "nt")
    if sys.platform != "win32":
        monkeypatch.setattr(ai_toolcheck.shutil, "which", lambda cmd, path=None: str(bat_shim))
    with pytest.raises(ValueError, match="cmd.exe"):
        ai_toolcheck.command_argv("python", ["ok&calc"], search_path=str(tmp_path))


def test_one_line_handles_small_and_zero_limits() -> None:
    assert ai_toolcheck.one_line("abcdef", limit=3) == "abc"
    assert ai_toolcheck.one_line("abcdef", limit=1) == "a"
    assert ai_toolcheck.one_line("abcdef", limit=0) == ""
    assert ai_toolcheck.one_line("abcdef", limit=4) == "a..."


def test_check_command_rejects_bool_zero_timeout_and_missing_command(monkeypatch) -> None:
    monkeypatch.setattr(ai_toolcheck.subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected launch"))
    for bad_timeout in (0, False, True):
        res = ai_toolcheck.check_command(
            {"command": sys.executable},
            {"type": "command", "timeout_ms": bad_timeout},
        )
        assert res["status"] == "FAIL"
        assert "timeout_ms" in res["detail"]

    for bad_cmd in (None, "", "   ", 123):
        res = ai_toolcheck.check_command({"command": bad_cmd}, {"type": "command"})
        assert res["status"] == "FAIL"
        assert "command" in res["detail"]


def test_gui_skip_preserves_metadata_render_md_flattens_newlines_and_bad_registry(tmp_path) -> None:
    gui_tool = {
        "id": "windows.demo_gui",
        "board": "windows",
        "name": "Demo GUI",
        "launch_mode": "gui",
        "ai_callable": False,
        "command": "tools/windows/demo.exe",
        "safe_probe": {"type": "command"},
    }
    res = ai_toolcheck.check_tool(gui_tool)
    assert res["status"] == "SKIPPED"
    assert res["id"] == "windows.demo_gui"
    assert res["board"] == "windows"
    assert res["name"] == "Demo GUI"
    assert res["launch_mode"] == "gui"
    assert res["ai_callable"] is False

    # Non-dict registry returns 1 cleanly
    bad_reg = tmp_path / "bad_reg.json"
    bad_reg.write_text("[]", encoding="utf-8")
    assert ai_toolcheck.main(["--registry", str(bad_reg), "--out-dir", str(tmp_path / "out_bad")]) == 1

    # Mixed registry skips non-dict tool entries and places GUI skip under real board
    mixed_reg = tmp_path / "mixed_reg.json"
    mixed_reg.write_text(json.dumps({"tools": ["invalid", None, gui_tool]}), encoding="utf-8")
    out_dir = tmp_path / "out_ok"
    assert ai_toolcheck.main(["--registry", str(mixed_reg), "--out-dir", str(out_dir)]) == 0
    report = json.loads(next(out_dir.glob("ai_toolcheck_*.json")).read_text(encoding="utf-8"))
    assert "windows" in report["boards"]
    assert "unknown" not in report["boards"]

    # render_md flattens CR/LF and escapes pipes
    md = ai_toolcheck.render_md(
        {
            "time": "2026-01-01T00:00:00+00:00",
            "registry": "tools/ai-tool-registry.json",
            "overall": "FAIL",
            "found": 0,
            "warn": 0,
            "bad": 1,
            "boards": {"misc": {"FAIL": 1}},
            "results": [
                {
                    "status": "FAIL",
                    "board": "misc",
                    "id": "misc.nl",
                    "launch_mode": "cli",
                    "ai_callable": True,
                    "detail": "line1\r\nline2|pipe",
                    "path": "a\nb|c",
                }
            ],
            "suggestions": [{"name": "Tool", "status": "FAIL", "suggestion": "fix\nnow|please"}],
        }
    )
    assert "line1 line2\\|pipe" in md
    assert "a b\\|c" in md
    assert "fix now\\|please" in md

