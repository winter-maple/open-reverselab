"""Regression tests for P0 core & MCP security / error-projection fixes (C1, C2, C4)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

from reverselab_core import shell_safety  # noqa: E402
from reverselab_mcp import error_projection, errors, registry, runner  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import toolbox, web_ctf  # noqa: E402

ai_toolcheck = load_script_module("scripts/misc/ai_toolcheck.py", "ai_toolcheck_p0_sec")


# ── C2: BatBadBut quote escape + runner cmd.exe / bare-command batch guards ──


def test_shell_safety_includes_double_quote_in_cmd_metachars() -> None:
    assert '"' in shell_safety.CMD_METACHARS
    rejection = shell_safety.reject_cmd_metachars(["--safe", 'payload" & calc'])
    assert rejection is not None
    assert "'\"'" in rejection or '"\'"' in rejection or '"' in rejection
    assert shell_safety.reject_cmd_metachars(['only"quote']) is not None
    assert shell_safety.reject_cmd_metachars(["--batch", "-u", "http://example.test/a.php?id=1"]) is None


def test_runner_blocks_bat_quote_escape_cmd_wrapper_and_which_resolved_batch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)

    def fail_popen(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.Popen must not be reached for unsafe Windows batch/cmd args")

    monkeypatch.setattr(runner.subprocess, "Popen", fail_popen)

    # 1. Direct .bat / .cmd with BatBadBut double-quote escape
    for bad_cmd in (
        ["C:/tools/analyzeHeadless.bat", 'arg"breakout'],
        ["C:/tools/wrapper.CMD", '--opt="value"'],
    ):
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.run(bad_cmd)
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.spawn(bad_cmd)

    # 2. Explicit cmd / cmd.exe /c wrappers (both candidate and trailing args)
    for bad_cmd in (
        ["cmd.exe", "/c", "C:\\tools\\bin\\sqlmap.bat", "--batch", 'a"b'],
        ["C:\\Windows\\System32\\cmd.exe", "/C", "calc.exe & whoami"],
        ["cmd", "/d", "/s", "/c", "C:\\tools\\bin\\sqlmap.bat", "x|whoami"],
        ["cmd.exe", '/c"calc&whoami"'],
        ["cmd.exe", "/k", "echo hi&calc"],
    ):
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.run(bad_cmd)
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.spawn(bad_cmd)

    # 3. Bare command name resolved via shutil.which to a .bat/.cmd on PATH or cwd
    fake_bat = tmp_path / "mytool.bat"
    fake_bat.write_text("@echo off\r\necho ok\r\n", encoding="utf-8")
    monkeypatch.setattr(
        shell_safety.shutil,
        "which",
        lambda exe, path=None: str(fake_bat) if exe == "mytool" else None,
    )
    with pytest.raises(ToolError, match="cmd.exe metacharacter"):
        runner.run(["mytool", 'foo"bar'], env={"PATH": str(tmp_path)})
    with pytest.raises(ToolError, match="cmd.exe metacharacter"):
        runner.spawn(["mytool", "foo&calc"], cwd=tmp_path)


def test_shell_safety_blocks_batch_args0_trailing_dot_quoted_and_cmd_slash_r(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)
    monkeypatch.setattr(
        runner.subprocess,
        "Popen",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Popen must not run on bypassed batch/cmd args")),
    )

    assert shell_safety.is_windows_batch(r"C:\tmp\tool.bat.") is True
    assert shell_safety.is_windows_batch(r'"C:\tmp\tool.bat"') is True
    assert shell_safety.is_windows_batch(r' "C:\tmp\tool.cmd. " ') is True

    for bad_cmd in (
        [r"C:\tmp\a&calc.bat", "safe_arg"],
        [r"C:\tmp\tool.bat.", "a&calc"],
        [r'"C:\tmp\tool.bat"', "a&calc"],
        ["cmd.exe", "/r", "echo", "a&calc", "/c", "safe"],
        ["cmd.exe", "/d", "/r", "echo", "a&calc", "/c", "safe"],
        ["cmd.exe", "/recho&calc", "/c", "safe"],
        ["cmd.exe", "echo", "a&calc", "/c", "safe"],
        ["cmd.exe", "/t:0a&calc", "/c", "safe"],
    ):
        assert shell_safety.windows_cmd_unsafe_reason(bad_cmd) is not None, f"expected rejection: {bad_cmd}"
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.run(bad_cmd)
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.spawn(bad_cmd)

    # runner.run and runner.spawn pass effective cwd (REVERSE_ROOT by default) to search_path
    seen_paths: list[str | None] = []

    def spy_which(exe: str, path: str | None = None) -> str | None:
        seen_paths.append(path)
        if exe == "reltool" and path and str(tmp_path) in path:
            return str(tmp_path / "reltool.bat")
        return None

    monkeypatch.setattr(runner, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(shell_safety.shutil, "which", spy_which)
    with pytest.raises(ToolError, match="cmd.exe metacharacter"):
        runner.run(["reltool", "x&calc"])
    assert seen_paths and seen_paths[-1] is not None and str(tmp_path) in seen_paths[-1]

    seen_paths.clear()
    with pytest.raises(ToolError, match="cmd.exe metacharacter"):
        runner.spawn(["reltool", "x&calc"])
    assert seen_paths and seen_paths[-1] is not None and str(tmp_path) in seen_paths[-1]


def test_runner_allows_safe_non_batch_and_clean_cmd_invocations(monkeypatch: pytest.MonkeyPatch) -> None:
    # Real Python subprocess with quotes/ampersands in -c must still work on all platforms.
    code, stdout, stderr = runner.run([sys.executable, "-c", 'print("ok & safe")'], timeout=15)
    assert code == 0
    assert stdout == "ok & safe"
    assert stderr == ""

    # Clean cmd.exe /c batch wrapper passes the safety check cleanly.
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)
    assert (
        shell_safety.windows_cmd_unsafe_reason(
            ["cmd.exe", "/c", "C:\\tools\\bin\\sqlmap.bat", "--batch", "-u", "http://example.test/"]
        )
        is None
    )


def test_web_ctf_blocks_quote_escape_and_unsafe_wrapper_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_tool_command(_tool: str) -> tuple[list[str], dict[str, Any]]:
        return ["cmd.exe", "/c", "C:\\tools\\bin\\sqlmap.bat"], {"via_cmd": True}

    monkeypatch.setattr(web_ctf, "_tool_command", fake_tool_command)
    monkeypatch.setattr(
        web_ctf,
        "_runner_run",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not invoke runner on rejected args")),
    )

    # Escaped quote survives _split_args as a literal `"` in argv -> must be rejected on cmd fallback.
    res_quote = web_ctf.run_ctf_tool("sqlmap", r'--batch --header="X-Test: a\"b"')
    assert "error" in res_quote
    assert "cmd.exe" in res_quote["error"]

    # Unsafe wrapper candidate after /c must also be rejected.
    monkeypatch.setattr(
        web_ctf,
        "_tool_command",
        lambda _tool: (["cmd.exe", "/c", "C:\\tools\\bin\\bad&calc.bat"], {"via_cmd": True}),
    )
    res_cand = web_ctf.run_ctf_tool("sqlmap", "--batch")
    assert "error" in res_cand
    assert "cmd.exe" in res_cand["error"]


# ── C2: ai_toolcheck.py Windows .bat/.cmd metacharacter guard ──


def test_ai_toolcheck_blocks_bat_metachars_on_windows_without_spawning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ai_toolcheck, "_is_windows", lambda: True)
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)
    monkeypatch.setattr(
        ai_toolcheck.subprocess,
        "Popen",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Popen must not run on unsafe .bat args")),
    )

    for bad_args in (["--version", "a&calc"], ['--opt=foo"bar'], ["x|whoami"]):
        with pytest.raises(ValueError, match="cmd.exe metacharacter"):
            ai_toolcheck.command_argv("tools\\bin\\sample.bat", bad_args)

    # Via check_command / main, unsafe batch probe fails individually without crashing other tools.
    registry_file = tmp_path / "registry.json"
    ok_file = tmp_path / "probe.txt"
    ok_file.write_text("ok", encoding="utf-8")
    registry_file.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "id": "bad.bat_quote",
                        "board": "misc",
                        "command": "tools\\bin\\sample.bat",
                        "args": ['--flag=a"b'],
                        "safe_probe": {"type": "command", "timeout_ms": 5000},
                    },
                    {
                        "id": "bad.cmd_wrapper",
                        "board": "misc",
                        "command": "cmd.exe",
                        "args": ["/c", "echo hi & calc"],
                        "safe_probe": {"type": "command", "timeout_ms": 5000},
                    },
                    {
                        "id": "ok.file",
                        "board": "misc",
                        "command": str(ok_file),
                        "safe_probe": {"type": "file"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    rc = ai_toolcheck.main(["--registry", str(registry_file), "--out-dir", str(tmp_path)])
    assert rc == 1
    report = json.loads(next(tmp_path.glob("ai_toolcheck_*.json")).read_text(encoding="utf-8"))
    by_id = {row["id"]: row for row in report["results"]}
    assert by_id["bad.bat_quote"]["status"] == "FAIL"
    assert "cmd.exe metacharacter" in by_id["bad.bat_quote"]["detail"]
    assert by_id["bad.cmd_wrapper"]["status"] == "FAIL"
    assert "cmd.exe metacharacter" in by_id["bad.cmd_wrapper"]["detail"]
    assert by_id["ok.file"]["status"] == "FOUND"


# ── C2: toolbox_launch flag hardening ──


def test_toolbox_cutter_blocks_combined_and_compact_short_flags_allows_safe_flags() -> None:
    cutter_spec = toolbox._spec("cutter")
    for bad_args in (
        ["-Ai"],
        ["-vAi"],
        ["-A2i"],
        ["-c!calc"],
        ["-C!whoami"],
        ["-i/tmp/evil.rz"],
        ["-i=evil.py"],
        ["-easm.bits=64"],
        ["-s0x1000"],
        ["--script=evil.py"],
        ["--python", "evil.py"],
        ["--eval", "print(1)"],
        ["--command", "!calc"],
    ):
        with pytest.raises(ToolError, match="forbidden extra_args"):
            toolbox._validate_launch_extra_args(cutter_spec, bad_args)

    for ok_args in (
        ["-A", "2"],
        ["-A2"],
        ["-v"],
        ["-h"],
        ["--version"],
        ["--help"],
        ["-B", "0x400000"],
        ["-F", "pe"],
    ):
        toolbox._validate_launch_extra_args(cutter_spec, ok_args)


def test_toolbox_procmon_blocks_saveas1_saveas2_and_terminate_variants() -> None:
    for tool_id in ("procmon", "procmon64", "procmon64a"):
        spec = toolbox._spec(tool_id)
        for bad_flag in (
            "/saveas1",
            "/SaveAs1:out.csv",
            "-saveas1=out.csv",
            "/saveas2",
            "-SaveAs2",
            "/SaveAs2=out.xml",
            "/terminate",
            "-Terminate",
            "--terminate",
        ):
            with pytest.raises(ToolError, match="forbidden extra_args"):
                toolbox._validate_launch_extra_args(spec, [bad_flag])

        # Legitimate read-only / UI flags still pass.
        toolbox._validate_launch_extra_args(spec, ["/AcceptEula", "/Quiet", "/Minimized", "/NoConnect"])


def test_toolbox_ghidra_gui_and_x64dbg_block_dangerous_flags_allow_safe_flags() -> None:
    ghidra_spec = toolbox._spec("ghidra_gui")
    for bad_args in (
        ["-javaagent:evil.jar"],
        ["-agentlib:jdwp=transport=dt_socket"],
        ["-agentpath:/tmp/evil.so"],
        ["-XX:OnError=calc.exe"],
        ["-XX:OnOutOfMemoryError=calc.exe"],
        ["-Xbootclasspath/a:evil.jar"],
        ["-cp", "evil.jar"],
        ["-classpath", "evil.jar"],
        ["--class-path=evil.jar"],
        ["-jar", "evil.jar"],
        ["-vmargs", "-Xmx2g"],
        ["-postScript", "Evil.java"],
        ["-preScript", "Evil.java"],
        ["-scriptPath", "/tmp"],
        ["-import", "sample.exe"],
        ["@evil.args"],
    ):
        with pytest.raises(ToolError, match="forbidden extra_args"):
            toolbox._validate_launch_extra_args(ghidra_spec, bad_args)

    # Quote breakout on ghidraRun.bat is also rejected via cmd metacharacter guard.
    if os.name == "nt":
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            toolbox._validate_launch_extra_args(ghidra_spec, ['foo"bar'])

    toolbox._validate_launch_extra_args(ghidra_spec, ["--help"])

    for tool_id in ("x64dbg", "x32dbg", "x96dbg", "x64dbg_unsigned", "x32dbg_unsigned"):
        spec = toolbox._spec(tool_id)
        for bad_args in (
            ["-s", "evil.txt"],
            ["-sscript.txt"],
            ["/s:evil.txt"],
            ["--script=evil.txt"],
            ["-c", "init"],
            ["-c!calc"],
            ["/c", "init"],
            ["--cmd=init"],
            ["--command", "init"],
            ["-a", "1234"],
            ["-a1234"],
            ["/a", "1234"],
            ["--attach=1234"],
            ["-p1234"],
            ["--pid=1234"],
            ["-e123"],
            ["--plugin=evil.dp64"],
            ["-ini=evil.ini"],
            ["--run"],
        ):
            with pytest.raises(ToolError, match="forbidden extra_args"):
                toolbox._validate_launch_extra_args(spec, bad_args)

        toolbox._validate_launch_extra_args(spec, ["--help", "-v", "-t", "Session"])


def test_toolbox_blocks_positional_path_arguments_and_unknown_flags_for_all_launchables() -> None:
    for tool_id, bad_args in (
        ("x64dbg", [r"C:\Windows\System32\calc.exe"]),
        ("x64dbg", ["-t", r"C:\Windows\System32\calc.exe"]),
        ("x64dbg", ["--", r"C:\Windows\System32\calc.exe"]),
        ("cutter", [r"C:\Windows\System32\ntdll.dll"]),
        ("cutter", ["-p", r"C:\outside\project.rzdb"]),
        ("cutter", ["-A2x"]),
        ("ghidra_gui", [r"C:\outside\project.gpr"]),
        ("pe_bear", [r"C:\Windows\System32\ntdll.dll"]),
        ("die_gui", [r"C:\Windows\System32\ntdll.dll"]),
        ("diel", [r"C:\Windows\System32\ntdll.dll"]),
        ("procmon64", ["/AcceptEula", r"C:\outside\capture.pml"]),
    ):
        spec = toolbox._spec(tool_id)
        with pytest.raises(ToolError, match="forbidden extra_args"):
            toolbox._validate_launch_extra_args(spec, bad_args)

    # Safe non-path UI flags continue to pass on all GUI tools.
    for tool_id in ("pe_bear", "die_gui", "diel"):
        toolbox._validate_launch_extra_args(toolbox._spec(tool_id), ["--help"])


# ── C4: enrich_error_dict canonical kind mapping & remedy override ──


@pytest.mark.parametrize(
    ("kind", "expected_category"),
    [
        ("missing_engine", "missing_dependency"),
        ("invalid_argument", "invalid_input"),
        ("not_found", "invalid_input"),
        ("out_of_bounds", "out_of_bounds"),
        ("unsupported", "unsupported_target"),
        ("unsupported_format", "unsupported_target"),
        ("timeout", "execution_failure"),
        ("partial", "execution_failure"),
        ("execution_failed", "execution_failure"),
        ("tool_failed", "execution_failure"),
        ("unavailable", "unavailable"),
        ("conflict", "conflict"),
        ("internal", "internal_error"),
    ],
)
def test_enrich_error_dict_maps_all_envelope_kinds_and_overwrites_remediation(
    kind: str,
    expected_category: str,
) -> None:
    payload = {
        "schema": "reverselab.envelope.v1",
        "ok": False,
        "operation": "demo_op",
        "error": {
            "kind": kind,
            "message": "opaque backend message without regex keywords",
            "remedy": "Run explicit custom fix step.",
            "retryable": False,
        },
    }
    enriched = errors.enrich_error_dict(payload)
    detail = enriched["error_detail"]
    assert detail["category"] == expected_category
    assert detail["category"] in error_projection.CATEGORIES
    # Non-empty remedy must overwrite the default category remediation (not no-op setdefault).
    assert detail["remediation"] == "Run explicit custom fix step."

    # Empty remedy must use the mapped category's remediation (not internal_error's remediation).
    payload_no_remedy = {
        **payload,
        "error": {
            "kind": kind,
            "message": "opaque backend message without regex keywords",
            "remedy": "",
            "retryable": False,
        },
    }
    enriched_default = errors.enrich_error_dict(payload_no_remedy)
    assert enriched_default["error_detail"]["category"] == expected_category
    assert enriched_default["error_detail"]["remediation"] == error_projection.REMEDIATION_BY_CATEGORY[expected_category]


def test_enrich_error_dict_never_downgrades_out_of_bounds_message() -> None:
    payload = {
        "schema": "reverselab.envelope.v1",
        "ok": False,
        "error": {
            "kind": "invalid_argument",
            "message": "path is outside allowed roots: /etc/passwd",
            "remedy": "",
        },
    }
    enriched = registry._safe_call(lambda: payload)
    assert enriched["error_detail"]["category"] == "out_of_bounds"
