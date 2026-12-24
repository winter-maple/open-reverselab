import shutil
import subprocess
from pathlib import Path

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]


def load_module():
    return load_script_module("scripts/misc/first_run_check.py", "first_run_check_test")


def test_first_run_check_finds_reverse_lab_tools():
    module = load_module()
    checks = module.collect_checks(module.ROOT)
    failures = [check for check in checks if check.level == "FAIL"]
    assert not failures
    assert any(check.name == "MCP reverse_lab_tools" and check.level == "PASS" for check in checks)


def test_first_run_report_payload_has_recommendations_and_next_steps(tmp_path):
    module = load_module()
    checks = [
        module.Check("PASS", "Python", "3.x"),
        module.Check("WARN", "uv", "not found", "Install uv."),
    ]
    report_path = tmp_path / "first-run-report.json"
    payload = module.build_payload(checks, report_path)
    written = module.write_report(payload, report_path)

    assert payload["overall"] == "PASS"
    assert payload["summary"]["warn"] == 1
    assert payload["recommendations"][0]["name"] == "uv"
    assert "Codex APP" in payload["next_steps"][0]
    assert any("demo_walkthrough.py" in step for step in payload["next_steps"])
    assert written.is_file()


def test_print_human_displays_next_steps_including_demo_walkthrough(capsys):
    module = load_module()
    checks = [
        module.Check("PASS", "Python", "3.12"),
        module.Check("WARN", "uv", "not found", "Install uv."),
    ]
    module.print_human(checks)
    out = capsys.readouterr().out
    assert "Next steps:" in out
    assert "demo_walkthrough.py" in out

    # Failures must instruct fixing FAIL items rather than jumping to next_steps
    module.print_human([module.Check("FAIL", "Python", "missing", "Install Python.")])
    fail_out = capsys.readouterr().out
    assert "Result: FAIL" in fail_out
    assert "Next steps:" not in fail_out


def test_onboarding_scripts_guard_exit_codes_and_recommend_demo():
    ps1 = (ROOT / "scripts" / "misc" / "start_here.ps1").read_text(encoding="utf-8")
    assert "$global:LASTEXITCODE = 0" in ps1
    assert "exit $exitCode" in ps1
    assert "-AllowFailure" in ps1
    assert "demo_walkthrough.py" in ps1

    sh_text = (ROOT / "START_HERE.sh").read_text(encoding="utf-8")
    assert "MCP_SMOKE_FAILED=1" in sh_text
    assert "demo_walkthrough.py" in sh_text
    sh_bin = shutil.which("sh")
    if sh_bin:
        proc = subprocess.run([sh_bin, "-n", str(ROOT / "START_HERE.sh")], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def test_env_snapshot_has_no_recursive_glob_and_probes_new_engines(tmp_path, monkeypatch):
    mod = load_script_module("scripts/misc/env_snapshot.py", "env_snapshot_p1_test")
    for _label, patterns, _flags in mod.RE_TOOLS:
        for pat in patterns:
            assert "**" not in pat, f"recursive glob must not appear in RE_TOOLS: {pat}"

    assert mod._bounded_glob(tmp_path, "a/**/b.exe") == []
    assert mod._resolve_local_tool(("a/**/b.exe",)) is None

    # Verify IDA detection honors REVERSELAB_IDA_EXE and IDA_HOME without launching IDA
    fake_ida = tmp_path / "idat64.exe"
    fake_ida.write_text("", encoding="utf-8")
    monkeypatch.setenv("REVERSELAB_IDA_EXE", str(fake_ida))
    assert "env:REVERSELAB_IDA_EXE" in mod._probe_ida()
    assert "可用" in mod._probe_ida()

    monkeypatch.delenv("REVERSELAB_IDA_EXE", raising=False)
    monkeypatch.setenv("IDA_HOME", str(tmp_path))
    if mod.os.name != "nt":
        (tmp_path / "idat64").write_text("", encoding="utf-8")
    assert "env:IDA_HOME" in mod._probe_ida()

    engine_names = {item[0] for item in mod.FORMAT_ENGINES}
    assert {"ilspycmd", "tshark", "wasm-objdump"} <= engine_names


def test_env_snapshot_timeout_and_sqlmap_non_interactive(tmp_path, monkeypatch):
    mod = load_script_module("scripts/misc/env_snapshot.py", "env_snapshot_timeout_test")
    sqlmap_spec = next(item for item in mod.RE_TOOLS if item[0] == "sqlmap")
    assert "--non-interactive" in sqlmap_spec[2]
    assert mod.DEFAULT_PROBE_TIMEOUT >= (8.0 if mod.os.name == "nt" else 4.0)

    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/fake/slow")

    def _raise_timeout(*_args, **_kwargs):
        raise mod.subprocess.TimeoutExpired(cmd=["slow"], timeout=mod.DEFAULT_PROBE_TIMEOUT)

    monkeypatch.setattr(mod.subprocess, "run", _raise_timeout)
    assert mod._run_short(["slow"]) == "探测超时"
    assert mod._run_short([]) == "未安装"

    future_env = tmp_path / "env.md"
    future_env.write_text(
        "---\nprotocol_version: 1\nprobe_time: 2099-01-01T00:00:00Z\n---\n",
        encoding="utf-8",
    )
    assert mod.is_fresh(future_env) is False


def test_first_run_check_handles_malformed_mcp_json_shapes(tmp_path, monkeypatch):
    mod = load_module()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    for rel in mod.REQUIRED_ROOT_FILES:
        (tmp_path / rel).write_text("{}", encoding="utf-8")
    for rel in mod.REQUIRED_DIRS:
        (tmp_path / rel).mkdir(parents=True, exist_ok=True)

    mcp_path = tmp_path / ".mcp.json"

    # Non-object root JSON
    mcp_path.write_text("[]", encoding="utf-8")
    checks = mod.collect_checks(tmp_path)
    assert any(c.name == ".mcp.json parse" and c.level == "FAIL" for c in checks)

    # Non-object mcpServers
    mcp_path.write_text('{"mcpServers": []}', encoding="utf-8")
    checks = mod.collect_checks(tmp_path)
    assert any(c.name == "MCP reverse_lab_tools" and c.level == "FAIL" for c in checks)

    # Bool command and non-list args
    mcp_path.write_text(
        '{"mcpServers": {"reverse_lab_tools": {"command": true, "args": "not-a-list"}}}',
        encoding="utf-8",
    )
    checks = mod.collect_checks(tmp_path)
    assert any(c.name == "MCP command" and c.level == "FAIL" for c in checks)
    assert any(c.name == "MCP args" and c.level == "FAIL" for c in checks)

