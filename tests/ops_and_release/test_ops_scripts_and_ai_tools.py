"""Regression tests for diagnostic, archive, healthcheck, and AI helper scripts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pytest

from conftest import ROOT, load_script_module


def test_prepush_check_json_has_no_text_noise_and_strict_fails_without_uv(monkeypatch, capsys):
    prepush = load_script_module("scripts/misc/prepush_check.py", "prepush_p2_test")
    monkeypatch.setattr(prepush, "build_checks", lambda skip_site: [("demo-ok", [sys.executable, "-c", "pass"], ROOT, 10)])
    monkeypatch.setattr(prepush, "_run", lambda name, cmd, cwd, timeout: {"name": name, "cmd": " ".join(cmd), "code": 0, "seconds": 0.1, "output": ""})
    monkeypatch.setattr(prepush.shutil, "which", lambda exe: None if exe == "uv" else sys.executable)
    monkeypatch.setattr(sys, "argv", ["prepush_check.py", "--skip-site", "--strict", "--json"])

    rc = prepush.main()
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.out)
    assert data["failures"] == 1
    assert any(r["name"] == "uv" and r["code"] == 127 for r in data["results"])
    assert "[ OK ]" not in captured.out
    assert "[SKIP]" not in captured.out


def test_switch_mcp_profile_warns_on_mcp_json_shadow_and_clears(tmp_path, monkeypatch, capsys):
    mod = load_script_module("scripts/misc/switch_mcp_profile.py", "switch_mcp_p2_test")
    mcp_json = tmp_path / ".mcp.json"
    local_file = tmp_path / ".reverselab-local" / "mcp-profile"
    mcp_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "reverse_lab_tools": {
                        "command": "uv",
                        "env": {"REVERSELAB_MCP_PROFILE": "core"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "MCP_JSON", mcp_json)
    monkeypatch.setattr(mod, "LOCAL_PROFILE_FILE", local_file)

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe"])
    assert mod.main() == 0
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert out["shadowed_by_mcp_json"] == "core"
    assert "shadows" in out["warning"]
    assert "REVERSELAB_MCP_PROFILE" in captured.err

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe", "--clear-mcp-json-env"])
    assert mod.main() == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["cleared_mcp_json_env"] is True
    assert "shadowed_by_mcp_json" not in out2
    refreshed = json.loads(mcp_json.read_text(encoding="utf-8"))
    assert "REVERSELAB_MCP_PROFILE" not in refreshed["mcpServers"]["reverse_lab_tools"].get("env", {})


def test_env_snapshot_redacts_at_password_schemeless_proxy_and_all_proxy():
    env_snap = load_script_module("scripts/misc/env_snapshot.py", "env_snapshot_p2_test")
    with_at = env_snap.redact_env_value("https_proxy", "http://user:p@ss@word@proxy.internal:8080")
    assert "p@ss@word" not in with_at
    assert "http://***:***@proxy.internal:8080" in with_at

    schemeless = env_snap.redact_env_value("ALL_PROXY", "alice:s3cr3t@10.0.0.2:1080")
    assert "s3cr3t" not in schemeless
    assert "***:***@10.0.0.2:1080" in schemeless

    for key in ("ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        assert key in env_snap.SAFE_ENV_KEYS
    assert all(label != "adb" for label, _, _ in env_snap.RE_TOOLS)

    # Passwords containing '#', '?', or '/' before '@' must still be fully redacted
    for raw_url, secret_fragment in (
        ("http://user:sec#ret@proxy.internal:8080", "sec#ret"),
        ("http://user:a?b=c@proxy.internal:8080/path?x=1", "a?b=c"),
        ("http://user:p/w@proxy.internal:8080", "p/w"),
        ("http://user:p#ss@[::1]:8080", "p#ss"),
        ("http://user:123/secretpass@proxy.corp:8080", "secretpass"),
        ("http://CORP/alice:SuperSecret!@proxy.corp:8080", "SuperSecret!"),
        ("http://tok/part2@proxy.corp:8080", "part2"),
        ("http://user:p@ss/word@proxy.corp:8080/foo", "ss/word"),
    ):
        redacted = env_snap.redact_env_value("HTTP_PROXY", raw_url)
        assert secret_fragment not in redacted, redacted
        assert "***:***@" in redacted, redacted
    assert (
        env_snap.redact_env_value("HTTP_PROXY", "http://user:p@ss/word@proxy.corp:8080/foo")
        == "已设置 (http://***:***@proxy.corp:8080/foo)"
    )

    # Credential-less proxy URL stays intact
    clean_proxy = env_snap.redact_env_value("HTTP_PROXY", "http://proxy.corp:8080")
    assert clean_proxy == "已设置 (http://proxy.corp:8080)"


def test_ai_tool_guards_bat_command_path_and_extensionless_cmd(monkeypatch, tmp_path):
    import reverselab_core.shell_safety as shell_safety

    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_cmd_guard_test")
    monkeypatch.setattr(ai_tool, "_is_windows", lambda: True)
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)

    with pytest.raises(SystemExit, match="cmd.exe"):
        ai_tool._argv_for_executable(Path(r"C:\bad&dir\tool.bat"), ["--version"])

    fake_bat = str(tmp_path / "runner.cmd")
    monkeypatch.setattr(ai_tool, "_windows_cmd_unsafe_reason", lambda argv: ("batch", "bad char") if "&" in " ".join(argv) else None)
    with pytest.raises(SystemExit, match="cmd.exe"):
        ai_tool._argv_for_executable(Path(fake_bat).with_suffix(""), ["ok&calc"])


def test_ai_tool_passes_custom_search_path_and_binds_python_registry_scripts(monkeypatch, tmp_path):
    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_p1_13_test")

    # 1) Registry stays at 38 tools and all 4 python script entries declare valid in-repo script bindings
    registry = json.loads((ROOT / "tools" / "ai-tool-registry.json").read_text(encoding="utf-8"))
    assert len(registry["tools"]) == 38
    expected_scripts = {
        "misc.proxy_pool": "tools/proxy_pool/proxy_pool.py",
        "misc.proxy_pipeline": "tools/proxy-pipeline/pipeline.py",
        "misc.proxy_test": "tools/proxy_pool/test_proxy.py",
        "misc.mitmproxy_capture": "tools/mitmproxy_capture/mitmproxy_capture.py",
    }
    for tid, rel_script in expected_scripts.items():
        entry = next(t for t in registry["tools"] if t["id"] == tid)
        assert entry["script"] == rel_script
        argv = ai_tool.cmd_for(entry, ["--help"])
        assert Path(argv[1]).resolve() == (ROOT / rel_script).resolve()
        assert argv[2:] == ["--help"]
        # Attempting to inject '-c' lands AFTER the bound script path, never as a Python interpreter flag
        argv_inj = ai_tool.cmd_for(entry, ["-c", "import os"])
        assert Path(argv_inj[1]).resolve() == (ROOT / rel_script).resolve()
        assert argv_inj[2:] == ["-c", "import os"]

    # Script escaping ROOT must fail closed
    with pytest.raises(SystemExit, match="outside repository root"):
        ai_tool.cmd_for({"command": "python", "script": "../escape.py"}, [])

    # 2) run_tool() passes custom env["PATH"] (including tools/bin) into _windows_cmd_unsafe_reason(search_path=...)
    seen_search_paths: list[str | None] = []
    monkeypatch.setattr(ai_tool, "_is_windows", lambda: True)

    def _spy_unsafe(argv, *, search_path=None):
        seen_search_paths.append(search_path)
        return ("batch", "blocked via custom PATH")

    monkeypatch.setattr(ai_tool, "_windows_cmd_unsafe_reason", _spy_unsafe)
    monkeypatch.setattr(
        ai_tool,
        "tool_by_id",
        lambda tid: {"id": tid, "board": "misc", "launch_mode": "cli", "ai_callable": True, "command": "customwrap"},
    )
    with pytest.raises(SystemExit, match="blocked via custom PATH"):
        ai_tool.run_tool(
            argparse.Namespace(
                tool_id="misc.customwrap",
                tool_args=["--", "arg&calc"],
                timeout=5,
                allow_gui=False,
                force=False,
                record_finding="",
            )
        )
    assert seen_search_paths and str(ROOT / "tools" / "bin") in (seen_search_paths[0] or "")


def test_ai_tool_blocks_python_bat_shim_cmd_metachars(monkeypatch, tmp_path):
    import reverselab_core.shell_safety as shell_safety

    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_python_bat_test")
    bat_shim = tmp_path / "python.bat"
    bat_shim.write_text("@echo off\r\necho shim\r\n", encoding="ascii")
    cmd_shim = tmp_path / "python3.cmd"
    cmd_shim.write_text("@echo off\r\necho shim\r\n", encoding="ascii")

    # 1) Cross-platform check simulating Windows nt + python.BAT shim resolution
    monkeypatch.setattr(ai_tool, "_is_windows", lambda: True)
    monkeypatch.setattr(shell_safety, "_is_windows", lambda: True)
    orig_which = ai_tool.shutil.which
    if sys.platform != "win32":
        monkeypatch.setattr(
            ai_tool.shutil,
            "which",
            lambda cmd, path=None: str(cmd_shim if cmd == "python3" else bat_shim),
        )
    else:
        assert orig_which("python", path=str(tmp_path)) is not None

    with pytest.raises(SystemExit, match="cmd.exe"):
        ai_tool._argv_for_executable(Path("python"), ["ok&calc"], search_path=str(tmp_path))

    with pytest.raises(SystemExit, match="cmd.exe"):
        ai_tool._argv_for_executable(Path("python3"), ["ok|calc"], search_path=str(tmp_path))

    with pytest.raises(SystemExit, match="cmd.exe"):
        ai_tool.cmd_for(
            {"command": "python", "script": "tools/proxy_pool/proxy_pool.py"},
            ["ok&calc"],
            search_path=str(tmp_path),
        )

    # Safe args through a clean python.bat path are still allowed
    safe_dir = tmp_path / "clean_bin"
    safe_dir.mkdir()
    safe_bat = safe_dir / "python.bat"
    safe_bat.write_text("@echo off\r\n", encoding="ascii")
    if not any(ch in str(safe_bat) for ch in ai_tool._CMD_METACHARS):
        if sys.platform != "win32":
            monkeypatch.setattr(ai_tool.shutil, "which", lambda cmd, path=None: str(safe_bat))
        argv_ok = ai_tool._argv_for_executable(Path("python"), ["--version"], search_path=str(safe_dir))
        assert Path(argv_ok[0]).resolve() == safe_bat.resolve()
        assert argv_ok[1:] == ["--version"]


def test_lab_healthcheck_prunes_dirs_and_compiles_without_pyc(tmp_path):
    hc = load_script_module("scripts/misc/lab_healthcheck.py", "lab_healthcheck_p2_test")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "samples" / "bad").mkdir(parents=True)
    (tmp_path / "tools" / "windows" / "thirdparty").mkdir(parents=True)
    (tmp_path / "tools" / "proxy_pool").mkdir(parents=True)

    good = tmp_path / "scripts" / "ok.py"
    good.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "samples" / "bad" / "py2.py").write_text("print 1\n", encoding="utf-8")
    (tmp_path / "tools" / "windows" / "thirdparty" / "py2.py").write_text("print 2\n", encoding="utf-8")
    (tmp_path / "tools" / "proxy_pool" / "ok2.py").write_text("y = 2\n", encoding="utf-8")

    found = {p.relative_to(tmp_path).as_posix() for p in hc.iter_python_files(tmp_path)}
    assert "scripts/ok.py" in found
    assert "tools/proxy_pool/ok2.py" in found
    assert "samples/bad/py2.py" not in found
    assert "tools/windows/thirdparty/py2.py" not in found

    hc.compile_python_file(good)
    assert not (tmp_path / "scripts" / "__pycache__").exists()


def test_ai_tools_context_and_finding_resilience_and_redaction(tmp_path, monkeypatch, capsys):
    ai_finding = load_script_module("scripts/misc/ai_finding.py", "ai_finding_p2_test")
    ai_context = load_script_module("scripts/misc/ai_context.py", "ai_context_p2_test")
    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_p2_test")

    kb_dir = tmp_path / "ai-findings"
    findings_file = kb_dir / "findings.jsonl"
    index_md = kb_dir / "README.md"
    kb_dir.mkdir(parents=True)

    monkeypatch.setattr(ai_finding, "KB_DIR", kb_dir)
    monkeypatch.setattr(ai_finding, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_finding, "INDEX_MD", index_md)
    monkeypatch.setattr(ai_context, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_tool, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_tool, "ai_finding", ai_finding)

    # Corrupt line + active + superseded findings
    findings_file.write_text(
        "{corrupt-json\n"
        + json.dumps(
            {
                "id": "old-1",
                "status": "superseded",
                "board": "pe-reverse",
                "title": "Old PE packing note",
                "trigger": "pe 脱壳",
                "reuse": "old step",
                "evidence": "old",
                "keywords": ["pe", "脱壳"],
                "tools": ["windows.diec"],
            },
            ensure_ascii=False,
        )
        + "\n"
        + json.dumps(
            {
                "id": "new-1",
                "board": "pe-reverse",
                "title": "PE 脱壳与 Go 符号恢复",
                "trigger": "pe 脱壳 go",
                "reuse": "use diec then static_headless_analyze",
                "evidence": "clean dump",
                "keywords": ["pe", "脱壳", "go"],
                "tools": ["windows.diec"],
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    assert {"pe", "go", "js", "脱壳"} <= set(ai_context.extract_query_terms("pe go js 脱壳"))
    assert len(ai_context.load_findings()) == 2
    ctx = ai_context.build_context("pe 脱壳 go")
    assert any(f["title"] == "PE 脱壳与 Go 符号恢复" for f in ctx["related_findings"])

    # promote filters superseded by default
    rc = ai_finding.main(["promote", "pe"])
    assert rc == 0
    draft = json.loads(capsys.readouterr().out)
    assert draft["derived_from_findings"] == ["new-1"]

    # redaction helper strips API keys, Bearer tokens, proxy creds, and user paths
    secret_key = "sk-" + ("z" * 24)
    sample_home = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"
    redacted = ai_finding.redact_text(
        f"Authorization: Bearer abcdef1234567890 key={secret_key} http://u:p@10.0.0.1 {sample_home}"
    )
    assert "abcdef1234567890" not in redacted
    assert secret_key not in redacted
    assert "u:p@" not in redacted
    assert "alice" not in redacted



def test_registry_playbook_and_claude_assets_consistency():
    registry = json.loads((ROOT / "tools" / "ai-tool-registry.json").read_text(encoding="utf-8"))
    cutter = next(t for t in registry["tools"] if t["id"] == "windows.cutter")
    assert cutter["command"] == "tools/windows/Cutter/**/cutter.exe"
    assert cutter["safe_probe"]["path"] == "tools/windows/Cutter/**/cutter.exe"

    playbook_raw = (ROOT / "tools" / "ai-tool-playbook.json").read_text(encoding="utf-8")
    assert "TOOL-PAYLOAD-MAP.md" not in playbook_raw
    assert "signature_surface_probe.py" not in playbook_raw

    for rel in (".claude/commands/ctf-24h.md", ".claude/commands/ctf-24h-fleet.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "MultiEdit" not in text
        assert ", LS," not in text
        assert "mcp__reverse_lab_tools__*" in text


def test_ai_finding_and_ai_tool_guards_and_atomic_writes(tmp_path, monkeypatch, capsys):
    ai_finding = load_script_module("scripts/misc/ai_finding.py", "ai_finding_b20_test")
    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_b20_test")

    kb_dir = tmp_path / "ai-findings"
    findings_file = kb_dir / "findings.jsonl"
    index_md = kb_dir / "README.md"
    kb_dir.mkdir(parents=True)
    monkeypatch.setattr(ai_finding, "KB_DIR", kb_dir)
    monkeypatch.setattr(ai_finding, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_finding, "INDEX_MD", index_md)

    rows = [
        {
            "id": "f1",
            "time": "2026-01-01T00:00:00+00:00",
            "board": "pe-reverse",
            "kind": "tactic",
            "title": "Line1\nLine2|pipe",
            "trigger": "pe",
            "finding": "ok",
            "evidence": "ev",
            "reuse": "re",
            "keywords": ["pe", 42, None],
            "confidence": "high",
        }
    ]
    ai_finding.write_all_findings(rows)
    assert list(kb_dir.glob("*.tmp")) == []
    rendered = index_md.read_text(encoding="utf-8")
    assert "Line1 Line2/pipe" in rendered
    assert "pe, 42" in rendered

    # Negative limits clamp to 0 across search/list/review
    assert ai_finding.main(["list", "--limit", "-5"]) == 0
    assert capsys.readouterr().out == ""
    assert ai_finding.main(["search", "pe", "--limit", "-2"]) == 0
    assert capsys.readouterr().out == ""
    assert ai_finding.main(["review", "--limit", "-1"]) == 0
    rev = json.loads(capsys.readouterr().out)
    assert rev["top_keywords"] == [] and rev["top_tools"] == []

    # ai_tool one_line edge cases, negative plan limits, and timeout <= 0 guard
    assert ai_tool.one_line("abcdef", limit=0) == ""
    assert ai_tool.one_line("abcdef", limit=2) == "ab"
    assert ai_tool.one_line("abcdef", limit=3) == "abc"
    assert ai_tool.one_line("abcdef", limit=5) == "ab..."

    monkeypatch.setattr(ai_tool, "FINDINGS", findings_file)
    ai_tool.main(["plan", "pe", "unpack", "--limit", "-3", "--findings-limit", "-2"])
    planned = json.loads(capsys.readouterr().out)
    assert planned["matches"] == [] and planned["related_findings"] == []

    with pytest.raises(SystemExit, match="timeout"):
        ai_tool.main(["run", "--timeout", "0", "windows.diec"])


def test_ai_context_and_switch_mcp_profile_edge_cases(tmp_path, monkeypatch, capsys):
    ai_context = load_script_module("scripts/misc/ai_context.py", "ai_context_b21_test")
    switch_mod = load_script_module("scripts/misc/switch_mcp_profile.py", "switch_mcp_b21_test")

    # ai_context clamps negative limit and renders non-string list entries safely
    ctx = ai_context.build_context("pe unpack", limit=-3)
    assert ctx["matched_rules"] == []
    assert ctx["related_findings"] == []

    md = ai_context.render_md(
        {
            "time": "2026-01-01",
            "task": "demo",
            "matched_rules": [
                {
                    "id": "r1",
                    "score": 1,
                    "when": "w",
                    "tools": ["windows.diec", 42, None],
                    "scripts": ["s.py", None],
                    "method": "m",
                    "evidence": "e",
                }
            ],
            "related_findings": [
                {
                    "title": "t1",
                    "score": 1,
                    "tools": ["t", 7, None],
                    "keywords": ["k", 9, None],
                }
            ],
            "suggested_tools": [],
            "callable_tools_in_scope": [],
            "finding_record_template": "cmd",
        }
    )
    assert "windows.diec, 42" in md
    assert "k, 9" in md

    # switch_mcp_profile handles non-dict .mcp.json cleanly and writes atomically
    mcp_json = tmp_path / ".mcp.json"
    local_profile = tmp_path / ".reverselab-local" / "mcp-profile"
    mcp_json.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(switch_mod, "ROOT", tmp_path)
    monkeypatch.setattr(switch_mod, "MCP_JSON", mcp_json)
    monkeypatch.setattr(switch_mod, "LOCAL_PROFILE_FILE", local_profile)

    assert switch_mod._configured_mcp_json_profile() == ""
    assert switch_mod._clear_mcp_json_profile_env() is False

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe", "--write-mcp-json"])
    assert switch_mod.main() == 0
    capsys.readouterr()
    assert local_profile.read_text(encoding="utf-8").strip() == "pe"
    updated_mcp = json.loads(mcp_json.read_text(encoding="utf-8"))
    assert updated_mcp["mcpServers"]["reverse_lab_tools"]["env"]["REVERSELAB_MCP_PROFILE"] == "pe"
    assert list(tmp_path.glob("*.tmp")) == []
    assert list(local_profile.parent.glob("*.tmp")) == []

