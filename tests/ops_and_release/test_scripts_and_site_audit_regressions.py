"""Regression tests for post-9ded50a misc scripts, APK repack, and site audit fixes."""

from __future__ import annotations

import sys

from conftest import ROOT, load_script_module

MISC_DIR = str(ROOT / "scripts" / "misc")
if MISC_DIR not in sys.path:
    sys.path.insert(0, MISC_DIR)


def test_env_snapshot_adb_and_nonzero_handling(monkeypatch):
    import env_snapshot

    class FakeProc:
        def __init__(self, rc, stdout="", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    monkeypatch.setattr(
        env_snapshot.subprocess,
        "run",
        lambda *a, **k: FakeProc(0, "List of devices attached\n127.0.0.1:16384\tdevice\n\n"),
    )
    out = env_snapshot._probe_adb_devices("adb")
    assert "127.0.0.1:16384 (device)" in out
    assert "List of devices" not in out

    monkeypatch.setattr(env_snapshot.shutil, "which", lambda cmd: "/fake/tool")
    monkeypatch.setattr(
        env_snapshot.subprocess,
        "run",
        lambda *a, **k: FakeProc(1, "", "'bad.py' is not recognized"),
    )
    assert env_snapshot._run_short(["bad"]).startswith("不可用")


def test_triage_target_handles_standalone_dex(tmp_path):
    import triage_target

    dex = tmp_path / "classes.dex"
    dex.write_bytes(b"dex\n035\x00" + b"\x00" * 64 + b"https://api.example.invalid/v1\x00")
    res = triage_target.triage_target(str(dex))
    assert res["board"] == "apk-reverse"
    assert res["dexVersion"] == "035"
    assert "parseWarning" not in res



def test_repack_apk_in_place_preserves_untouched_entries(tmp_path):
    import zipfile

    mod = load_script_module("scripts/android/repack_apk_entries.py", "repack_apk_entries_test")
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("keep.txt", b"original-keep")
        zf.writestr("replace.txt", b"old-value")
    replacement = tmp_path / "new.txt"
    replacement.write_bytes(b"new-value")

    mod.copy_with_replacements(apk, apk, {"replace.txt": replacement})
    with zipfile.ZipFile(apk, "r") as zf:
        assert zf.read("keep.txt") == b"original-keep"
        assert zf.read("replace.txt") == b"new-value"



def test_add_frontmatter_escapes_quotes_and_site_en_stubs_use_at_prefix():
    fm_mod = load_script_module("scripts/misc/add_frontmatter.py", "add_frontmatter_test")
    rendered = fm_mod.format_frontmatter({"id": "x", "title": 'SQL "UNION" Attack', "tags": ['a"b']})
    assert r'title: "SQL \"UNION\" Attack"' in rendered
    assert r'tags: ["a\"b"]' in rendered

    stub_script = (ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs").read_text(encoding="utf-8")
    assert "<!-- @include: @/kb/" in stub_script
    assert "<!-- @include: /kb/" not in stub_script

    site_cfg = (ROOT / "site" / ".vitepress" / "config.mts").read_text(encoding="utf-8")
    assert "+ location.search + location.hash" in site_cfg
    assert "content: 'en_US'" in site_cfg
    assert "content: 'zh_CN'" in site_cfg


def test_gen_mcp_tool_catalog_waits_for_initialize_before_tools_list(tmp_path):
    """_request_tools must complete the 2-phase MCP handshake instead of closing stdin early."""
    cat_mod = load_script_module("scripts/misc/gen_mcp_tool_catalog.py", "gen_catalog_handshake_test")
    fake_server = tmp_path / "fake_mcp.py"
    fake_server.write_text(
        "\n".join(
            [
                "import json, sys, time",
                "initialized = False",
                "for line in sys.stdin:",
                "    msg = json.loads(line)",
                "    method = msg.get('method')",
                "    if method == 'initialize':",
                "        time.sleep(0.05)",
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {}}) + '\\n')",
                "        sys.stdout.flush()",
                "    elif method == 'notifications/initialized':",
                "        initialized = True",
                "    elif method == 'tools/list':",
                "        if not initialized:",
                "            sys.exit(2)",
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': [{'name': 'demo_tool'}]}}) + '\\n')",
                "        sys.stdout.flush()",
                "        break",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    tools, err = cat_mod._request_tools({"command": sys.executable, "args": [str(fake_server)], "env": {}})
    assert err == ""
    assert tools == [{"name": "demo_tool"}]


def test_gen_mcp_tool_catalog_guards_malformed_configs_and_server_traversal(tmp_path, monkeypatch):
    import pytest

    cat_mod = load_script_module("scripts/misc/gen_mcp_tool_catalog.py", "gen_catalog_b28_test")
    claude_cfg = tmp_path / ".claude.json"
    claude_cfg.write_text("[]", encoding="utf-8")
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    (repo_root / ".mcp.json").write_text('{"mcpServers": []}', encoding="utf-8")
    monkeypatch.setattr(cat_mod, "CLAUDE_CONFIG", claude_cfg)
    monkeypatch.setattr(cat_mod, "ROOT", repo_root)
    monkeypatch.setattr(cat_mod, "OUT_ROOT", tmp_path / "mcps")
    assert cat_mod._load_server_configs() == {}

    with pytest.raises(ValueError, match="unsafe MCP server name"):
        cat_mod._write_server("../escape", [], check=False)


def test_mcp_smoke_check_guards_malformed_config_and_tool_results(tmp_path, monkeypatch):
    import types

    smoke_mod = load_script_module("scripts/misc/mcp_smoke_check.py", "mcp_smoke_b29_test")
    fake_mcp = types.ModuleType("mcp")

    class _FakeParams:
        def __init__(self, command, args, env):
            self.command = command
            self.args = args
            self.env = env

    fake_mcp.StdioServerParameters = _FakeParams  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mcp", fake_mcp)

    cfg = tmp_path / ".mcp.json"
    monkeypatch.setattr(smoke_mod, "MCP_CONFIG", cfg)

    for payload, expected in (
        ("[]", "root must be a JSON object"),
        ('{"mcpServers": []}', "mcpServers must be a JSON object"),
        ('{"mcpServers": {"reverse_lab_tools": {"command": 123, "args": []}}}', "must define command and args"),
    ):
        cfg.write_text(payload, encoding="utf-8")
        params, err = smoke_mod._load_server_config()
        assert params is None
        assert expected in err

    bad_json_res = types.SimpleNamespace(
        isError=False,
        content=[types.SimpleNamespace(text="{not-json")],
    )
    assert "error" in smoke_mod._json_from_tool_result(bad_json_res)

    array_json_res = types.SimpleNamespace(
        isError=False,
        content=[types.SimpleNamespace(text="[1, 2, 3]")],
    )
    assert "error" in smoke_mod._json_from_tool_result(array_json_res)


def test_env_snapshot_decode_output_and_java_home_fallback(monkeypatch, tmp_path):
    import env_snapshot

    assert env_snapshot._decode_output(None) == ""
    assert env_snapshot._decode_output(b"") == ""
    assert env_snapshot._decode_output("already-str") == "already-str"
    assert env_snapshot._decode_output("中文输出".encode()) == "中文输出"

    class _Cp936:
        @staticmethod
        def getpreferredencoding(*_args, **_kwargs):
            return "cp936"

    monkeypatch.setattr(env_snapshot, "locale", _Cp936)
    assert env_snapshot._decode_output("不是内部命令".encode("cp936")) == "不是内部命令"

    class _Ascii:
        @staticmethod
        def getpreferredencoding(*_args, **_kwargs):
            return "ascii"

    monkeypatch.setattr(env_snapshot, "locale", _Ascii)
    decoded = env_snapshot._decode_output(b"\xffbad")
    assert "bad" in decoded
    assert "\ufffd" in decoded

    fake_java_dir = tmp_path / "jdk" / "bin"
    fake_java_dir.mkdir(parents=True)
    fake_java = fake_java_dir / ("java.exe" if sys.platform.startswith("win") else "java")
    fake_java.write_bytes(b"")

    seen_cmds: list[list[str]] = []

    class FakeProc:
        returncode = 0
        stdout = b""
        stderr = b'openjdk version "21.0.13"\r\n'

    def fake_run(cmd, **_kwargs):
        seen_cmds.append(cmd)
        return FakeProc()

    monkeypatch.setattr(env_snapshot.shutil, "which", lambda _cmd: None)
    monkeypatch.setenv("JAVA_HOME", str(tmp_path / "jdk"))
    monkeypatch.setattr(env_snapshot.subprocess, "run", fake_run)

    result = env_snapshot._run_short(["java", "-version"])
    assert result == 'openjdk version "21.0.13"'
    assert seen_cmds == [[str(fake_java), "-version"]]


def test_env_snapshot_ghidra_java_min_detection(tmp_path):
    import env_snapshot

    props = tmp_path / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.version=12.2\napplication.java.min=25\n", encoding="utf-8")

    assert env_snapshot._read_ghidra_java_min(tmp_path) == "25"
    assert env_snapshot._read_ghidra_java_min(tmp_path / "missing") == ""
    assert env_snapshot._parse_java_major('openjdk version "21.0.13.1" 2026-11-17 LTS') == 21
    assert env_snapshot._parse_java_major('java version "1.8.0_402"') == 8
    assert env_snapshot._parse_java_major('openjdk version "25"') == 25
    assert env_snapshot._parse_java_major("未安装") is None

