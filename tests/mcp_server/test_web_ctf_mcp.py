from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp.tools import web_ctf  # noqa: E402


def test_split_args_preserves_quoted_url():
    args = web_ctf._split_args('--batch -u "http://example.test/a.php?id=1&x=two words"')

    assert args == ["--batch", "-u", "http://example.test/a.php?id=1&x=two words"]


def test_ctf_save_request_writes_under_exports(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "exports" / "ctf-website").resolve()
    monkeypatch.setattr(web_ctf, "CTF_EXPORTS_DIR", exports_dir)

    result = web_ctf.ctf_save_request(
        "GET /vuln?id=1 HTTP/1.1\nHost: example.test\n\n",
        case_name="../bad case",
        filename="../request.raw",
    )

    assert "error" not in result
    written = Path(result["path"])
    if not written.is_absolute():
        written = ROOT / written
    written = written.resolve()
    assert written.is_file(), f"expected saved request file at {written}"
    assert written.is_relative_to(exports_dir), f"saved request escaped isolated dir: {written} not under {exports_dir}"
    assert written.name == "request.raw.txt"
    assert ".." not in result["path"]
    content = written.read_text(encoding="utf-8")
    assert "GET /vuln?id=1 HTTP/1.1" in content
    assert "Host: example.test" in content
    assert str(written) in result["sqlmap_args"]


def test_burp_status_is_file_probe_only(tmp_path, monkeypatch):
    burp_dir = tmp_path / "burp"
    burp_dir.mkdir()
    jar = burp_dir / "burpsuite_community_test.jar"
    jar.write_bytes(b"jar")
    monkeypatch.setattr(web_ctf, "BURP_DIR", burp_dir)
    monkeypatch.setattr(web_ctf, "BIN_DIR", tmp_path)

    status = web_ctf.burp_status()

    assert status["installed"] is True
    assert status["jars"][0]["path"].endswith("burpsuite_community_test.jar")
    assert status["proxy"] == "http://127.0.0.1:8080"


def test_tool_command_uses_posix_wrapper_without_cmd_on_unix(tmp_path, monkeypatch):
    script = tmp_path / "missing" / "sqlmap.py"
    wrapper = tmp_path / "bin" / "sqlmap.bat"
    posix_wrapper = tmp_path / "bin" / "sqlmap"
    posix_wrapper.parent.mkdir(parents=True)
    if sys.platform.startswith("win"):
        wrapper.write_text("@echo off\necho sqlmap\n", encoding="utf-8")
    posix_wrapper.write_text("#!/usr/bin/env sh\necho sqlmap\n", encoding="utf-8")
    monkeypatch.setitem(web_ctf._CTF_TOOL_MAP, "test_sqlmap", {"script": script, "wrapper": wrapper})

    cmd, meta = web_ctf._tool_command("test_sqlmap")

    assert cmd is not None
    if sys.platform.startswith("win"):
        assert "cmd.exe" in cmd[0].lower() or cmd[:2] == [web_ctf.os.environ.get("COMSPEC", "cmd.exe"), "/c"]
    else:
        assert "cmd.exe" not in " ".join(cmd).lower()
        assert str(posix_wrapper) in cmd
        assert "POSIX wrapper" in meta["warning"]


def test_run_sqlmap_request_builds_request_args(tmp_path, monkeypatch):
    req = tmp_path / "request.txt"
    req.write_text("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", encoding="utf-8")
    called = {}

    def fake_run_argv(tool: str, arg_list: list[str], args_display: str, timeout: int):
        called.update({"tool": tool, "arg_list": arg_list, "args": args_display, "timeout": timeout})
        return {"ok": True}

    monkeypatch.setattr(web_ctf, "_run_ctf_tool_argv", fake_run_argv)
    monkeypatch.setattr(web_ctf, "ensure_under", lambda path, roots, label: path)

    result = web_ctf.run_sqlmap_request(str(req), "--batch --dbs", timeout=12)

    assert result == {"ok": True}
    assert called["tool"] == "sqlmap"
    assert called["arg_list"] == ["-r", str(req.resolve()), "--batch", "--dbs"]
    assert called["args"].endswith('" --batch --dbs')
    assert called["timeout"] == 12


def test_ctf_autopilot_round_invokes_controller(tmp_path, monkeypatch):
    manifest = tmp_path / "ai_manifest.json"
    manifest.write_text("{}", encoding="utf-8")
    controller = tmp_path / "ctf_autopilot.py"
    controller.write_text("# test controller\n", encoding="utf-8")
    called = {}

    def fake_run(cmd, timeout=60, env=None):
        called.update({"cmd": cmd, "timeout": timeout})
        return 0, '{"ok": true}', ""

    monkeypatch.setattr(web_ctf, "CTF_AUTOPILOT", controller)
    monkeypatch.setattr(web_ctf, "ensure_under", lambda path, roots, label: path)
    monkeypatch.setattr(web_ctf, "_runner_run", fake_run)

    result = web_ctf.ctf_autopilot_round(
        str(manifest),
        max_actions=2,
        execute=True,
        allow_network_cve=True,
        timeout=12,
    )

    assert result["ok"] is True
    assert result["exit_code"] == 0
    assert "--execute" in called["cmd"]
    assert "--allow-network-cve" in called["cmd"]
    assert called["cmd"][called["cmd"].index("--max-actions") + 1] == "2"
    assert called["timeout"] == 60


def test_resolve_manifest_file_no_existence_oracle_and_enforces_filename(tmp_path, monkeypatch):
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.errors import ToolError, enrich_error_dict

    ws = tmp_path / "ws"
    extra_root = tmp_path / "extra"
    ws.mkdir()
    extra_root.mkdir()
    outside_existing = tmp_path / "outside_exists.txt"
    outside_existing.write_text("secret", encoding="utf-8")
    outside_missing = tmp_path / "outside_never_existed.txt"

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", ws)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [ws, extra_root])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", ws)
    monkeypatch.setattr(web_ctf, "ALLOWED_ROOTS", [ws, extra_root])

    # Out-of-bounds existing and non-existing paths must produce the same out_of_bounds error (no oracle).
    cats: list[str] = []
    for probe in (outside_existing, outside_missing):
        try:
            web_ctf._resolve_manifest_file(str(probe))
            raise AssertionError(f"expected ToolError for out-of-bounds path: {probe}")
        except ToolError as exc:
            assert "outside allowed roots" in str(exc)
            cats.append(enrich_error_dict({"error": str(exc)})["error_detail"]["category"])
    assert cats == ["out_of_bounds", "out_of_bounds"]

    # Fallback ALLOWED_ROOTS branch must still enforce expected_name == "ai_manifest.json".
    wrong_name = extra_root / "other.json"
    wrong_name.write_text("{}", encoding="utf-8")
    try:
        web_ctf._resolve_manifest_file(str(wrong_name))
        raise AssertionError("expected ValueError for non-ai_manifest.json in fallback ALLOWED_ROOTS")
    except ValueError as exc:
        assert "expected ai_manifest.json" in str(exc)

    valid_extra = extra_root / "ai_manifest.json"
    valid_extra.write_text("{}", encoding="utf-8")
    assert web_ctf._resolve_manifest_file(str(valid_extra)) == valid_extra.resolve()


def test_burp_launch_validates_extra_args_and_path_boundaries(tmp_path, monkeypatch):
    from reverselab_mcp import paths as mcp_paths

    ws = tmp_path / "ws"
    burp_dir = ws / "tools" / "ctf-website" / "burp"
    burp_dir.mkdir(parents=True)
    jar = burp_dir / "burpsuite_community.jar"
    jar.write_bytes(b"jar")
    cfg = ws / "exports" / "ctf-website" / "burp-config.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside.burp"

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", ws)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [ws])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", ws)
    monkeypatch.setattr(web_ctf, "ALLOWED_ROOTS", [ws])
    monkeypatch.setattr(web_ctf, "BURP_DIR", burp_dir)

    # Safe flags + in-workspace config path pass.
    ok_res = web_ctf.burp_launch(
        extra_args=f"--disable-extensions --config-file={cfg}",
        launch=False,
    )
    assert "error" not in ok_res
    assert "--disable-extensions" in ok_res["command"]
    assert f"--config-file={cfg.resolve()}" in ok_res["command"]

    # Out-of-bounds path flags, positional paths, and unallowlisted flags are rejected.
    for bad_args in (
        f"--project-file {outside}",
        f"--project-file={outside}",
        f"--config-file {outside}",
        f"--user-config-file={outside}",
        str(outside),
        f"--collaborator-config={outside}",
    ):
        res = web_ctf.burp_launch(extra_args=bad_args, launch=False)
        assert "error" in res, f"expected rejection for burp extra_args={bad_args!r}"


def test_ctf_save_request_exact_crlf_and_windows_reserved_case_name(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "exports" / "ctf-website").resolve()
    monkeypatch.setattr(web_ctf, "CTF_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", tmp_path)

    result = web_ctf.ctf_save_request(
        "GET / HTTP/1.1\nHost: a.invalid\n\n",
        case_name="CON",
        filename="req.txt",
    )
    assert "error" not in result
    written = (tmp_path / result["path"]).resolve()
    raw = written.read_bytes()
    assert b"\r\r\n" not in raw
    assert raw == b"GET / HTTP/1.1\r\nHost: a.invalid\r\n\r\n"
    assert "safe_CON" in str(written.parts)
    assert web_ctf._ctf._safe_case_name("...") == "default"


def test_http_probe_validates_timeout_and_preserves_http_error_headers(monkeypatch):
    import email.message
    import io
    import urllib.error
    import urllib.request

    for bad_timeout in (0, -5, True):
        res = web_ctf.http_probe("http://example.invalid/", timeout=bad_timeout)
        assert "error" in res
        assert "positive integer" in res["error"]

    headers = email.message.Message()
    headers.add_header("Server", "nginx/1.0")
    headers.add_header("Content-Type", "text/html")
    headers.add_header("Set-Cookie", "sid=abc; HttpOnly")

    class _ErrOpener:
        def open(self, req, timeout=15):
            raise urllib.error.HTTPError(
                req.full_url, 403, "Forbidden", headers, io.BytesIO(b"denied")
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **kw: _ErrOpener())
    err_res = web_ctf.http_probe("http://example.invalid/admin", timeout=5)
    assert err_res["status"] == 403
    assert err_res["server"] == "nginx/1.0"
    assert err_res["content_type"] == "text/html"
    assert err_res["cookies"] == "sid=abc; HttpOnly"
    assert err_res["set_cookies"] == ["sid=abc; HttpOnly"]


def test_run_sqlmap_request_rejects_dir_and_bad_timeout_and_status_handles_root(tmp_path, monkeypatch):
    from reverselab_mcp import paths as mcp_paths

    req_dir = tmp_path / "reqdir"
    req_dir.mkdir()
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(web_ctf, "ALLOWED_ROOTS", [tmp_path])

    assert "not a file" in web_ctf.run_sqlmap_request(str(req_dir))["error"]
    assert "positive integer" in web_ctf.run_sqlmap_request(str(req_dir), timeout=0)["error"]
    assert "positive integer" in web_ctf.run_sqlmap_request(str(req_dir), timeout=True)["error"]
    assert "positive integer" in web_ctf.run_ctf_tool("sqlmap", "--version", timeout=0)["error"]

    fake_autopilot = tmp_path / "ctf_autopilot.py"
    fake_autopilot.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(web_ctf, "CTF_AUTOPILOT", fake_autopilot)
    assert "integers" in web_ctf.ctf_autopilot_round(str(tmp_path / "ai_manifest.json"), max_actions=True)["error"]

    status = web_ctf.ctf_tool_status()
    assert "sqlmap" in status["tools"]
