"""Regression tests for the web_ctf hardening in the 2026-10-12 review.

- `http_probe` used to accept file:// and read local files
- `run_ctf_tool`'s `cmd /c wrapper.bat` fallback did not escape cmd metacharacters
- `ctf_new_challenge` interpolated the raw case name into a filesystem path
"""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.tools import web_ctf  # noqa: E402


# ── http_probe scheme restriction ──

def test_http_probe_rejects_file_scheme(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("sensitive", encoding="utf-8")

    result = web_ctf.http_probe(secret.as_uri())

    assert "error" in result
    assert "unsupported URL scheme" in result["error"]
    assert "sensitive" not in str(result)


def test_http_probe_rejects_other_non_network_schemes():
    for url in ["gopher://x/", "ftp://x/", "data:text/plain,hi", "javascript:alert(1)"]:
        result = web_ctf.http_probe(url)
        assert "error" in result, url
        assert "unsupported URL scheme" in result["error"], url


def test_http_probe_rejects_schemeless_input():
    result = web_ctf.http_probe("example.com/path")

    assert "error" in result
    assert "unsupported URL scheme" in result["error"]


# ── cmd metacharacter rejection ──

def test_reject_cmd_metachars_flags_injection_attempts():
    for args in [
        ["--batch", "&", "calc.exe"],
        ["--batch", "&&", "calc.exe"],
        ["x|whoami"],
        ["a^b"],
        ["%COMSPEC%"],
        ["$(whoami)"],
        ["a\nb"],
    ]:
        assert web_ctf._reject_cmd_metachars(args) is not None, args


def test_reject_cmd_metachars_allows_normal_arguments():
    for args in [
        ["--batch", "-u", "http://example.test/a.php?id=1"],
        ["-r", "C:\\work\\request.txt", "--level=5"],
        ["--dbs", "--threads", "4"],
        [],
    ]:
        assert web_ctf._reject_cmd_metachars(args) is None, args


def test_run_ctf_tool_refuses_injection_on_cmd_fallback(monkeypatch):
    """When the source script is missing and we fall back to `cmd /c wrapper.bat`,
    an argument containing `&` must be refused instead of reaching cmd.exe."""
    from pathlib import Path as _Path

    def fake_tool_command(tool):
        return ["cmd.exe", "/c", "C:\\tools\\bin\\sqlmap.bat"], {"via_cmd": True}

    monkeypatch.setattr(web_ctf, "_tool_command", fake_tool_command)
    monkeypatch.setattr(web_ctf, "BIN_DIR", _Path("C:/tools/bin"))
    monkeypatch.setattr(web_ctf, "CTF_TOOLS_DIR", _Path("C:/tools/ctf-website"))

    result = web_ctf.run_ctf_tool("sqlmap", "--batch & calc.exe")

    assert "error" in result
    assert "cmd.exe" in result["error"]


def test_run_ctf_tool_allows_normal_args_on_cmd_fallback(monkeypatch):
    from pathlib import Path as _Path

    calls: list[list[str]] = []

    def fake_tool_command(tool):
        return ["cmd.exe", "/c", "C:\\tools\\bin\\sqlmap.bat"], {"via_cmd": True}

    def fake_run(cmd, timeout=60, env=None):
        calls.append(cmd)
        return 0, "ok", ""

    monkeypatch.setattr(web_ctf, "_tool_command", fake_tool_command)
    monkeypatch.setattr(web_ctf, "_runner_run", fake_run)
    monkeypatch.setattr(web_ctf, "BIN_DIR", _Path("C:/tools/bin"))
    monkeypatch.setattr(web_ctf, "CTF_TOOLS_DIR", _Path("C:/tools/ctf-website"))

    result = web_ctf.run_ctf_tool("sqlmap", "--batch -u http://example.test/")

    assert "error" not in result
    assert calls


def test_tool_command_marks_cmd_fallback(monkeypatch, tmp_path):
    """The direct `[python, script.py]` path must NOT be flagged as via_cmd —
    it passes real argv and is not subject to cmd parsing."""
    script = tmp_path / "sqlmap.py"
    script.write_text("", encoding="utf-8")
    monkeypatch.setitem(
        web_ctf._CTF_TOOL_MAP,
        "sqlmap",
        {"script": script, "wrapper": tmp_path / "sqlmap.bat"},
    )

    _, meta = web_ctf._tool_command("sqlmap")

    assert not meta.get("via_cmd")


# ── ctf_new_challenge name sanitization ──

def test_ctf_new_challenge_sanitizes_name(monkeypatch, tmp_path):
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", tmp_path)
    (tmp_path / "cases").mkdir()
    (tmp_path / "templates" / "cases").mkdir(parents=True)

    result = web_ctf.ctf_new_challenge(r"..\..\evil", "http://example.test/")

    assert "error" not in result
    created = tmp_path / "cases" / "evil"
    assert created.is_dir()
    # 确认没有在 cases 之外创建目录
    assert not (tmp_path / "evil").exists()
    assert not (tmp_path.parent / "evil").exists()


def test_ctf_new_challenge_rejects_pure_traversal(monkeypatch, tmp_path):
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", tmp_path)
    (tmp_path / "cases").mkdir()

    result = web_ctf.ctf_new_challenge("..", "")

    # `..` slugs to nothing, _safe_case_name falls back to "default"
    assert "error" not in result
    assert (tmp_path / "cases" / "default").is_dir()


# ── SafeRedirectHandler across CTF & proxy HTTP scripts ──

def test_ctf_http_scripts_reject_file_scheme_and_block_non_http_redirects(tmp_path):
    import http.server
    import threading
    import urllib.error
    import pytest
    from conftest import load_script_module

    ctf_intake_mod = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_hardening")
    cve_lookup_mod = load_script_module("scripts/ctf-website/cve_lookup.py", "cve_lookup_hardening")
    fp_mod = load_script_module(
        "scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_hardening"
    )
    proxy_pool_mod = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_hardening")

    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET_DATA", encoding="utf-8")
    file_uri = secret.as_uri()

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            target = "ftp://127.0.0.1/secret.txt" if self.path == "/ftp" else file_uri
            self.send_header("Location", target)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    ftp_url = f"http://127.0.0.1:{port}/ftp"
    file_url = f"http://127.0.0.1:{port}/file"
    try:
        # ftp:// redirect is allowed by stdlib urllib but MUST be blocked by SafeRedirectHandler
        with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
            ctf_intake_mod.fetch(ftp_url, timeout=5.0)
        with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
            cve_lookup_mod.fetch_json(ftp_url, timeout=5.0)
        with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
            fp_mod.fetch_json(ftp_url, timeout=5.0)

        # file:// redirect must not leak local file contents
        intake_res = ctf_intake_mod.fetch(file_url, timeout=5.0)
        assert "TOP_SECRET_DATA" not in intake_res.get("body_text", "")
        assert "not allowed" in intake_res.get("http_error", "").lower()

        assert proxy_pool_mod.fetch_api_source({"id": "t1", "url": ftp_url, "format": "raw"}) == []
        assert proxy_pool_mod.fetch_api_source({"id": "t2", "url": file_url, "format": "raw"}) == []
        with pytest.raises(ValueError, match="unsupported URL scheme"):
            proxy_pool_mod.validate_proxy(
                proxy_pool_mod.Proxy(url="http://127.0.0.1:8080"), file_uri
            )
    finally:
        server.shutdown()
        server.server_close()
