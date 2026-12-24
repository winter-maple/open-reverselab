"""Tests for the live triage engine (scripts/misc/triage_target.py)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "misc" / "triage_target.py"


def run_triage(target: str | Path) -> dict:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_missing_target_reports_error_without_inventing_data() -> None:
    data = run_triage("definitely-not-here-xyz")
    assert "error" in data
    assert data["board"] == "general"
    assert "arch" not in data
    assert "capabilities" not in data


def test_regular_file_returns_real_hashes(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello")
    data = run_triage(sample)
    assert data["sizeBytes"] == 5
    assert len(data["sha256"]) == 64
    assert data["fileType"] == "Generic Binary"


def test_container_directory_discovers_primary_binary(tmp_path: Path) -> None:
    container = tmp_path / "container"
    container.mkdir()
    (container / "a.exe").write_bytes(b"MZ" + b"\x00" * 256)
    (container / "b.dll").write_bytes(b"MZ" + b"\x00" * 128)

    data = run_triage(container)
    assert data["isContainerDirectory"] is True
    assert Path(data["resolvedBinary"]).name == "a.exe"
    assert len(data["discoveredSamples"]) == 2
    primary = [s for s in data["discoveredSamples"] if s.get("isPrimary")]
    assert [s["name"] for s in primary] == ["a.exe"]


def test_triage_web_blocks_file_redirect_and_discover_skips_junction(tmp_path: Path) -> None:
    import http.server
    import threading
    from conftest import load_script_module

    mod = load_script_module("scripts/misc/triage_target.py", "triage_target_sec_test")

    # 1. Direct non-http scheme rejected
    bad_scheme = mod.triage_web("file:///etc/passwd")
    assert "unsupported URL scheme" in bad_scheme.get("httpError", "")

    # 2. HTTP -> ftp:// redirect (allowed by stdlib HTTPRedirectHandler) blocked by SafeRedirectHandler
    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "ftp://127.0.0.1/secret")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = mod.triage_web(f"http://127.0.0.1:{port}/start")
        assert "unsupported scheme" in res.get("httpError", "")
    finally:
        server.shutdown()
        server.server_close()

    # 3. discover_samples must not traverse NTFS junctions on Windows
    if sys.platform == "win32":
        import _winapi

        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.exe").write_bytes(b"MZ" + b"\x00" * 64)
        container = tmp_path / "box"
        container.mkdir()
        (container / "local.exe").write_bytes(b"MZ" + b"\x00" * 32)
        _winapi.CreateJunction(str(outside), str(container / "junc"))

        discovered = mod.discover_samples(container)
        names = [item["name"] for item in discovered]
        assert names == ["local.exe"]


def test_triage_target_empty_input_extract_strings_limit_and_http_error_headers() -> None:
    import http.server
    import threading
    from conftest import load_script_module

    mod = load_script_module("scripts/misc/triage_target.py", "triage_target_b20_test")

    for raw in ("", "   "):
        res = mod.triage_target(raw)
        assert "error" in res
        assert "isContainerDirectory" not in res

    assert mod.extract_strings(b"hello world http://example.invalid", limit=0) == []

    class ForbiddenHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(403)
            self.send_header("Server", "nginx/1.25")
            self.send_header("X-Powered-By", "DemoApp")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), ForbiddenHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = mod.triage_web(f"http://127.0.0.1:{port}/admin")
        assert res["httpStatus"] == 403
        assert res["headers"]["Server"] == "nginx/1.25"
        assert res["headers"]["X-Powered-By"] == "DemoApp"
        assert "403" in res["httpError"]
    finally:
        server.shutdown()
        server.server_close()
