"""Batch 3B regression tests for CTF redirect/path guards, mitmproxy capture/replay,
fingerprint CVE rate-limit spacing, PowerShell tool scripts, IDA/Ghidra exporters,
and proxy_pool validation/writeback.
"""

from __future__ import annotations

import argparse
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from conftest import ROOT, load_script_module

PWSH_BIN = shutil.which("pwsh") or shutil.which("powershell")


# ---------------------------------------------------------------------------
# 1. ctf_attack_executor.py & ctf_intake.py — same-origin redirects & --case-dir
# ---------------------------------------------------------------------------


def test_ctf_executor_and_intake_constrain_3xx_redirects_to_same_origin_and_urljoin() -> None:
    executor = load_script_module(
        "scripts/ctf-website/ctf_attack_executor.py", "ctf_exec_b3b_test"
    )
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_b3b_test")

    other_hits: list[str] = []

    class _OtherOriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            other_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"CROSS_ORIGIN_SECRET")

        def log_message(self, format: str, *args: object) -> None:
            pass

    other_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtherOriginHandler)
    other_port = other_server.server_address[1]
    other_thread = threading.Thread(target=other_server.serve_forever, daemon=True)
    other_thread.start()

    class _OriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/rel-ok":
                self.send_response(302)
                self.send_header("Location", "/final?ok=1")
                self.end_headers()
            elif self.path == "/sub/up":
                self.send_response(302)
                self.send_header("Location", "../final?from=sub")
                self.end_headers()
            elif self.path.startswith("/final"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SAME_ORIGIN_OK")
            elif self.path == "/cross-port":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other_port}/secret")
                self.end_headers()
            elif self.path == "/proto-rel":
                self.send_response(302)
                self.send_header("Location", f"//127.0.0.1:{other_port}/secret")
                self.end_headers()
            elif self.path == "/cross-scheme":
                self.send_response(302)
                self.send_header("Location", f"https://127.0.0.1:{origin_port}/final")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    origin_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    origin_port = origin_server.server_address[1]
    origin_thread = threading.Thread(target=origin_server.serve_forever, daemon=True)
    origin_thread.start()

    base = f"http://127.0.0.1:{origin_port}"
    try:
        # Relative Location redirects on the same origin MUST succeed via urljoin
        for path, expected_suffix in (
            ("/rel-ok", "/final?ok=1"),
            ("/sub/up", "/final?from=sub"),
        ):
            ex_res = executor.request_url(base + path, timeout=5.0)
            assert ex_res["status"] == 200
            assert ex_res["final_url"] == base + expected_suffix
            assert ex_res["body_text"] == "SAME_ORIGIN_OK"

            in_res = intake.fetch(base + path, timeout=5.0)
            assert in_res["status"] == 200
            assert in_res["final_url"] == base + expected_suffix
            assert in_res["body_text"] == "SAME_ORIGIN_OK"

        # Cross-port, protocol-relative cross-origin, and cross-scheme redirects MUST fail closed
        for bad_path in ("/cross-port", "/proto-rel", "/cross-scheme"):
            ex_bad = executor.request_url(base + bad_path, timeout=5.0)
            assert ex_bad["status"] == 0
            assert "cross-origin redirect" in ex_bad["error"]
            assert "CROSS_ORIGIN_SECRET" not in ex_bad["body_text"]

            with pytest.raises(urllib.error.URLError, match="cross-origin redirect"):
                intake.fetch(base + bad_path, timeout=5.0)

        assert other_hits == [], f"cross-origin server was hit: {other_hits}"
    finally:
        origin_server.shutdown()
        origin_server.server_close()
        other_server.shutdown()
        other_server.server_close()

    # _location_targets_host resolves relative Location headers with urljoin so relative
    # percent-encoded paths do not produce false positives, while real vectors still trigger.
    probe_url = "http://target.invalid/login?next=x"
    assert executor._location_targets_host("%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("https%3A%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("/redirect.invalid/path", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("https://redirect.invalid/x", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("//redirect.invalid/x", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("\\\\redirect.invalid", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("https:%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is True


def test_ctf_intake_confines_case_dir_under_cases_and_honors_allowed_manifest_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_case_dir_test")
    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Non-cases subdirs inside workspace, cases/ root itself, and traversal must all be rejected
    for bad_case_dir in (
        "scripts/evil",
        ".git/hooks",
        "cases",
        "cases/.",
        "cases/../scripts/evil",
        "../../outside/cases/demo",
        str(outside / "cases" / "demo"),
    ):
        with pytest.raises(ValueError, match="cases/"):
            intake.main(["BadCase", "--root", str(workspace), "--case-dir", bad_case_dir])

    assert not (workspace / "scripts" / "evil").exists()
    assert not (outside / "cases" / "demo").exists()

    # Relative & absolute subdirs strictly under workspace/cases/ succeed
    rc1 = intake.main(["RelCase", "--root", str(workspace), "--case-dir", "cases/rel-demo"])
    assert rc1 == 0
    assert (workspace / "cases" / "rel-demo" / "ai_manifest.json").is_file()

    # External REVERSELAB_DATA_ROOT/cases/<case> is allowed via allowed_manifest_roots,
    # while REVERSELAB_DATA_ROOT/scripts/evil is still rejected
    data_root = tmp_path / "ext-data"
    data_root.mkdir()
    monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))

    ext_case = data_root / "cases" / "ext-demo"
    rc2 = intake.main(["ExtCase", "--root", str(workspace), "--case-dir", str(ext_case)])
    assert rc2 == 0
    assert (ext_case / "ai_manifest.json").is_file()
    capsys.readouterr()

    with pytest.raises(ValueError, match="cases/"):
        intake.main(["ExtBad", "--root", str(workspace), "--case-dir", str(data_root / "scripts" / "evil")])


def test_ctf_executor_urljoins_relative_links_and_scripts_same_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor = load_script_module(
        "scripts/ctf-website/ctf_attack_executor.py", "ctf_exec_rel_urljoin_test"
    )

    manifest = {
        "target": {"url": "http://127.0.0.1:8080/app/index.html"},
        "parsed": {
            "links": [
                "/",
                "/login?next=1",
                "sub/item?id=2",
                "//127.0.0.1:8080/proto-same",
                "//evil.invalid/proto-cross",
                "http://127.0.0.1:8080/",
                "https://127.0.0.1:8080/cross-scheme",
                "http://evil.invalid/other",
                "javascript:alert(1)",
                "mailto:test@example.invalid",
                "data:text/html,hi",
            ],
            "scripts": [
                "/app.js",
                "js/util.js",
                "//127.0.0.1:8080/static/common.js",
                "//cdn.evil.invalid/lib.js",
                "https://cdn.evil.invalid/ext.js",
                "javascript:void(0)",
                "data:text/javascript,1",
            ],
        },
        "paths": {"exports": str(tmp_path / "exports" / "ctf-website" / "demo")},
        "evidence": [],
        "next_round_focus": [],
    }
    assert executor.same_origin_links(manifest) == [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/login?next=1",
        "http://127.0.0.1:8080/app/sub/item?id=2",
        "http://127.0.0.1:8080/proto-same",
    ]
    # Without target.url, relative links cannot be resolved to valid HTTP(S) URLs
    assert executor.same_origin_links({"target": {"url": ""}, "parsed": {"links": ["/", "/login"]}}) == []

    requested: list[str] = []

    def _fake_request_url(url: str, **kwargs: Any) -> dict[str, Any]:
        requested.append(url)
        assert url.startswith("http://127.0.0.1:8080/")
        return {
            "url": url,
            "final_url": url,
            "status": 200,
            "body_text": 'fetch("/api/secret")',
            "body_size": 21,
            "error": "",
        }

    monkeypatch.setattr(executor, "request_url", _fake_request_url)
    monkeypatch.setattr(executor, "ROOT", tmp_path)
    case_dir = tmp_path / "cases" / "demo"
    case_dir.mkdir(parents=True)
    res = executor.inspect_javascript(manifest, case_dir / "ai_manifest.json", limit=10)
    assert res["status"] == "executed"
    assert requested == [
        "http://127.0.0.1:8080/app.js",
        "http://127.0.0.1:8080/app/js/util.js",
        "http://127.0.0.1:8080/static/common.js",
    ]


def _make_dir_link(link_path: Path, target_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
    else:
        os.symlink(target_path, link_path, target_is_directory=True)


def _remove_dir_link(link_path: Path) -> None:
    if sys.platform == "win32":
        try:
            st = os.lstat(link_path)
        except OSError:
            return
        is_reparse = bool(getattr(st, "st_file_attributes", 0) & 0x0400)
        if is_reparse or link_path.is_symlink():
            os.rmdir(link_path)
    elif link_path.is_symlink():
        link_path.unlink()


def test_ctf_intake_supports_junction_to_data_root_and_blocks_rogue_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_junction_test")

    workspace = tmp_path / "workspace"
    rogue_ws = tmp_path / "rogue-workspace"
    data_root = tmp_path / "ext-data"
    rogue_outside = tmp_path / "rogue-outside"
    workspace.mkdir()
    rogue_ws.mkdir()
    data_root.mkdir()
    rogue_outside.mkdir()

    exports_link = workspace / "exports" / "ctf-website"
    samples_link = workspace / "samples" / "ctf-website"
    cases_link = workspace / "cases"
    rogue_link = rogue_ws / "notes" / "ctf-website"
    cross_subdir_link = rogue_ws / "patches" / "ctf-website"

    try:
        _make_dir_link(exports_link, data_root / "exports" / "ctf-website")
        _make_dir_link(samples_link, data_root / "samples" / "ctf-website")
        _make_dir_link(cases_link, data_root / "cases")

        monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))
        rc = intake.main(["demo", "--root", str(workspace), "--no-date-prefix"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert (data_root / "cases" / "demo" / "ai_manifest.json").is_file()
        assert (data_root / "exports" / "ctf-website" / "demo").is_dir()
        assert (data_root / "samples" / "ctf-website" / "demo").is_dir()
        assert Path(out["paths"]["exports"]).resolve() == (data_root / "exports" / "ctf-website" / "demo").resolve()

        # Without REVERSELAB_DATA_ROOT, the external junction target is outside allowed roots -> fail closed
        monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
        with pytest.raises(ValueError, match="escapes allowed"):
            intake.main(["demo-untrusted", "--root", str(workspace), "--no-date-prefix"])

        # Rogue junction pointing to outside directory OR wrong subdir under data_root -> fail closed
        monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))
        _make_dir_link(rogue_link, rogue_outside / "notes" / "ctf-website")
        with pytest.raises(ValueError, match="escapes allowed notes/"):
            intake.main(["demo-rogue", "--root", str(rogue_ws), "--no-date-prefix"])
        _remove_dir_link(rogue_link)

        _make_dir_link(cross_subdir_link, data_root / "scripts" / "ctf-website")
        with pytest.raises(ValueError, match="escapes allowed patches/"):
            intake.main(["demo-cross", "--root", str(rogue_ws), "--no-date-prefix"])
    finally:
        for lnk in (cross_subdir_link, rogue_link, exports_link, samples_link, cases_link):
            _remove_dir_link(lnk)


# ---------------------------------------------------------------------------
# 2. mitmproxy_capture.py & capture_addon.py — throttled flush & replay headers
# ---------------------------------------------------------------------------


class _MultiHeaders:
    """Minimal mitmproxy Headers double supporting multi-value add(), clear(), and items(multi=True)."""

    def __init__(self, pairs: list[tuple[str, str]] | None = None) -> None:
        self._pairs: list[tuple[str, str]] = list(pairs or [])

    def clear(self) -> None:
        self._pairs.clear()

    def add(self, key: str, value: str) -> None:
        self._pairs.append((key, value))

    def __setitem__(self, key: str, value: str) -> None:
        self._pairs = [(k, v) for k, v in self._pairs if k.lower() != key.lower()]
        self._pairs.append((key, value))

    def items(self, multi: bool = False):
        if multi:
            return list(self._pairs)
        dedup: dict[str, str] = {}
        for k, v in self._pairs:
            dedup[k] = v
        return list(dedup.items())

    def keys(self):
        return list(dict(self._pairs).keys())

    def __getitem__(self, key: str) -> str:
        for k, v in reversed(self._pairs):
            if k.lower() == key.lower():
                return v
        raise KeyError(key)

    def __iter__(self):
        return iter(self.keys())


def _make_fake_flow(idx: int, req_headers: list[tuple[str, str]] | None = None) -> Any:
    req = types.SimpleNamespace(
        timestamp_start=1000.0 + idx,
        method="GET",
        pretty_url=f"https://example.test/item/{idx}",
        pretty_host="example.test",
        port=443,
        path=f"/item/{idx}",
        headers=_MultiHeaders(req_headers or [("Cookie", "a=1"), ("Cookie", "b=2"), ("X-Tag", "t1")]),
        content=b"",
    )
    resp = types.SimpleNamespace(
        headers=_MultiHeaders([("Set-Cookie", "s=1"), ("Set-Cookie", "s=2")]),
        status_code=200,
        content=f"body-{idx}".encode(),
        timestamp_end=1000.05 + idx,
    )
    return types.SimpleNamespace(id=f"flow-{idx}", request=req, response=resp)


def test_capture_addon_throttled_flush_avoids_o_n_squared_and_guarantees_done_flush(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_mitmproxy = types.ModuleType("mitmproxy")
    fake_mitmproxy.http = types.SimpleNamespace(HTTPFlow=object)  # type: ignore[attr-defined]
    fake_mitmproxy.ctx = types.SimpleNamespace(  # type: ignore[attr-defined]
        log=types.SimpleNamespace(info=lambda *_a: None, warn=lambda *_a: None)
    )
    monkeypatch.setitem(sys.modules, "mitmproxy", fake_mitmproxy)
    addon_mod = load_script_module("tools/mitmproxy_capture/capture_addon.py", "capture_addon_b3b_test")

    clock = {"now": 100.0}
    monkeypatch.setattr(addon_mod.time, "monotonic", lambda: clock["now"])

    save_file = tmp_path / "captures" / "flows.json"
    addon = addon_mod.CaptureAddon(
        save_path=str(save_file),
        flush_interval=10.0,
        flush_every=5,
    )

    flush_calls = 0
    orig_flush = addon._flush

    def _spy_flush() -> Path:
        nonlocal flush_calls
        flush_calls += 1
        return orig_flush()

    monkeypatch.setattr(addon, "_flush", _spy_flush)

    # 12 fast responses with flush_every=5 -> flushes only at #5 and #10 (NOT 12 times)
    for i in range(12):
        addon.response(_make_fake_flow(i))

    assert flush_calls == 2
    assert addon._dirty is True
    assert len(json.loads(save_file.read_text(encoding="utf-8"))) == 10

    # Time-based throttle: advance clock past flush_interval -> next response triggers flush
    clock["now"] += 11.0
    addon.response(_make_fake_flow(12))
    assert flush_calls == 3
    assert addon._dirty is False
    assert len(json.loads(save_file.read_text(encoding="utf-8"))) == 13

    # One more dirty flow flushed cleanly by done()
    addon.response(_make_fake_flow(13))
    assert flush_calls == 3
    addon.done()
    assert flush_calls == 4
    assert addon._dirty is False

    saved = json.loads(save_file.read_text(encoding="utf-8"))
    assert len(saved) == 14
    assert saved[0]["request_headers_all"] == [["Cookie", "a=1"], ["Cookie", "b=2"], ["X-Tag", "t1"]]
    assert list(save_file.parent.glob("*.tmp")) == []

    # Failed atomic replace cleans up .tmp and leaves _dirty=True
    addon.response(_make_fake_flow(14))
    monkeypatch.setattr(addon_mod.os, "replace", lambda *_a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        orig_flush()
    assert addon._dirty is True
    assert list(save_file.parent.glob("*.tmp")) == []


def _load_temp_module(tmp_path: Path, name: str, source: str) -> Any:
    path = tmp_path / f"{name}.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mitmproxy_capture_template_and_replay_preserve_multivalue_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    mitm = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_b3b_test")

    fake_mitmproxy = types.ModuleType("mitmproxy")
    shutdown_called: list[bool] = []
    fake_mitmproxy.http = types.SimpleNamespace(HTTPFlow=object)  # type: ignore[attr-defined]
    fake_mitmproxy.ctx = types.SimpleNamespace(  # type: ignore[attr-defined]
        log=types.SimpleNamespace(info=lambda *_a: None, warn=lambda *_a: None),
        master=types.SimpleNamespace(shutdown=lambda: shutdown_called.append(True)),
    )
    monkeypatch.setitem(sys.modules, "mitmproxy", fake_mitmproxy)

    # 1) Rendered ADDON_TEMPLATE throttles flushes and flushes cleanly in done()
    out_file = tmp_path / "tpl_flows.json"
    rendered_cap = mitm.ADDON_TEMPLATE.format(
        save_path=str(out_file),
        filter_host="",
        collect_body=True,
        max_body=1024,
    )
    cap_mod = _load_temp_module(tmp_path, "rendered_capture_addon_b3b", rendered_cap)
    cap_mod.FLUSH_EVERY = 4
    cap_mod.FLUSH_INTERVAL = 60.0
    tpl_flushes = 0
    orig_tpl_flush = cap_mod._flush

    def _spy_tpl_flush() -> None:
        nonlocal tpl_flushes
        tpl_flushes += 1
        orig_tpl_flush()

    cap_mod._flush = _spy_tpl_flush
    for i in range(6):
        cap_mod.response(_make_fake_flow(i))
    assert tpl_flushes == 1  # only at #4
    cap_mod.done()
    assert tpl_flushes == 2  # final flush for remaining 2 flows
    assert len(json.loads(out_file.read_text(encoding="utf-8"))) == 6

    # 2) Rendered REPLAY_ADDON clears stale headers BEFORE host/port assignment,
    # syncs Host header, drops Transfer-Encoding/Content-Length, and preserves multi-value headers
    captured_flows = [
        {
            "method": "POST",
            "url": "https://orig.test/submit",
            "host": "orig.test",
            "port": 443,
            "path": "/submit",
            "request_headers": {"Cookie": "b=2", "X-Multi": "v2", "Transfer-Encoding": "chunked"},
            "request_headers_all": [
                ["Host", "orig.test"],
                ["Content-Length", "999"],
                ["Transfer-Encoding", "chunked"],
                ["Cookie", "a=1"],
                ["Cookie", "b=2"],
                ["X-Multi", "v1"],
                ["X-Multi", "v2"],
            ],
            "request_body": "",
        }
    ]
    rendered_replay = mitm.REPLAY_ADDON.format(
        flows_json=json.dumps(captured_flows),
        target="https://staging.test:8443",
    )
    replay_mod = _load_temp_module(tmp_path, "rendered_replay_addon_b3b", rendered_replay)

    op_order: list[str] = []

    class _TrackingHeaders(_MultiHeaders):
        def clear(self) -> None:
            op_order.append("headers.clear")
            super().clear()

    class _TrackingRequest:
        def __init__(self, headers: _MultiHeaders) -> None:
            self.method = "GET"
            self.scheme = "http"
            self._host = "old"
            self._port = 80
            self.path = "/old"
            self.pretty_url = "https://staging.test:8443/submit"
            self.headers = headers
            self.content = b"STALE_BODY"

        @property
        def host(self) -> str:
            return self._host

        @host.setter
        def host(self, val: str) -> None:
            op_order.append("set.host")
            self._host = val

        @property
        def port(self) -> int:
            return self._port

        @port.setter
        def port(self, val: int) -> None:
            op_order.append("set.port")
            self._port = val

    stale_headers = _TrackingHeaders([("Authorization", "Bearer STALE"), ("X-Stale", "remove-me")])
    replay_flow = types.SimpleNamespace(request=_TrackingRequest(stale_headers))
    replay_mod.request(replay_flow)
    assert op_order.index("headers.clear") < op_order.index("set.host")
    assert op_order.index("headers.clear") < op_order.index("set.port")
    got_pairs = replay_flow.request.headers.items(multi=True)
    assert got_pairs == [
        ("Host", "staging.test:8443"),
        ("Cookie", "a=1"),
        ("Cookie", "b=2"),
        ("X-Multi", "v1"),
        ("X-Multi", "v2"),
    ]
    assert replay_flow.request.content == b""
    assert (replay_flow.request.scheme, replay_flow.request.host, replay_flow.request.port) == (
        "https",
        "staging.test",
        8443,
    )

    # Default port omits :443 in synced Host header
    rendered_replay_443 = mitm.REPLAY_ADDON.format(
        flows_json=json.dumps(captured_flows),
        target="https://staging.test",
    )
    replay_mod_443 = _load_temp_module(tmp_path, "rendered_replay_addon_443_b3b", rendered_replay_443)
    flow_443 = types.SimpleNamespace(request=_TrackingRequest(_MultiHeaders([("Host", "stale")])))
    replay_mod_443.request(flow_443)
    assert flow_443.request.headers["Host"] == "staging.test"

    # Second call finishes replay and calls ctx.master.shutdown()
    replay_mod.request(replay_flow)
    assert shutdown_called == [True]

    # 3) _replay_direct consumes request_headers_all, strips Transfer-Encoding, and joins multi-value headers per RFC 9110
    seen_requests: list[urllib.request.Request] = []

    class _FakeResp(io.BytesIO):
        status = 200
        headers = {"Content-Type": "text/plain"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 15):
            seen_requests.append(req)
            return _FakeResp(b"ok")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: _FakeOpener())
    rc = mitm._replay_direct(
        captured_flows,
        argparse.Namespace(target="https://staging.test:8443", timeout=5, max_body=1024, no_verify=False),
    )
    assert rc == 0
    capsys.readouterr()
    assert len(seen_requests) == 1
    sent_headers = {k.lower(): v for k, v in seen_requests[0].header_items()}
    assert sent_headers["cookie"] == "a=1; b=2"
    assert sent_headers["x-multi"] == "v1, v2"
    assert "host" not in sent_headers
    assert "content-length" not in sent_headers
    assert "transfer-encoding" not in sent_headers


# ---------------------------------------------------------------------------
# 3. fingerprint_cve_pipeline.py — cross-stage NVD rate limiting & offline cache
# ---------------------------------------------------------------------------


def test_fingerprint_cve_pipeline_enforces_cross_stage_nvd_rate_limit_and_offline_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fp_mod = load_script_module(
        "scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_b3b_test"
    )
    fp_mod.reset_nvd_rate_limiter()
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    clock = {"now": 1000.0}
    sleeps: list[float] = []
    events: list[tuple[str, float]] = []

    def _fake_sleep(secs: float) -> None:
        sleeps.append(round(secs, 3))
        clock["now"] += secs

    monkeypatch.setattr(fp_mod.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(fp_mod.time, "sleep", _fake_sleep)

    def _fake_search(fp, limit=20):
        events.append((f"search:{fp.product}", clock["now"]))
        clock["now"] += 0.2
        if fp.product == "geoserver":
            return [
                {"cve": {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "geoserver 2.25.1 remote code execution"}]}},
                {"cve": {"id": "CVE-2024-0002", "descriptions": [{"lang": "en", "value": "geoserver 2.25.1 rce"}]}},
            ]
        return [
            {"cve": {"id": "CVE-2024-0003", "descriptions": [{"lang": "en", "value": "geotools 31.1 sql injection"}]}},
        ]

    monkeypatch.setattr(fp_mod, "nvd_keyword_search", _fake_search)

    fps = [
        fp_mod.Fingerprint(product="geoserver", version="2.25.1"),
        fp_mod.Fingerprint(product="geotools", version="31.1"),
    ]
    candidates = fp_mod.collect_candidate_cves(fps, per_fp_limit=10, min_score=20)
    assert set(candidates) == {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}
    # Between search #1 and search #2: one sleep of 6.1s; no trailing sleep after search #2
    assert sleeps == [6.1]

    # Transition immediately into enrichment (0.5s elapsed since last NVD search)
    clock["now"] += 0.5
    cve_out = tmp_path / "cve"
    cve_out.mkdir()
    # Pre-populate cache for CVE-2024-0001 so it is skipped without hitting network or sleeping
    (cve_out / "CVE-2024-0001.json").write_text("{}", encoding="utf-8")

    def _fake_run(cmd: list[str], cwd: Path = ROOT) -> None:
        events.append((f"enrich:{cmd[2]}", clock["now"]))
        clock["now"] += 0.1

    monkeypatch.setattr(fp_mod, "run", _fake_run)
    enriched = fp_mod.enrich_cves(candidates, cve_out, max_cves=10, no_network=False)
    assert set(enriched) == {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}

    # Sleep #2 must bridge the search->enrichment boundary (6.1 - 0.5 = 5.6s),
    # and sleep #3 must space the two uncached enrichments by 6.1s.
    assert sleeps == [6.1, 5.6, 6.1]
    assert [name for name, _ in events] == [
        "search:geoserver",
        "search:geotools",
        "enrich:CVE-2024-0002",
        "enrich:CVE-2024-0003",
    ]
    # Verify actual monotonic delta across the search->enrichment boundary is >= 6.1s
    search_end_to_first_enrich = events[2][1] - (events[1][1] + 0.2)
    assert search_end_to_first_enrich >= 6.09

    # Offline mode (--no-network) loads cached CVE-*.json, sleeps 0 times, and writes pipeline artifacts
    fp_mod.reset_nvd_rate_limiter()
    sleeps.clear()
    offline_cmds: list[list[str]] = []
    monkeypatch.setattr(fp_mod, "run", lambda cmd, cwd=ROOT: offline_cmds.append(list(cmd)))

    fp_file = tmp_path / "fingerprints.json"
    fp_file.write_text(json.dumps({"fingerprints": [{"product": "geoserver", "version": "2.25.1"}]}), encoding="utf-8")
    pipe_out = tmp_path / "pipeline-out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "fingerprint_cve_pipeline.py",
            "--fingerprints",
            str(fp_file),
            "--cve-out",
            str(cve_out),
            "--graph-out",
            str(tmp_path / "graph"),
            "--chain-out",
            str(tmp_path / "chain"),
            "--pipeline-out",
            str(pipe_out),
            "--no-network",
        ],
    )
    assert fp_mod.main() == 0
    assert sleeps == []
    assert any("cve_graph.py" in " ".join(c) for c in offline_cmds)
    assert any("cve_chain_planner.py" in " ".join(c) for c in offline_cmds)
    assert list(pipe_out.glob("fingerprint_cve_*.json"))
    assert list(pipe_out.glob("fingerprint_cve_*.md"))


# ---------------------------------------------------------------------------
# 4. PowerShell scripts & static exporters (IDA / Ghidra)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_install_tools_ps1_ast_git_clone_resilience_gobuster_and_maven(tmp_path: Path) -> None:
    ps1_path = ROOT / "scripts" / "misc" / "install_tools.ps1"
    src_text = ps1_path.read_text(encoding="utf-8-sig")
    assert "3.9.9" not in src_text, "hardcoded Maven 3.9.9 URL must be removed"
    assert "archive.apache.org/dist/maven/maven-3/" in src_text
    assert "apache-maven-*\\bin\\mvn.cmd" in src_text

    # Pre-create a valid jwt_tool dir so it succeeds AFTER a simulated failing dirsearch clone
    tools_dir = tmp_path / "tools"
    jwt_dir = tools_dir / "ctf-website" / "jwt_tool"
    jwt_dir.mkdir(parents=True)
    (jwt_dir / "jwt_tool.py").write_text("print('jwt')\n", encoding="utf-8")

    runner = tmp_path / "verify_install_tools.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null; $errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{ps1_path}' -Raw",
                "foreach ($fn in @('Invoke-NativeQuiet','Invoke-GitClone','New-ToolBat','Install-Dirsearch','Install-JwtTool','Select-LatestMavenVersionFromHtml')) {",
                "  $m = [regex]::Match($src, ('(?s)function ' + [regex]::Escape($fn) + ' \\{.*?\\r?\\n\\}'))",
                "  if (-not $m.Success) { throw \"Missing function: $fn\" }",
                "  Invoke-Expression $m.Value",
                "}",
                f"$toolsDir = '{tools_dir}'",
                # Simulate git failing during dirsearch clone; batch MUST continue into Install-JwtTool
                "function Invoke-NativeQuiet { param([string]$Command, [string[]]$Arguments = @()) return 128 }",
                "Install-Dirsearch 3>$null",
                "if (Test-Path (Join-Path $toolsDir 'bin\\dirsearch.bat')) { throw 'dirsearch.bat should not be created after failed clone' }",
                "Install-JwtTool",
                "if (-not (Test-Path (Join-Path $toolsDir 'bin\\jwt_tool.bat'))) { throw 'jwt_tool.bat should succeed after earlier failed clone' }",
                # New-ToolBat with nonexistent target must warn and skip without throwing
                "New-ToolBat -Name 'missing_tool' -Target (Join-Path $toolsDir 'does-not-exist.py') 3>$null",
                # Gobuster + GoTools release asset regex must match both GoReleaser x86_64 and amd64 conventions
                "$zipPat = '(?i)^gobuster(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\\.zip$'",
                "foreach ($asset in @('gobuster_Windows_x86_64.zip','gobuster_3.8.2_Windows_x86_64.zip','gobuster_3.6.0_windows_amd64.zip')) {",
                "  if ($asset -notmatch $zipPat) { throw \"Gobuster asset did not match: $asset\" }",
                "}",
                "$ffufPat = '(?i)^ffuf(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\\.zip$'",
                "if ('ffuf_2.1.0_windows_amd64.zip' -notmatch $ffufPat) { throw 'ffuf asset did not match' }",
                # Select-LatestMavenVersionFromHtml picks highest natural version (3.10.3 > 3.9.16 > 3.9.9)
                "$html = '<a href=\"3.9.9/\">3.9.9/</a><a href=\"3.9.16/\">3.9.16/</a><a href=\"3.10.3/\">3.10.3/</a>'",
                "$picked = Select-LatestMavenVersionFromHtml -Html $html",
                "if ($picked -ne '3.10.3') { throw \"Wrong maven version: $picked\" }",
                "$fb = Select-LatestMavenVersionFromHtml -Html '' -Fallback '3.9.11'",
                "if ($fb -ne '3.9.11') { throw \"Wrong maven fallback: $fb\" }",
                "Write-Output 'INSTALL_TOOLS_P2_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "INSTALL_TOOLS_P2_OK" in proc.stdout


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_scan_re_tools_ps1_ast_dynamic_build_tools_and_ida_detection(tmp_path: Path) -> None:
    scan_ps1 = ROOT / "tools" / "scan-re-tools.ps1"
    src_text = scan_ps1.read_text(encoding="utf-8-sig")
    assert "37.0.0" not in src_text, "hardcoded build-tools\\37.0.0 must be removed"
    assert "build-tools\\*\\aapt2.exe" in src_text
    assert "REVERSELAB_IDA_EXE" in src_text
    assert "IDA_HOME" in src_text

    # Build synthetic Android SDK build-tools versions + IDA 8.4 & 9.1 installations
    sdk_root = tmp_path / "AndroidSdk"
    for ver in ("35.0.0", "36.2.0"):
        bt = sdk_root / "build-tools" / ver
        bt.mkdir(parents=True)
        for tool_name in ("aapt2.exe", "apksigner.bat", "zipalign.exe", "d8.bat", "dexdump.exe"):
            (bt / tool_name).write_text("stub\n", encoding="ascii")

    pf_dir = tmp_path / "ProgramFiles"
    ida84 = pf_dir / "IDA Pro 8.4"
    ida91 = pf_dir / "IDA Professional 9.1"
    ida84.mkdir(parents=True)
    ida91.mkdir(parents=True)
    (ida84 / "ida64.exe").write_text("stub\n", encoding="ascii")
    (ida84 / "ida.exe").write_text("stub\n", encoding="ascii")
    (ida91 / "ida.exe").write_text("stub\n", encoding="ascii")

    ida_override = tmp_path / "custom-ida" / "idat64.exe"
    ida_override.parent.mkdir(parents=True)
    ida_override.write_text("stub\n", encoding="ascii")

    runner = tmp_path / "verify_scan_re_tools.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null; $errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{scan_ps1}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{scan_ps1}' -Raw",
                "foreach ($fn in @('Get-NaturalSortKey','Get-FileVersion','Get-IdaCandidatePaths','Resolve-ToolPath')) {",
                "  $m = [regex]::Match($src, ('(?s)function ' + [regex]::Escape($fn) + ' \\{.*?\\r?\\n\\}'))",
                "  if (-not $m.Success) { throw \"Missing function: $fn\" }",
                "  Invoke-Expression $m.Value",
                "}",
                # Dynamic Android build-tools discovers 36.2.0 over 35.0.0 for all 5 tools
                "foreach ($name in @('aapt2.exe','apksigner.bat','zipalign.exe','d8.bat','dexdump.exe')) {",
                f"  $hit = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{sdk_root}\\build-tools\\*\\' + $name); Commands = @() }})",
                "  $norm = ($hit.Path -replace '\\\\', '/')",
                "  if (-not $hit.Found -or $norm -notlike '*/36.2.0/*') { throw \"Wrong build-tools hit for $name : $($hit.Path)\" }",
                "}",
                # IDA 9.1 (ida.exe) beats IDA 8.4 (ida64.exe) via natural version sort
                f"$cands91 = Get-IdaCandidatePaths -IdaExeOverride '' -IdaHome '' -IdaDir '' -ProgramFilesDirs @('{pf_dir}') -RepoRoot '{tmp_path}' -SkipRegistry",
                "$hit91 = Resolve-ToolPath ([pscustomobject]@{ Candidates = $cands91; Commands = @() })",
                "$norm91 = ($hit91.Path -replace '\\\\', '/')",
                "if (-not $hit91.Found -or $norm91 -notlike '*IDA Professional 9.1/ida.exe') { throw \"Expected IDA 9.1 ida.exe, got: $($hit91.Path)\" }",
                # REVERSELAB_IDA_EXE override takes top priority
                f"$candsOv = Get-IdaCandidatePaths -IdaExeOverride '{ida_override}' -IdaHome '' -IdaDir '' -ProgramFilesDirs @('{pf_dir}') -RepoRoot '{tmp_path}' -SkipRegistry",
                "$hitOv = Resolve-ToolPath ([pscustomobject]@{ Candidates = $candsOv; Commands = @() })",
                "$normOv = ($hitOv.Path -replace '\\\\', '/')",
                "if (-not $hitOv.Found -or $normOv -notlike '*custom-ida/idat64.exe') { throw \"Expected override idat64.exe, got: $($hitOv.Path)\" }",
                "Write-Output 'SCAN_RE_TOOLS_P2_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "SCAN_RE_TOOLS_P2_OK" in proc.stdout


def test_ida_export_summary_bounds_string_xrefs_and_skips_thunk_external_decompile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = load_script_module("scripts/_shared/ida/export_summary.py", "ida_export_b3b_test")

    FUNC_THUNK = 0x80
    SEG_XTRN = 1

    class _Func:
        def __init__(self, start_ea: int, flags: int = 0) -> None:
            self.start_ea = start_ea
            self.flags = flags

    class _Seg:
        def __init__(self, start_ea: int, end_ea: int, seg_type: int = 0) -> None:
            self.start_ea = start_ea
            self.end_ea = end_ea
            self.type = seg_type
            self.perm = 5

    class _Xref:
        def __init__(self, frm: int, to: int) -> None:
            self.frm = frm
            self.to = to
            self.type = 1
            self.iscode = True

    class _StrItem:
        def __init__(self, ea: int, text: str) -> None:
            self.ea = ea
            self._text = text
            self.length = len(text)

        def __str__(self) -> str:
            return self._text

    string_eas = [0x500000 + i * 0x10 for i in range(20)]
    exported_string_eas = set(string_eas[:3])

    class _Strings:
        def setup(self, **_kw: Any) -> None:
            return None

        def __iter__(self):
            return iter(_StrItem(ea, f"str_{i}") for i, ea in enumerate(string_eas))

    func_map = {
        0x401000: _Func(0x401000, flags=0),
        0x401100: _Func(0x401100, flags=FUNC_THUNK),
        0x401200: _Func(0x401200, flags=0),
    }
    seg_map = {
        0x401000: _Seg(0x401000, 0x4010FF, seg_type=0),
        0x401100: _Seg(0x401100, 0x4011FF, seg_type=0),
        0x401200: _Seg(0x401200, 0x4012FF, seg_type=SEG_XTRN),
    }

    xref_queries: list[int] = []
    decompiled_eas: list[int] = []

    def _xrefs_to(ea: int, flags: int = 0):
        xref_queries.append(ea)
        if ea in string_eas and ea not in exported_string_eas:
            raise AssertionError(f"XrefsTo must not scan strings beyond string_limit: {hex(ea)}")
        if ea == string_eas[0]:
            # Generator yielding 500 xrefs to verify xref_scan_limit stops early
            return (_Xref(0x401000 + idx, ea) for idx in range(500))
        return []

    ida_auto = types.ModuleType("ida_auto")
    ida_auto.auto_wait = lambda: True  # type: ignore[attr-defined]
    ida_bytes = types.ModuleType("ida_bytes")
    ida_bytes.get_flags = lambda ea: 1  # type: ignore[attr-defined]
    ida_bytes.is_code = lambda flags: True  # type: ignore[attr-defined]
    ida_bytes.is_loaded = lambda ea: True  # type: ignore[attr-defined]
    ida_funcs = types.ModuleType("ida_funcs")
    ida_funcs.FUNC_THUNK = FUNC_THUNK  # type: ignore[attr-defined]
    ida_funcs.get_func = lambda ea: func_map.get(ea)  # type: ignore[attr-defined]
    ida_funcs.get_func_name = lambda ea: f"fn_{ea:x}"  # type: ignore[attr-defined]
    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_get_procname = lambda: "metapc"  # type: ignore[attr-defined]
    ida_ida.inf_is_64bit = lambda: True  # type: ignore[attr-defined]
    ida_ida.inf_is_32bit_exactly = lambda: False  # type: ignore[attr-defined]
    ida_ida.inf_get_min_ea = lambda: 0x400000  # type: ignore[attr-defined]
    ida_ida.inf_get_max_ea = lambda: 0x600000  # type: ignore[attr-defined]
    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_kernwin.get_kernel_version = lambda: "9.0"  # type: ignore[attr-defined]
    ida_lines = types.ModuleType("ida_lines")
    ida_lines.tag_remove = lambda text: text  # type: ignore[attr-defined]
    ida_loader = types.ModuleType("ida_loader")
    ida_loader.get_file_type_name = lambda: "PE"  # type: ignore[attr-defined]
    ida_nalt = types.ModuleType("ida_nalt")
    ida_nalt.STRTYPE_C = 0  # type: ignore[attr-defined]
    ida_nalt.STRTYPE_C_16 = 1  # type: ignore[attr-defined]
    ida_nalt.get_import_module_qty = lambda: 0  # type: ignore[attr-defined]
    ida_nalt.get_import_module_name = lambda idx: ""  # type: ignore[attr-defined]
    ida_nalt.enum_import_names = lambda idx, cb: None  # type: ignore[attr-defined]
    ida_nalt.get_imagebase = lambda: 0x400000  # type: ignore[attr-defined]
    ida_segment = types.ModuleType("ida_segment")
    ida_segment.SEG_XTRN = SEG_XTRN  # type: ignore[attr-defined]
    ida_segment.SEGPERM_READ = 4  # type: ignore[attr-defined]
    ida_segment.SEGPERM_WRITE = 2  # type: ignore[attr-defined]
    ida_segment.SEGPERM_EXEC = 1  # type: ignore[attr-defined]
    ida_segment.getseg = lambda ea: seg_map.get(ea)  # type: ignore[attr-defined]
    ida_segment.get_segm_name = lambda seg: f".seg_{seg.start_ea:x}"  # type: ignore[attr-defined]
    idautils = types.ModuleType("idautils")
    idautils.Strings = _Strings  # type: ignore[attr-defined]
    idautils.Functions = lambda: list(func_map.keys())  # type: ignore[attr-defined]
    idautils.Segments = lambda: list(seg_map.keys())  # type: ignore[attr-defined]
    idautils.Chunks = lambda ea: [(ea, ea + 0x10)]  # type: ignore[attr-defined]
    idautils.FuncItems = lambda ea: [ea]  # type: ignore[attr-defined]
    idautils.XrefsTo = _xrefs_to  # type: ignore[attr-defined]
    idautils.XrefsFrom = lambda ea, flags=0: []  # type: ignore[attr-defined]
    idc = types.ModuleType("idc")
    idc.get_type = lambda ea: ""  # type: ignore[attr-defined]
    ida_hexrays = types.ModuleType("ida_hexrays")
    ida_hexrays.init_hexrays_plugin = lambda: True  # type: ignore[attr-defined]
    ida_hexrays.decompile = lambda ea: (decompiled_eas.append(ea) or f"void fn_{ea:x}() {{}}")  # type: ignore[attr-defined]

    for name, mod in {
        "ida_auto": ida_auto,
        "ida_bytes": ida_bytes,
        "ida_funcs": ida_funcs,
        "ida_ida": ida_ida,
        "ida_kernwin": ida_kernwin,
        "ida_lines": ida_lines,
        "ida_loader": ida_loader,
        "ida_nalt": ida_nalt,
        "ida_segment": ida_segment,
        "idautils": idautils,
        "idc": idc,
        "ida_hexrays": ida_hexrays,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    result = exporter.export(
        {
            "target": str(tmp_path / "big.exe"),
            "sha256": "e" * 64,
            "run_id": "run-b3b",
            "output": str(tmp_path / "out.json"),
            "analysis_timeout_seconds": 60,
            "function_limit": 10,
            "string_limit": 3,
            "import_limit": 10,
            "xref_scan_limit": 64,
        }
    )

    assert result["strings_total"] == 20
    assert result["strings_returned"] == 3
    assert result["strings"][0]["reference_count"] == 64
    assert len(result["strings"][0]["xrefs"]) == 32
    assert set(ea for ea in xref_queries if ea in string_eas) == exported_string_eas

    # Hex-Rays decompile MUST only run on normal functions (skipped for thunk and external)
    assert decompiled_eas == [0x401000]
    by_entry = {f["entry"]: f for f in result["functions"]}
    assert by_entry["0x401000"]["decompile"]["status"] == "ok"
    assert by_entry["0x401100"]["thunk"] is True
    assert by_entry["0x401100"]["decompile"] == {
        "status": "skipped",
        "preview": "",
        "reason": "external_or_thunk",
    }
    assert by_entry["0x401200"]["external"] is True
    assert by_entry["0x401200"]["decompile"] == {
        "status": "skipped",
        "preview": "",
        "reason": "external_or_thunk",
    }


def test_ghidra_export_summary_java_guards_null_addresses() -> None:
    java_path = ROOT / "scripts" / "_shared" / "ghidra" / "ReverseLabExportSummary.java"
    src = java_path.read_text(encoding="utf-8")

    # Brace balance sanity check
    assert src.count("{") == src.count("}")

    # getAddress() return value must be null-checked before refs.getReferencesTo(stringAddress)
    assert re.search(
        r"Address\s+stringAddress\s*=.*?getAddressFactory\(\)\.getAddress\(.*?\);\s*"
        r"if\s*\(\s*stringAddress\s*!=\s*null\s*\)\s*\{\s*"
        r"ReferenceIterator\s+iter\s*=\s*refs\.getReferencesTo\(stringAddress\);",
        src,
        re.S,
    )
    # Imports xref loop must also null-check symbol.getAddress()
    assert re.search(
        r"Address\s+symbolAddress\s*=\s*symbol\.getAddress\(\);\s*"
        r"if\s*\(\s*symbolAddress\s*!=\s*null\s*\)\s*\{\s*"
        r"ReferenceIterator\s+iter\s*=\s*refs\.getReferencesTo\(symbolAddress\);",
        src,
        re.S,
    )


# ---------------------------------------------------------------------------
# 5. proxy_pool.py — scheme-less URL writeback & missing httpx[socks] handling
# ---------------------------------------------------------------------------


def test_proxy_pool_cmd_validate_normalizes_schemeless_url_writeback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_b3b_writeback")

    pool_file = tmp_path / "pool_state.json"
    pool_file.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_pool_state.v1",
                "proxies": [
                    {"url": "1.2.3.4:8080"},
                    {"url": "5.6.7.8:9090", "protocol": "http", "host": "5.6.7.8", "port": 9090},
                    {"url": "[::1]:8080"},
                ],
                "cursor": 0,
                "updated": 0.0,
            }
        ),
        encoding="utf-8",
    )

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def _fake_build_opener(*handlers: object):
        proxy_handler = next(h for h in handlers if isinstance(h, urllib.request.ProxyHandler))
        proxy_url = proxy_handler.proxies["http"]

        class _Opener:
            def open(self, req: urllib.request.Request, timeout: float = 8.0):
                if "5.6.7.8:9090" in proxy_url:
                    raise OSError("connection refused")
                return _FakeResp(b'{"origin":"198.51.100.1"}')

        return _Opener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)

    rc = pp.main(
        [
            "validate",
            "--pool",
            str(pool_file),
            "--test-url",
            "https://httpbin.org/ip",
            "--concurrency",
            "2",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    saved = json.loads(pool_file.read_text(encoding="utf-8"))
    by_url = {entry["url"]: entry for entry in saved["proxies"]}
    assert set(by_url) == {
        "http://1.2.3.4:8080",
        "http://5.6.7.8:9090",
        "http://[::1]:8080",
    }
    assert by_url["http://1.2.3.4:8080"]["latency_ms"] > 0
    assert by_url["http://1.2.3.4:8080"]["last_checked"] > 0
    assert by_url["http://1.2.3.4:8080"]["failures"] == 0
    assert by_url["http://[::1]:8080"]["latency_ms"] > 0
    assert by_url["http://[::1]:8080"]["last_checked"] > 0
    assert by_url["http://5.6.7.8:9090"]["latency_ms"] == 0
    assert by_url["http://5.6.7.8:9090"]["failures"] == 1
    assert by_url["http://5.6.7.8:9090"]["last_failure"] > 0

    # cmd_fetch also deduplicates against legacy scheme-less entries in pool_state.json
    legacy_pool = tmp_path / "legacy_pool.json"
    legacy_pool.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_pool_state.v1",
                "proxies": [{"url": "1.2.3.4:8080"}],
                "cursor": 0,
                "updated": 0.0,
            }
        ),
        encoding="utf-8",
    )
    sources_file = tmp_path / "sources.json"
    sources_file.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_sources.v1",
                "sources": [{"id": "s1", "type": "inline", "proxies": ["1.2.3.4:8080", "9.9.9.9:8080"]}],
            }
        ),
        encoding="utf-8",
    )
    assert pp.main(["fetch", "--sources", str(sources_file), "--pool", str(legacy_pool)]) == 0
    capsys.readouterr()
    fetched_pool = json.loads(legacy_pool.read_text(encoding="utf-8"))
    assert len(fetched_pool["proxies"]) == 2


@pytest.mark.parametrize("missing_pkg", ["httpx", "socksio"])
def test_proxy_pool_socks_missing_dependency_warns_without_incrementing_failures_or_evicting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, missing_pkg: str
) -> None:
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", f"proxy_pool_b3b_socks_{missing_pkg}")

    def _forbid_urllib(*args: object, **kwargs: object) -> None:
        raise AssertionError("SOCKS validation must never call urllib")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid_urllib)
    if missing_pkg == "socksio":
        fake_httpx = types.ModuleType("httpx")
        monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setitem(sys.modules, missing_pkg, None)

    # _validate_socks_proxy explicitly requires both httpx and socksio
    proxy_user = "alice"
    auth_marker = "tok_" + "987654"
    socks_proxy = pp.Proxy(
        url=f"socks5://{proxy_user}:{auth_marker}@127.0.0.1:1080",
        latency_ms=42.0,
        failures=2,
    )
    with pytest.raises(pp._MissingDependencyError, match=r"httpx\[socks\]"):
        pp._validate_socks_proxy(socks_proxy, "https://httpbin.org/ip", 5.0)
    assert issubclass(pp._MissingDependencyError, RuntimeError)

    # validate_proxy warns, resets latency_ms to 0 (not alive), does NOT increment failures,
    # and does NOT leak proxy credentials to stderr.
    checked = pp.validate_proxy(socks_proxy, "https://httpbin.org/ip", 5.0)
    err_out = capsys.readouterr().err
    assert checked.latency_ms == 0
    assert checked.alive is False
    assert checked.failures == 2
    assert "httpx[socks]" in err_out
    assert auth_marker not in err_out

    # Repeated cmd_validate runs must NOT evict SOCKS proxies when httpx[socks] is absent
    pool_file = tmp_path / f"socks_pool_{missing_pkg}.json"
    pool_file.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_pool_state.v1",
                "proxies": [
                    {
                        "url": "socks5://127.0.0.1:1080",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 1080,
                        "latency_ms": 15.0,
                        "failures": 2,
                    }
                ],
                "cursor": 0,
                "updated": 0.0,
            }
        ),
        encoding="utf-8",
    )

    for _ in range(4):
        rc = pp.main(
            [
                "validate",
                "--pool",
                str(pool_file),
                "--test-url",
                "https://httpbin.org/ip",
                "--concurrency",
                "1",
            ]
        )
        assert rc == 0
        run_err = capsys.readouterr().err
        assert "httpx[socks]" in run_err

    saved = json.loads(pool_file.read_text(encoding="utf-8"))
    assert len(saved["proxies"]) == 1
    assert saved["proxies"][0]["url"] == "socks5://127.0.0.1:1080"
    assert saved["proxies"][0]["latency_ms"] == 0
    assert saved["proxies"][0]["failures"] == 2


def test_proxy_pool_socks_real_network_failure_still_increments_and_evicts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_b3b_socks_real_fail")

    class _FailingClient:
        def __init__(self, **kwargs: object) -> None:
            pass

        def __enter__(self) -> _FailingClient:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def get(self, url: str, headers: dict[str, str] | None = None):
            raise OSError("socks handshake failed")

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FailingClient  # type: ignore[attr-defined]
    fake_socksio = types.ModuleType("socksio")
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setitem(sys.modules, "socksio", fake_socksio)

    pool_file = tmp_path / "socks_fail_pool.json"
    pool_file.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_pool_state.v1",
                "proxies": [
                    {
                        "url": "socks5://127.0.0.1:1080",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 1080,
                        "latency_ms": 0.0,
                        "failures": 2,
                    }
                ],
                "cursor": 0,
                "updated": 0.0,
            }
        ),
        encoding="utf-8",
    )

    rc = pp.main(
        [
            "validate",
            "--pool",
            str(pool_file),
            "--test-url",
            "https://httpbin.org/ip",
            "--concurrency",
            "1",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    # Genuine failure reaches failures == 3 and evicts the dead SOCKS proxy
    saved = json.loads(pool_file.read_text(encoding="utf-8"))
    assert saved["proxies"] == []
