"""Regression tests for mitmproxy_capture and capture_addon throttled flush and multi-value headers."""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import sys
import types
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from conftest import load_script_module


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


def test_mitmproxy_capture_ipv6_replay_url_negative_max_body_and_non_dict_flows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    mitm = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_b19_test")

    # Bare IPv6 hosts are bracketed properly in fallback replay URLs
    assert mitm._build_replay_url("", {"host": "::1", "port": 8080, "path": "/api"}) == "http://[::1]:8080/api"
    assert mitm._build_replay_url("", {"host": "::1", "port": 443, "path": "/api"}) == "https://[::1]/api"

    # Rendered ADDON_TEMPLATE clamps negative max_body to 0 instead of slicing s[:-1]
    fake_mitmproxy = types.ModuleType("mitmproxy")
    fake_mitmproxy.http = types.SimpleNamespace(HTTPFlow=object)  # type: ignore[attr-defined]
    fake_mitmproxy.ctx = types.SimpleNamespace(  # type: ignore[attr-defined]
        log=types.SimpleNamespace(info=lambda *_a: None, warn=lambda *_a: None),
    )
    monkeypatch.setitem(sys.modules, "mitmproxy", fake_mitmproxy)
    rendered = mitm.ADDON_TEMPLATE.format(
        save_path=str(tmp_path / "cap.json"),
        filter_host="",
        collect_body=True,
        max_body=-1,
    )
    cap_mod = _load_temp_module(tmp_path, "rendered_cap_neg_b19", rendered)
    assert cap_mod._trim(b"hello world") == ""

    # cmd_replay skips non-dict entries in flows JSON without crashing
    flows_file = tmp_path / "flows.json"
    flows_file.write_text(
        json.dumps([None, "bad", {"method": "GET", "url": "http://198.51.100.1/ok"}]),
        encoding="utf-8",
    )
    seen_urls: list[str] = []

    class _FakeResp(io.BytesIO):
        status = 200
        headers = {"Content-Type": "text/plain"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 15):
            seen_urls.append(req.full_url)
            return _FakeResp(b"ok")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: _FakeOpener())
    rc = mitm.main(["replay", "-f", str(flows_file), "--direct"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "skipped 2 non-object" in captured.err
    assert seen_urls == ["http://198.51.100.1/ok"]

