"""P0 security regression tests for tools/proxy_pool/test_proxy.py."""

from __future__ import annotations

import io
import json
import sys
import types
import urllib.error
import urllib.request

import pytest

from conftest import load_script_module
from reverselab_core.http_safety import SafeRedirectHandler

test_proxy_mod = load_script_module("tools/proxy_pool/test_proxy.py", "test_proxy_p0_mod")


class _FakeUrllibResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> _FakeUrllibResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def test_http_proxy_handler_maps_both_http_and_https(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP/HTTPS proxy config must populate both http and https keys and wire SafeRedirectHandler."""
    handler = test_proxy_mod._urllib_proxy_handler("http://127.0.0.1:8080")
    assert handler.proxies == {
        "http": "http://127.0.0.1:8080",
        "https": "http://127.0.0.1:8080",
    }

    https_handler = test_proxy_mod._urllib_proxy_handler("https://user:pass@127.0.0.1:8443")
    assert https_handler.proxies == {
        "http": "https://user:pass@127.0.0.1:8443",
        "https": "https://user:pass@127.0.0.1:8443",
    }

    bare_handler = test_proxy_mod._urllib_proxy_handler("127.0.0.1:8080")
    assert bare_handler.proxies == {
        "http": "http://127.0.0.1:8080",
        "https": "http://127.0.0.1:8080",
    }

    captured_handlers: list[object] = []

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 0.0) -> _FakeUrllibResponse:
            assert req.full_url == "https://httpbin.org/ip"
            return _FakeUrllibResponse(
                json.dumps({"origin": "203.0.113.10"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )

    def _fake_build_opener(*handlers: object) -> _FakeOpener:
        captured_handlers.extend(handlers)
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)

    res = test_proxy_mod.test_proxy("http://127.0.0.1:8080", "https://httpbin.org/ip")
    assert res["ok"] is True
    assert res["exit_ip"] == "203.0.113.10"
    # httpbin.org/ip does not echo request headers, so anon_level must stay unknown (not elite).
    assert res["anon_level"] == "unknown"

    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {
        "http": "http://127.0.0.1:8080",
        "https": "http://127.0.0.1:8080",
    }
    assert any(isinstance(h, SafeRedirectHandler) for h in captured_handlers)


@pytest.mark.parametrize(
    "proxy_url",
    [
        "socks4://127.0.0.1:1080",
        "socks5://127.0.0.1:1080",
        "socks5h://127.0.0.1:1080",
    ],
)
@pytest.mark.parametrize("missing_pkg", ["httpx", "socksio"])
def test_socks_proxy_never_falls_back_to_urllib_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    proxy_url: str,
    missing_pkg: str,
) -> None:
    """SOCKS proxies must never touch urllib and must fail-closed when httpx/socksio is missing."""

    def _forbid_urllib(*args: object, **kwargs: object) -> None:
        raise AssertionError("SOCKS proxy must never call urllib directly")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid_urllib)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_urllib)
    monkeypatch.setitem(sys.modules, missing_pkg, None)

    with pytest.raises(ValueError, match="does not support"):
        test_proxy_mod._urllib_proxy_handler(proxy_url)

    res = test_proxy_mod.test_proxy(proxy_url, "https://httpbin.org/ip")
    assert res["ok"] is False
    assert res["exit_ip"] is None
    assert "httpx[socks]" in (res["error"] or "")


def test_socks5_routes_strictly_through_httpx_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """When httpx + socksio are present, SOCKS5 runs via httpx.Client(proxy=..., trust_env=False)."""

    def _forbid_urllib(*args: object, **kwargs: object) -> None:
        raise AssertionError("SOCKS proxy must never call urllib")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid_urllib)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_urllib)

    recorded: dict[str, object] = {}

    class _FakeResp:
        text = json.dumps({"origin": "198.51.100.7"})
        headers = {"Content-Type": "application/json"}

        def raise_for_status(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, **kwargs: object) -> None:
            recorded["init"] = kwargs

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResp:
            recorded["url"] = url
            recorded["headers"] = headers
            return _FakeResp()

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FakeClient  # type: ignore[attr-defined]
    fake_socksio = types.ModuleType("socksio")
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setitem(sys.modules, "socksio", fake_socksio)

    res = test_proxy_mod.test_proxy("socks5://127.0.0.1:1080", "https://httpbin.org/ip", timeout=5.0)
    assert res["ok"] is True
    assert res["exit_ip"] == "198.51.100.7"
    assert res["anon_level"] == "unknown"
    assert recorded["url"] == "https://httpbin.org/ip"
    init_kwargs = recorded["init"]
    assert isinstance(init_kwargs, dict)
    assert init_kwargs["proxy"] == "socks5://127.0.0.1:1080"
    assert init_kwargs["trust_env"] is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "file:///C:/Windows/win.ini",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/resource",
        "http://",
        "",
    ],
)
def test_non_http_or_invalid_test_url_is_rejected_before_network(
    monkeypatch: pytest.MonkeyPatch, bad_url: str
) -> None:
    """Non-HTTP(S) and malformed test_url values must fail before constructing any client."""

    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("network path must not execute for rejected test_url")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid)
    monkeypatch.setattr(test_proxy_mod, "_test_socks_proxy", _forbid)

    res = test_proxy_mod.test_proxy("http://127.0.0.1:8080", bad_url)
    assert res["ok"] is False
    assert res["error"]
    if bad_url not in ("http://",):
        assert "unsupported URL scheme" in res["error"]


@pytest.mark.parametrize("bad_proxy", ["ftp://127.0.0.1:21", "file:///tmp/x", "http://", ""])
def test_unsupported_proxy_scheme_fails_closed(
    monkeypatch: pytest.MonkeyPatch, bad_proxy: str
) -> None:
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("network path must not execute for unsupported proxy")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid)
    monkeypatch.setattr(test_proxy_mod, "_test_socks_proxy", _forbid)

    res = test_proxy_mod.test_proxy(bad_proxy, "https://httpbin.org/ip")
    assert res["ok"] is False
    assert res["error"]


def test_anon_level_inference_requires_observable_evidence() -> None:
    # Plain IP endpoint without echoed headers -> unknown (not elite)
    assert (
        test_proxy_mod._infer_anon_level(
            {"Content-Type": "application/json"},
            json.dumps({"origin": "203.0.113.5"}),
            "203.0.113.5",
        )
        == "unknown"
    )
    # Multi-IP origin implies X-Forwarded-For leakage -> transparent
    assert (
        test_proxy_mod._infer_anon_level(
            {"Content-Type": "application/json"},
            json.dumps({"origin": "198.51.100.1, 203.0.113.5"}),
            "198.51.100.1, 203.0.113.5",
        )
        == "transparent"
    )
    # Header-echoing endpoint with clean headers -> elite
    assert (
        test_proxy_mod._infer_anon_level(
            {"Content-Type": "application/json"},
            json.dumps({"headers": {"Host": "httpbin.org", "User-Agent": "ReverseLab-ProxyTest/1.0"}}),
            None,
        )
        == "elite"
    )
    # Header-echoing endpoint exposing X-Forwarded-For -> transparent
    assert (
        test_proxy_mod._infer_anon_level(
            {},
            json.dumps({"headers": {"Host": "httpbin.org", "X-Forwarded-For": "198.51.100.1"}}),
            None,
        )
        == "transparent"
    )
    # Header-echoing endpoint exposing Via (without client IP) -> anonymous
    assert (
        test_proxy_mod._infer_anon_level(
            {},
            json.dumps({"headers": {"Host": "httpbin.org", "Via": "1.1 proxy.local"}}),
            None,
        )
        == "anonymous"
    )


def test_safe_redirect_handler_blocks_file_scheme_redirect() -> None:
    handler = SafeRedirectHandler()
    req = urllib.request.Request("http://example.com/start")
    with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")  # type: ignore[arg-type]


def test_proxy_pool_socks5h_ipv6_invalid_port_empty_test_url_and_streaming(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_p1_extra")

    # socks5h recognized as SOCKS; IPv6 scheme-less preserves brackets; invalid port raises ValueError
    assert pp.Proxy(url="socks5h://127.0.0.1:1080").is_socks is True
    ipv6_proxy = pp.Proxy(url="[::1]:8080")
    assert ipv6_proxy.url == "http://[::1]:8080"
    assert ipv6_proxy.host == "::1" and ipv6_proxy.port == 8080
    with pytest.raises(ValueError, match="invalid proxy port"):
        pp.Proxy(url="http://127.0.0.1:notaport")
    assert test_proxy_mod.test_proxy("http://127.0.0.1:notaport", "https://httpbin.org/ip")["ok"] is False

    # fetch_inline_source skips malformed entries instead of crashing
    loaded = pp.fetch_inline_source({"id": "mix", "proxies": ["http://127.0.0.1:abc", "127.0.0.1:8080"]})
    assert len(loaded) == 1 and loaded[0].url == "http://127.0.0.1:8080"

    # Empty test_url in merged sources config falls back to DEFAULT_TEST_URL; --concurrency 0 rejected
    sources_cfg = tmp_path / "sources.json"
    pool_file = tmp_path / "pool.json"
    sources_cfg.write_text(
        json.dumps(
            {
                "schema": "reverselab.proxy_sources.v1",
                "test_url": "",
                "sources": [{"id": "s1", "type": "inline", "proxies": ["http://127.0.0.1:8080"]}],
            }
        ),
        encoding="utf-8",
    )
    seen_urls: list[str] = []

    def _fake_validate_batch(proxies, test_url, timeout, concurrency, *, verify_tls=True):
        seen_urls.append(test_url)
        return proxies

    monkeypatch.setattr(pp, "validate_batch", _fake_validate_batch)
    assert pp.main(["fetch", "--sources", str(sources_cfg), "--pool", str(pool_file), "--validate"]) == 0
    capsys.readouterr()
    assert seen_urls == [pp.DEFAULT_TEST_URL]
    assert pp.main(["fetch", "--sources", str(sources_cfg), "--pool", str(pool_file), "--validate", "--concurrency", "0"]) == 1

    # SOCKS streaming caps read bytes at 4 KiB
    chunks_yielded = 0

    class _StreamResp:
        headers = {"Content-Type": "text/plain"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def raise_for_status(self):
            return None

        def iter_bytes(self):
            nonlocal chunks_yielded
            for _ in range(100):
                chunks_yielded += 1
                yield b"X" * 2048

    class _StreamClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, headers=None):
            return _StreamResp()

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _StreamClient  # type: ignore[attr-defined]
    fake_socksio = types.ModuleType("socksio")
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setitem(sys.modules, "socksio", fake_socksio)

    body, _ = test_proxy_mod._test_socks_proxy("socks5h://127.0.0.1:1080", "https://httpbin.org/ip", 5.0)
    assert len(body) == 4096
    assert chunks_yielded == 2


def test_strict_proxy_handler_ignores_no_proxy_and_refuses_https_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ProxyHandler must never silently bypass via NO_PROXY or tunnel https:// over plaintext urllib."""
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_p1_8_strict")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: True)

    for handler in (
        test_proxy_mod._urllib_proxy_handler("http://alice:s%40cret@127.0.0.1:8080"),
        pp._urllib_proxy_handler(pp.Proxy(url="http://alice:s%40cret@127.0.0.1:8080")),
    ):
        req = urllib.request.Request("https://example.invalid/ip")
        res = handler.proxy_open(req, "http://alice:s%40cret@127.0.0.1:8080", "https")
        assert res is None
        assert req.host == "127.0.0.1:8080"
        assert req._tunnel_host == "example.invalid"
        assert req.get_header("Proxy-authorization", "").startswith("Basic ")

    # Direct proxy_open with https:// proxy must fail closed rather than issuing plaintext CONNECT
    for handler in (
        test_proxy_mod._urllib_proxy_handler("https://user:pass@127.0.0.1:8443"),
        pp._urllib_proxy_handler(pp.Proxy(url="https://user:pass@127.0.0.1:8443")),
    ):
        req = urllib.request.Request("https://example.invalid/ip")
        with pytest.raises(RuntimeError, match="https://"):
            handler.proxy_open(req, "https://user:pass@127.0.0.1:8443", "https")


def test_https_proxy_uses_httpx_tls_and_fails_closed_without_httpx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """https:// proxies must route through httpx TLS-to-proxy (trust_env=False) and never fall back to urllib."""
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_p1_8_https")

    def _forbid_urllib(*args: object, **kwargs: object) -> None:
        raise AssertionError("https:// proxy must never call urllib plaintext tunnel")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid_urllib)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_urllib)

    # 1) Without httpx installed -> fail-closed (no plaintext CONNECT leak)
    monkeypatch.setitem(sys.modules, "httpx", None)
    res_missing = test_proxy_mod.test_proxy("https://user:pass@127.0.0.1:8443", "https://httpbin.org/ip")
    assert res_missing["ok"] is False
    assert "httpx" in (res_missing["error"] or "")

    p_missing = pp.Proxy(url="https://user:pass@127.0.0.1:8443")
    with pytest.raises(RuntimeError, match="httpx"):
        pp._validate_https_proxy(p_missing, "https://httpbin.org/ip", 5.0)
    validated = pp.validate_proxy(p_missing, "https://httpbin.org/ip", 5.0)
    assert validated.alive is False and validated.failures == 1

    # 2) With httpx installed -> uses httpx.Proxy(ssl_context=...) + httpx.Client(trust_env=False)
    recorded: list[dict[str, object]] = []

    class _FakeProxyObj:
        def __init__(self, url: str, ssl_context: object = None) -> None:
            self.url = url
            self.ssl_context = ssl_context

    class _FakeResp:
        text = json.dumps({"origin": "198.51.100.42"})
        headers = {"Content-Type": "application/json"}

        def raise_for_status(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, **kwargs: object) -> None:
            recorded.append(dict(kwargs))

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResp:
            return _FakeResp()

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FakeClient  # type: ignore[attr-defined]
    fake_httpx.Proxy = _FakeProxyObj  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)

    res_ok = test_proxy_mod.test_proxy("https://user:pass@127.0.0.1:8443", "https://httpbin.org/ip")
    assert res_ok["ok"] is True
    assert res_ok["exit_ip"] == "198.51.100.42"
    assert recorded[-1]["trust_env"] is False
    assert isinstance(recorded[-1]["proxy"], _FakeProxyObj)
    assert recorded[-1]["proxy"].url == "https://user:pass@127.0.0.1:8443"
    assert recorded[-1]["proxy"].ssl_context is not None

    p_ok = pp.Proxy(url="https://user:pass@127.0.0.1:8443")
    res_pp = pp.validate_proxy(p_ok, "https://httpbin.org/ip", 5.0)
    assert res_pp.alive is True
    assert recorded[-1]["trust_env"] is False
    assert isinstance(recorded[-1]["proxy"], _FakeProxyObj)


def test_proxy_rejects_port_zero_control_chars_and_non_positive_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("network path must not execute for invalid proxy/timeout")

    monkeypatch.setattr(urllib.request, "build_opener", _forbid)
    monkeypatch.setattr(test_proxy_mod, "_test_socks_proxy", _forbid)

    assert "out of range" in (test_proxy_mod.test_proxy("http://198.51.100.1:0", "https://example.invalid/ip")["error"] or "")
    assert "control characters" in (test_proxy_mod.test_proxy("http://198.51.100.1:8080\r\n", "https://example.invalid/ip")["error"] or "")
    assert "timeout must be positive" in (test_proxy_mod.test_proxy("http://198.51.100.1:8080", "https://example.invalid/ip", timeout=0)["error"] or "")
    assert "timeout must be positive" in (test_proxy_mod.test_proxy("http://198.51.100.1:8080", "https://example.invalid/ip", timeout=True)["error"] or "")  # type: ignore[arg-type]
