"""Regression tests for proxy_pool scheme-less URL writeback and missing httpx[socks] handling."""

from __future__ import annotations

import io
import json
import sys
import types
import urllib.request
from pathlib import Path

import pytest

from conftest import load_script_module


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
