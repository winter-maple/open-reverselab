"""Proxy connectivity validation helpers for ReverseLab Proxy Pool."""

from __future__ import annotations

import ssl
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from _pool_models import (
    _MAX_VALIDATE_BODY_BYTES,
    Proxy,
    _MissingDependencyError,
    _urllib_proxy_handler,
)
from reverselab_core.http_safety import SafeRedirectHandler, ssl_context, validate_http_url


def _validate_socks_proxy(
    proxy: Proxy,
    test_url: str,
    timeout: float,
    *,
    verify_tls: bool = True,
) -> None:
    """Validate a SOCKS4/SOCKS5 proxy without leaking direct host connections."""
    url_err = validate_http_url(test_url)
    if url_err:
        raise ValueError(url_err)
    try:
        import httpx
        import socksio  # noqa: F401
    except ImportError as exc:
        raise _MissingDependencyError(
            "SOCKS proxy validation requires httpx[socks] (httpx and socksio must be installed)"
        ) from exc
    tls_context: bool | ssl.SSLContext = True if verify_tls else ssl_context(verify=False)
    headers = {"User-Agent": "ReverseLab-ProxyPool/1.0", "Accept": "*/*"}
    with httpx.Client(
        proxy=proxy.url,
        verify=tls_context,
        timeout=timeout,
        follow_redirects=True,
        trust_env=False,
    ) as client:
        if hasattr(client, "stream"):
            with client.stream("GET", test_url, headers=headers) as resp:
                resp.raise_for_status()
                received = 0
                for chunk in resp.iter_bytes():
                    received += len(chunk)
                    if received >= _MAX_VALIDATE_BODY_BYTES:
                        break
        else:
            resp = client.get(test_url, headers=headers)
            resp.raise_for_status()


def _validate_https_proxy(
    proxy: Proxy,
    test_url: str,
    timeout: float,
    *,
    verify_tls: bool = True,
) -> None:
    """Validate an HTTPS proxy using TLS-to-proxy via httpx (fail-closed; never plaintext CONNECT)."""
    url_err = validate_http_url(test_url)
    if url_err:
        raise ValueError(url_err)
    try:
        import httpx
    except ImportError as exc:
        raise RuntimeError(
            "HTTPS proxy validation requires httpx (not installed); refusing insecure plaintext urllib fallback"
        ) from exc
    tls_context: bool | ssl.SSLContext = ssl_context(verify=verify_tls)
    proxy_arg: Any = (
        httpx.Proxy(url=proxy.url, ssl_context=tls_context)
        if hasattr(httpx, "Proxy")
        else proxy.url
    )
    headers = {"User-Agent": "ReverseLab-ProxyPool/1.0", "Accept": "*/*"}
    with httpx.Client(
        proxy=proxy_arg,
        verify=tls_context,
        timeout=timeout,
        follow_redirects=True,
        trust_env=False,
    ) as client:
        if hasattr(client, "stream"):
            with client.stream("GET", test_url, headers=headers) as resp:
                resp.raise_for_status()
                received = 0
                for chunk in resp.iter_bytes():
                    received += len(chunk)
                    if received >= _MAX_VALIDATE_BODY_BYTES:
                        break
        else:
            resp = client.get(test_url, headers=headers)
            resp.raise_for_status()


def validate_proxy(
    proxy: Proxy,
    test_url: str,
    timeout: float = 8.0,
    *,
    verify_tls: bool = True,
) -> Proxy:
    """Test a single proxy against test_url. Updates latency_ms on success."""
    url_err = validate_http_url(test_url)
    if url_err:
        raise ValueError(url_err)
    start = time.time()
    try:
        if proxy.is_socks:
            _validate_socks_proxy(proxy, test_url, timeout, verify_tls=verify_tls)
        elif proxy.protocol == "https":
            _validate_https_proxy(proxy, test_url, timeout, verify_tls=verify_tls)
        else:
            proxy_handler = _urllib_proxy_handler(proxy)
            https_handler = urllib.request.HTTPSHandler(context=ssl_context(verify=verify_tls))
            opener = urllib.request.build_opener(proxy_handler, https_handler, SafeRedirectHandler())
            req = urllib.request.Request(
                test_url,
                headers={"User-Agent": "ReverseLab-ProxyPool/1.0", "Accept": "*/*"},
            )
            with opener.open(req, timeout=timeout) as resp:
                resp.read(1024)
        proxy.latency_ms = max(0.1, round((time.time() - start) * 1000, 1))
        proxy.last_checked = time.time()
        proxy.failures = 0
    except _MissingDependencyError as exc:
        proxy.latency_ms = 0
        host_part = (
            f"[{proxy.host}]"
            if ":" in proxy.host and not proxy.host.startswith("[")
            else proxy.host
        )
        safe_target = f"{proxy.protocol}://{host_part}:{proxy.port}" if proxy.host else proxy.protocol
        print(f"[warn] skipping validation for {safe_target}: {exc}", file=sys.stderr)
    except Exception:
        proxy.latency_ms = 0
        proxy.failures += 1
        proxy.last_failure = time.time()
    return proxy


def validate_batch(
    proxies: list[Proxy],
    test_url: str,
    timeout: float = 8.0,
    concurrency: int = 10,
    *,
    verify_tls: bool = True,
) -> list[Proxy]:
    """Validate a batch of proxies concurrently."""
    url_err = validate_http_url(test_url)
    if url_err:
        raise ValueError(url_err)
    results: list[Proxy] = []
    max_workers = max(1, int(concurrency))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(validate_proxy, p, test_url, timeout, verify_tls=verify_tls): p
            for p in proxies
        }
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda p: p.latency_ms if p.latency_ms > 0 else float("inf"))
    return results
