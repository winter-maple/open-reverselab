#!/usr/bin/env python3
"""
Quick single-proxy connectivity and anonymity test.

Usage:
  python tools/proxy_pool/test_proxy.py socks5://127.0.0.1:1080
  python tools/proxy_pool/test_proxy.py http://127.0.0.1:8080 --test-url https://api.ipify.org?format=json
"""

from __future__ import annotations

import argparse
import base64
import json
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler,
    validate_http_url,
)

_HTTP_PROXY_SCHEMES = frozenset({"http", "https"})
_SOCKS_PROXY_SCHEMES = frozenset({"socks4", "socks5", "socks5h"})
_SUPPORTED_PROXY_SCHEMES = _HTTP_PROXY_SCHEMES | _SOCKS_PROXY_SCHEMES

_IP_LEAK_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-real-ip",
        "client-ip",
        "x-client-ip",
        "true-client-ip",
        "forwarded",
    }
)
_PROXY_DISCLOSE_HEADERS = frozenset({"via", "x-proxy-id", "proxy-connection"})
_REQUEST_HEADERS = {"User-Agent": "ReverseLab-ProxyTest/1.0", "Accept": "*/*"}


def _ssl_context(*, verify: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _validate_test_url(test_url: str) -> str | None:
    err = validate_http_url(test_url)
    if err:
        return err
    parsed = urllib.parse.urlsplit(test_url.strip())
    if not parsed.hostname:
        return "invalid test_url: missing hostname"
    return None


def _parse_proxy(proxy_url: str) -> tuple[str, str]:
    """Return ``(scheme, normalized_proxy_url)`` or raise ``ValueError``."""
    raw = proxy_url.strip()
    if not raw:
        raise ValueError("empty proxy URL")
    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in _SUPPORTED_PROXY_SCHEMES:
        raise ValueError(
            f"unsupported proxy scheme: {scheme or '(none)'}; "
            "supported: http, https, socks4, socks5, socks5h"
        )
    if not parsed.hostname:
        raise ValueError(f"invalid proxy URL (missing host): {proxy_url}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid proxy port in {proxy_url!r}") from exc
    return scheme, candidate


class _StrictProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that never bypasses the proxy via NO_PROXY/ProxyOverride and refuses insecure https:// tunneling."""

    def proxy_open(self, req: urllib.request.Request, proxy: str, type: str):  # noqa: A002
        orig_type = req.type
        candidate = proxy if "://" in proxy else f"{type}://{proxy}"
        parsed = urllib.parse.urlsplit(candidate)
        proxy_type = (parsed.scheme or orig_type).lower()
        if proxy_type == "https":
            raise RuntimeError(
                "urllib ProxyHandler cannot tunnel securely over https:// proxies; use TLS-to-proxy client"
            )
        host = parsed.hostname
        if not host:
            raise ValueError(f"invalid proxy URL (missing host): {proxy!r}")
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        port = parsed.port
        hostport = f"{host_part}:{port}" if port is not None else host_part

        if parsed.username is not None:
            user = urllib.parse.unquote(parsed.username)
            pwd = urllib.parse.unquote(parsed.password or "")
            creds = base64.b64encode(f"{user}:{pwd}".encode()).decode("ascii")
            req.add_header("Proxy-authorization", f"Basic {creds}")
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


def _urllib_proxy_handler(proxy_url: str) -> urllib.request.ProxyHandler:
    """Build a ProxyHandler that routes both HTTP and HTTPS strictly through an HTTP proxy."""
    scheme, normalized = _parse_proxy(proxy_url)
    if scheme in _SOCKS_PROXY_SCHEMES:
        raise ValueError(f"urllib ProxyHandler does not support {scheme} proxies")
    return _StrictProxyHandler({"http": normalized, "https": normalized})


def _test_https_proxy(
    proxy_url: str, test_url: str, timeout: float, *, verify_tls: bool = True
) -> tuple[str, dict[str, str]]:
    """Send test request strictly over TLS-to-proxy via httpx (fail-closed; never plaintext CONNECT)."""
    try:
        import httpx
    except ImportError as exc:
        raise RuntimeError(
            "HTTPS proxy testing requires httpx (not installed); refusing insecure plaintext urllib fallback"
        ) from exc

    tls_context: ssl.SSLContext = _ssl_context(verify=verify_tls)
    proxy_arg: Any = (
        httpx.Proxy(url=proxy_url, ssl_context=tls_context)
        if hasattr(httpx, "Proxy")
        else proxy_url
    )
    with httpx.Client(
        proxy=proxy_arg,
        verify=tls_context,
        timeout=timeout,
        follow_redirects=True,
        max_redirects=10,
        trust_env=False,
    ) as client:
        if hasattr(client, "stream"):
            with client.stream("GET", test_url, headers=_REQUEST_HEADERS) as resp:
                resp.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    remaining = 4096 - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= 4096:
                        break
                body = b"".join(chunks).decode("utf-8", errors="replace")
                return body, dict(resp.headers.items())
        resp = client.get(test_url, headers=_REQUEST_HEADERS)
        resp.raise_for_status()
        body = resp.text[:4096]
        return body, dict(resp.headers.items())


def _test_http_proxy(
    proxy_url: str, test_url: str, timeout: float, *, verify_tls: bool = True
) -> tuple[str, dict[str, str]]:
    """Send test request through an HTTP/HTTPS proxy via urllib with SafeRedirectHandler."""
    proxy_handler = _urllib_proxy_handler(proxy_url)
    https_handler = urllib.request.HTTPSHandler(context=_ssl_context(verify=verify_tls))
    opener = urllib.request.build_opener(
        SafeRedirectHandler(), proxy_handler, https_handler
    )
    req = urllib.request.Request(test_url, headers=_REQUEST_HEADERS)
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read(4096).decode("utf-8", errors="replace")
        return body, dict(resp.headers.items())


def _test_socks_proxy(
    proxy_url: str, test_url: str, timeout: float, *, verify_tls: bool = True
) -> tuple[str, dict[str, str]]:
    """Send test request strictly through a SOCKS proxy via httpx[socks] (fail-closed)."""
    try:
        import httpx
        import socksio  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "SOCKS proxy testing requires httpx[socks] (httpx and socksio must be installed)"
        ) from exc

    tls_context: bool | ssl.SSLContext = True if verify_tls else _ssl_context(verify=False)
    with httpx.Client(
        proxy=proxy_url,
        verify=tls_context,
        timeout=timeout,
        follow_redirects=True,
        max_redirects=10,
        trust_env=False,
    ) as client:
        if hasattr(client, "stream"):
            with client.stream("GET", test_url, headers=_REQUEST_HEADERS) as resp:
                resp.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    remaining = 4096 - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= 4096:
                        break
                body = b"".join(chunks).decode("utf-8", errors="replace")
                return body, dict(resp.headers.items())
        resp = client.get(test_url, headers=_REQUEST_HEADERS)
        resp.raise_for_status()
        body = resp.text[:4096]
        return body, dict(resp.headers.items())


def _infer_anon_level(
    resp_headers: dict[str, str], body: str, exit_ip: str | None
) -> str:
    """Infer anonymity only when observable evidence exists; otherwise return 'unknown'.

    Endpoints such as ``httpbin.org/ip`` only return ``{"origin": "..."}`` and do not
    echo incoming request headers, so the absence of proxy headers in the HTTP *response*
    does NOT prove an ``elite`` proxy.
    """
    resp_lower = {str(k).lower(): str(v).strip() for k, v in resp_headers.items()}

    if exit_ip and "," in str(exit_ip):
        parts = [p.strip() for p in str(exit_ip).split(",") if p.strip()]
        if len(parts) >= 2:
            return "transparent"

    echoed: dict[str, str] | None = None
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("headers"), dict) and data["headers"]:
        echoed = {str(k).lower(): str(v).strip() for k, v in data["headers"].items()}

    if echoed is not None:
        if any(echoed.get(h) for h in _IP_LEAK_HEADERS):
            return "transparent"
        if any(echoed.get(h) or resp_lower.get(h) for h in _PROXY_DISCLOSE_HEADERS):
            return "anonymous"
        return "elite"

    if resp_lower.get("x-forwarded-for"):
        return "transparent"
    if resp_lower.get("via"):
        return "anonymous"
    return "unknown"


def test_proxy(
    proxy_url: str,
    test_url: str,
    timeout: float = 8.0,
    *,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """Test a proxy's connectivity, latency, and anonymity."""
    result: dict[str, Any] = {
        "proxy": proxy_url,
        "ok": False,
        "latency_ms": 0,
        "exit_ip": None,
        "anon_level": "unknown",
        "headers": {},
        "error": None,
    }

    url_err = _validate_test_url(test_url)
    if url_err:
        result["error"] = url_err
        return result

    try:
        scheme, normalized_proxy = _parse_proxy(proxy_url)
    except ValueError as exc:
        result["error"] = str(exc)
        return result

    clean_url = test_url.strip()
    start = time.time()
    try:
        if scheme in _SOCKS_PROXY_SCHEMES:
            body, headers = _test_socks_proxy(
                normalized_proxy, clean_url, timeout, verify_tls=verify_tls
            )
        elif scheme == "https":
            body, headers = _test_https_proxy(
                normalized_proxy, clean_url, timeout, verify_tls=verify_tls
            )
        else:
            body, headers = _test_http_proxy(
                normalized_proxy, clean_url, timeout, verify_tls=verify_tls
            )

        elapsed = time.time() - start
        result["ok"] = True
        result["latency_ms"] = round(elapsed * 1000, 1)
        result["headers"] = headers
        result["body_preview"] = body[:512]

        # Try to extract exit IP from common test endpoints
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                result["exit_ip"] = data.get("ip") or data.get("origin", "")
            else:
                result["exit_ip"] = body.strip()
        except json.JSONDecodeError:
            result["exit_ip"] = body.strip()

        result["anon_level"] = _infer_anon_level(headers, body, result["exit_ip"])

    except Exception as exc:
        result["error"] = str(exc)

    return result


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Quick proxy connectivity test")
    ap.add_argument("proxy", help="Proxy URL, e.g. socks5://127.0.0.1:1080")
    ap.add_argument("--test-url", default="https://httpbin.org/ip")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    ap.add_argument("--json-only", action="store_true", help="Suppress human-readable summary")
    args = ap.parse_args(argv)

    result = test_proxy(args.proxy, args.test_url, args.timeout, verify_tls=not args.insecure)

    if not args.json_only:
        # ASCII 标记：Windows 管道/重定向下 stdout 是 locale 编码 (cp936)，
        # 打印对勾/叉号字符 (U+2713 / U+2717) 会抛 UnicodeEncodeError 并以退出码 1 中断。
        status = "[OK] ALIVE" if result["ok"] else "[--] DEAD"
        print(f"{status}  {result['proxy']}")
        if result["ok"]:
            print(f"  Latency:   {result['latency_ms']} ms")
            print(f"  Exit IP:   {result['exit_ip']}")
            print(f"  Anonymity: {result['anon_level']}")
        else:
            print(f"  Error:     {result['error']}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
