"""Shared HTTP scheme validation and redirect handlers for CLI scripts and MCP tools."""

from __future__ import annotations

import base64
import ssl
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})


def validate_http_url(url: str) -> str | None:
    """Return an error string if `url` does not use http:// or https://, else None."""
    if not isinstance(url, str):
        return "URL must be a string"
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        return "URL must not contain control characters"
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_HTTP_SCHEMES:
        return f"unsupported URL scheme: {scheme or '(none)'}; http and https only"
    if not parts.netloc or not parts.hostname:
        return "URL has no host (empty netloc)"
    try:
        port = parts.port
    except ValueError as exc:
        return f"invalid URL port: {exc}"
    if port is not None and not (1 <= port <= 65535):
        return f"URL port out of range (1-65535): {port}"
    return None


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects to non-HTTP(S) schemes (e.g. file://, gopher://) and bound hop count."""

    max_redirections = 10

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if any(ch in newurl for ch in ("\r", "\n", "\x00")):
            raise urllib.error.URLError("refusing unsafe redirect target: URL must not contain control characters")
        if urllib.parse.urlsplit(newurl.strip()).scheme:
            raw_err = validate_http_url(newurl)
            if raw_err:
                scheme = urllib.parse.urlsplit(newurl.strip()).scheme.lower()
                if scheme not in ALLOWED_HTTP_SCHEMES:
                    raise urllib.error.URLError(
                        f"refusing redirect to unsupported scheme: {scheme or '(none)'}"
                    )
                raise urllib.error.URLError(f"refusing unsafe redirect target: {raw_err}")
        target = urllib.parse.urljoin(req.full_url, newurl)
        scheme = urllib.parse.urlsplit(target).scheme.lower()
        if scheme not in ALLOWED_HTTP_SCHEMES:
            raise urllib.error.URLError(
                f"refusing redirect to unsupported scheme: {scheme or '(none)'}"
            )
        url_err = validate_http_url(target)
        if url_err:
            raise urllib.error.URLError(f"refusing unsafe redirect target: {url_err}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly without following the redirect target."""

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        return fp

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def ssl_context(*, verify: bool = True) -> ssl.SSLContext:
    """Create a default SSL context, optionally disabling verification."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class StrictProxyHandler(urllib.request.ProxyHandler):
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
        if self.parent is None:
            return None
        return self.parent.open(req, timeout=req.timeout)
