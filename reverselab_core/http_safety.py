"""Shared HTTP scheme validation and redirect handlers for CLI scripts and MCP tools."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})


def validate_http_url(url: str) -> str | None:
    """Return an error string if `url` does not use http:// or https://, else None."""
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_HTTP_SCHEMES:
        return f"unsupported URL scheme: {scheme or '(none)'}; http and https only"
    if not parts.netloc or not parts.hostname:
        return "URL has no host (empty netloc)"
    return None


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects to non-HTTP(S) schemes (e.g. file://, gopher://) and bound hop count."""

    max_redirections = 10

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urljoin(req.full_url, newurl)
        scheme = urllib.parse.urlsplit(target).scheme.lower()
        if scheme not in ALLOWED_HTTP_SCHEMES:
            raise urllib.error.URLError(
                f"refusing redirect to unsupported scheme: {scheme or '(none)'}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly without following the redirect target."""

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        return fp

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301
