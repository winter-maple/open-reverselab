"""Read-only HTTP probing tool for Web CTF targets."""

from __future__ import annotations

import urllib.error
import urllib.request
from typing import Any

from reverselab_core.http_safety import (
    SafeRedirectHandler as _SafeRedirectHandler,
    validate_http_url as _validate_http_url,
)

from ...registry import _tool
from ...effects import READS_WITH_NETWORK
from ...profiles import CTF_ONLY

@_tool(effects=READS_WITH_NETWORK, profiles=CTF_ONLY)
def http_probe(url: str, timeout: int = 15) -> dict[str, Any]:
    """对目标 URL 发起 GET 探测，收集 header/body/cookie/指纹。"""
    url_err = _validate_http_url(url)
    if url_err:
        return {
            "url": url,
            "error": url_err,
        }
    if isinstance(timeout, bool) or timeout <= 0:
        return {"url": url, "error": "timeout must be a positive integer"}
    effective_timeout = min(timeout, 120)
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "ReverseLab/1.0",
            "Accept": "text/html,application/json,*/*",
        })
        opener = urllib.request.build_opener(_SafeRedirectHandler())
        with opener.open(req, timeout=effective_timeout) as resp:
            body = resp.read(8192).decode("utf-8", errors="replace")
            headers = dict(resp.headers.items())
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            return {
                "url": url,
                "status": resp.status,
                "headers": headers,
                "body_preview": body[:2048],
                "server": resp.headers.get("Server", ""),
                "content_type": resp.headers.get("Content-Type", ""),
                "cookies": "; ".join(set_cookies),
                "set_cookies": set_cookies,
                "redirect_url": resp.url if resp.url != url else "",
            }
    except urllib.error.HTTPError as e:
        try:
            body_preview = e.read(8192).decode("utf-8", errors="replace")[:2048]
        finally:
            e.close()
        headers = dict(e.headers.items()) if e.headers else {}
        set_cookies = (e.headers.get_all("Set-Cookie") or []) if e.headers else []
        return {
            "url": url,
            "status": e.code,
            "headers": headers,
            "body_preview": body_preview,
            "server": e.headers.get("Server", "") if e.headers else "",
            "content_type": e.headers.get("Content-Type", "") if e.headers else "",
            "cookies": "; ".join(set_cookies),
            "set_cookies": set_cookies,
            "error": str(e),
        }
    except Exception as e:
        return {"url": url, "error": str(e)}

