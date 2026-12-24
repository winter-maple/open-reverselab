#!/usr/bin/env python3
"""
Minimal dependency-free HTTP baseline probe for Web CTF targets.

Usage:
  python scripts/ctf-website/http_probe.py http://127.0.0.1:3000/
"""

from __future__ import annotations

import argparse
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler as _SafeRedirectHandler,
    validate_http_url,
)


def probe(url: str, timeout: float = 8.0, method: str = "GET") -> dict:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        return {
            "ok": False,
            "url": url,
            "error": f"timeout must be a positive number: {timeout!r}",
        }
    norm_method = method.strip().upper() if isinstance(method, str) else ""
    if not re.fullmatch(r"[A-Z]+", norm_method):
        return {
            "ok": False,
            "url": url,
            "error": f"invalid HTTP method: {method!r}",
        }
    url_err = validate_http_url(url)
    if url_err:
        return {
            "ok": False,
            "url": url,
            "error": url_err,
        }
    req = urllib.request.Request(
        url,
        method=norm_method,
        headers={
            "User-Agent": "ReverseLab-CTF-Probe/1.0",
            "Accept": "*/*",
        },
    )
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafeRedirectHandler(),
    )
    start = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(4096)
            elapsed = time.time() - start
            return {
                "ok": True,
                "url": url,
                "final_url": resp.geturl(),
                "status": resp.status,
                "reason": resp.reason,
                "elapsed_ms": round(elapsed * 1000, 2),
                "headers": dict(resp.headers.items()),
                "body_preview_hex": body[:256].hex(),
                "body_preview_text": body[:512].decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(4096)
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return {
            "ok": False,
            "url": url,
            "status": exc.code,
            "reason": exc.reason,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body_preview_text": body[:512].decode("utf-8", errors="replace"),
        }
    except Exception as exc:
        return {"ok": False, "url": url, "error": repr(exc)}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--method", default="GET")
    args = parser.parse_args(argv)
    result = probe(args.url, args.timeout, args.method)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
