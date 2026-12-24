"""Direct HTTP replay and crafted request helpers for ReverseLab MITM Proxy Capture."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from reverselab_core.http_safety import SafeRedirectHandler, ssl_context, validate_http_url


def _build_replay_url(target_override: str, flow: dict) -> str:
    path = flow.get("path", "/") or "/"
    if not path.startswith("/"):
        path = "/" + path
    if target_override:
        raw = target_override.strip()
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"}:
                raise ValueError(f"unsupported target scheme: {scheme}")
            base = f"{scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
            return f"{base}{path}"
        scheme = "https" if flow.get("port") == 443 else "http"
        return f"{scheme}://{raw.rstrip('/')}{path}"
    orig_url = str(flow.get("url", "")).strip()
    if orig_url.startswith(("http://", "https://")):
        return orig_url
    scheme = "https" if flow.get("port") == 443 else "http"
    host = flow.get("host", "")
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port = flow.get("port")
    if port and ((scheme == "https" and port != 443) or (scheme == "http" and port != 80)):
        return f"{scheme}://{host_part}:{port}{path}"
    return f"{scheme}://{host_part}{path}"


def _iter_replay_header_pairs(flow: dict) -> list[tuple[str, str]]:
    raw_all = flow.get("request_headers_all")
    if isinstance(raw_all, list) and raw_all:
        pairs: list[tuple[str, str]] = []
        for item in raw_all:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                pairs.append((str(item[0]), str(item[1])))
        if pairs:
            return pairs
    return [(str(k), str(v)) for k, v in (flow.get("request_headers") or {}).items()]


def _collect_direct_replay_headers(flow: dict) -> dict[str, str]:
    """Build direct replay headers from request_headers_all (preserving multi-value headers)."""
    merged: dict[str, tuple[str, list[str]]] = {}
    for k, v in _iter_replay_header_pairs(flow):
        low = k.lower()
        if low in ("host", "content-length", "transfer-encoding"):
            continue
        if low not in merged:
            merged[low] = (k, [v])
        else:
            merged[low][1].append(v)
    headers: dict[str, str] = {}
    for low, (orig_name, values) in merged.items():
        sep = "; " if low == "cookie" else ", "
        headers[orig_name] = sep.join(values)
    if "user-agent" not in merged:
        headers["User-Agent"] = "ReverseLab-Replay/1.0"
    return headers


def _send_http_request(
    opener: Any,
    *,
    index: int,
    total: int,
    tag: str,
    url: str,
    method: str,
    headers: dict[str, str],
    data: bytes | None,
    timeout: float,
    max_body: int,
    preview_len: int,
) -> dict[str, Any]:
    start = time.time()
    try:
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            resp_headers = dict(resp.headers)
            resp_body = resp.read(max_body).decode("utf-8", errors="replace")
        elapsed = round((time.time() - start) * 1000, 1)
        print(f"[{tag}] {index+1}/{total} {method} {url} -> {status} ({elapsed}ms)", file=sys.stderr)
        return {
            "i": index,
            "url": url,
            "method": method,
            "status": status,
            "elapsed_ms": elapsed,
            "headers": resp_headers,
            "body_preview": resp_body[:preview_len],
        }
    except urllib.error.HTTPError as exc:
        elapsed = round((time.time() - start) * 1000, 1)
        try:
            err_body = exc.read(max_body).decode("utf-8", errors="replace")
        except Exception:
            err_body = ""
        err_headers = dict(exc.headers) if exc.headers else {}
        try:
            exc.close()
        except Exception:
            pass
        if exc.code < 400:
            print(f"[{tag}] {index+1}/{total} {method} {url} -> ERR: {exc}", file=sys.stderr)
            return {
                "i": index,
                "url": url,
                "method": method,
                "status": exc.code,
                "error": str(exc),
                "elapsed_ms": elapsed,
                "headers": err_headers,
            }
        print(f"[{tag}] {index+1}/{total} {method} {url} -> {exc.code} ({elapsed}ms)", file=sys.stderr)
        return {
            "i": index,
            "url": url,
            "method": method,
            "status": exc.code,
            "elapsed_ms": elapsed,
            "headers": err_headers,
            "body_preview": err_body[:preview_len],
        }
    except Exception as exc:
        elapsed = round((time.time() - start) * 1000, 1)
        print(f"[{tag}] {index+1}/{total} {method} {url} -> ERR: {exc}", file=sys.stderr)
        return {"i": index, "url": url, "method": method, "error": str(exc), "elapsed_ms": elapsed}


def _replay_direct(flows: list[dict], args: argparse.Namespace) -> int:
    """Direct HTTP replay using urllib (no mitmproxy needed)."""
    no_verify = bool(getattr(args, "no_verify", False))
    ctx = ssl_context(verify=not no_verify)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        SafeRedirectHandler(),
    )

    max_body = getattr(args, "max_body", 102400)
    results = []
    for i, flow in enumerate(flows):
        method = flow.get("method", "GET").upper()
        try:
            url = _build_replay_url(args.target or "", flow)
        except ValueError as exc:
            results.append({"i": i, "method": method, "error": str(exc)})
            continue
        url_err = validate_http_url(url)
        if url_err:
            results.append({"i": i, "url": url, "method": method, "error": url_err})
            continue

        headers = _collect_direct_replay_headers(flow)
        body = flow.get("request_body", "")
        data = body.encode("utf-8", errors="replace") if body else None
        results.append(
            _send_http_request(
                opener,
                index=i,
                total=len(flows),
                tag="replay",
                url=url,
                method=method,
                headers=headers,
                data=data,
                timeout=args.timeout or 15,
                max_body=max_body,
                preview_len=500,
            )
        )

    ok = sum(1 for r in results if "error" not in r)
    print(json.dumps({"ok": True, "total": len(flows), "success": ok, "failed": len(flows) - ok, "results": results}, ensure_ascii=False, indent=2))
    return 0


def execute_craft_requests(requests_list: list[Any], args: argparse.Namespace) -> int:
    """Send one or more crafted HTTP request definitions and print JSON summary."""
    ctx_ssl = ssl_context(verify=not args.no_verify)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx_ssl),
        SafeRedirectHandler(),
    )

    results = []
    for i, req in enumerate(requests_list):
        if not isinstance(req, dict):
            results.append({"i": i, "error": "request item must be a JSON object"})
            continue
        method = req.get("method", "GET").upper()
        url = str(req.get("url", "")).strip()
        if not url:
            results.append({"i": i, "error": "missing url"})
            continue
        url_err = validate_http_url(url)
        if url_err:
            results.append({"i": i, "url": url, "method": method, "error": url_err})
            continue

        headers = dict(req.get("headers") or {})
        if not any(k.lower() == "user-agent" for k in headers):
            headers["User-Agent"] = "ReverseLab-Craft/1.0"

        body = req.get("body", None)
        if body is None or body == "":
            data = None
        elif isinstance(body, (dict, list, bool, int, float)):
            serialized = json.dumps(body, ensure_ascii=False)
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
            data = serialized.encode("utf-8", errors="replace")
        else:
            data = str(body).encode("utf-8", errors="replace")

        results.append(
            _send_http_request(
                opener,
                index=i,
                total=len(requests_list),
                tag="craft",
                url=url,
                method=method,
                headers=headers,
                data=data,
                timeout=args.timeout or 15,
                max_body=args.max_body,
                preview_len=args.max_body,
            )
        )

    ok = sum(1 for r in results if "error" not in r)
    print(json.dumps({"ok": True, "total": len(requests_list), "success": ok, "failed": len(requests_list) - ok, "results": results}, ensure_ascii=False, indent=2))
    return 0
