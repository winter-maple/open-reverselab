"""Proxy source loaders (API, local file, inline) for ReverseLab Proxy Pool."""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

from _pool_models import MAX_SOURCE_BYTES, Proxy
from reverselab_core.http_safety import SafeRedirectHandler, ssl_context, validate_http_url


def load_sources(config_path: Path) -> list[dict[str, Any]]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config.get("schema") != "reverselab.proxy_sources.v1":
        print(f"[warn] unknown schema: {config.get('schema')}", file=sys.stderr)
    sources = config.get("sources", [])
    enabled = [s for s in sources if s.get("enabled", True)]
    if not enabled:
        print("[warn] no enabled sources found", file=sys.stderr)
    return enabled


def _safe_proxy(url: str, *, source_id: str = "", **kwargs: Any) -> Proxy | None:
    try:
        proxy = Proxy(url=url, source_id=source_id, **kwargs)
    except ValueError as exc:
        print(f"[warn] source {source_id or '?'}: skipping invalid proxy {url!r}: {exc}", file=sys.stderr)
        return None
    if not proxy.host:
        print(f"[warn] source {source_id or '?'}: skipping proxy with empty host {url!r}", file=sys.stderr)
        return None
    return proxy


def fetch_api_source(source: dict[str, Any], *, max_source_bytes: int = MAX_SOURCE_BYTES) -> list[Proxy]:
    """Fetch proxies from an API source."""
    proxies: list[Proxy] = []
    url = str(source["url"]).strip()
    url_err = validate_http_url(url)
    if url_err:
        print(f"[warn] source {source.get('id', '?')}: {url_err} ({url})", file=sys.stderr)
        return proxies
    fmt = source.get("format", "raw")
    timeout = source.get("timeout_sec", 15.0)
    sid = str(source.get("id") or "")

    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "ReverseLab-ProxyPool/1.0",
                "Accept": "application/json" if fmt != "raw" else "text/plain,*/*",
            },
        )
        https_handler = urllib.request.HTTPSHandler(context=ssl_context(verify=True))
        opener = urllib.request.build_opener(https_handler, SafeRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(max_source_bytes + 1)
            if len(raw_bytes) > max_source_bytes:
                raise ValueError(
                    f"API response exceeds {max_source_bytes} byte limit for source {source.get('id', '?')}"
                )
            raw_text = raw_bytes.decode("utf-8", errors="replace")

        if fmt in {"geonode", "proxyscrape", "json_list"}:
            data = json.loads(raw_text)
            if fmt == "geonode":
                for item in data.get("data", []):
                    proto = (item.get("protocols", ["http"]) or ["http"])[0].lower()
                    p = _safe_proxy(
                        f"{proto}://{item['ip']}:{item['port']}",
                        source_id=sid,
                        anon_level=item.get("anonymityLevel", "unknown"),
                        country=item.get("country", ""),
                    )
                    if p is not None:
                        proxies.append(p)
            elif fmt == "proxyscrape":
                for item in data.get("proxies", []):
                    p = _safe_proxy(
                        f"{item['protocol']}://{item['ip']}:{item['port']}",
                        source_id=sid,
                        anon_level=item.get("anonymityLevel", "unknown"),
                    )
                    if p is not None:
                        proxies.append(p)
            else:
                for item in data if isinstance(data, list) else data.get("proxies", data.get("data", [])):
                    if isinstance(item, str):
                        p = _safe_proxy(item, source_id=sid)
                    elif isinstance(item, dict):
                        p = _safe_proxy(
                            str(item.get("url", item.get("proxy", f"{item.get('host','')}:{item.get('port','')}"))),
                            source_id=sid,
                        )
                    else:
                        p = None
                    if p is not None:
                        proxies.append(p)
        else:
            # raw: parse line-by-line text without forcing json.loads
            for line in raw_text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    p = _safe_proxy(line, source_id=sid)
                    if p is not None:
                        proxies.append(p)
    except Exception as exc:
        print(f"[warn] source {source.get('id', '?')}: {exc}", file=sys.stderr)

    return proxies


def fetch_file_source(
    source: dict[str, Any],
    *,
    root: Path,
    max_source_bytes: int = MAX_SOURCE_BYTES,
) -> list[Proxy]:
    """Load proxies from a local file inside `root` (bounded to `max_source_bytes`)."""
    proxies: list[Proxy] = []
    sid = str(source.get("id") or "")
    raw_rel = str(source.get("path") or "").strip()
    if not raw_rel:
        print(f"[warn] source {source.get('id', '?')}: empty file path", file=sys.stderr)
        return proxies
    root_resolved = root.resolve()
    candidate = Path(raw_rel)
    path = candidate.resolve() if candidate.is_absolute() else (root_resolved / candidate).resolve()
    if path != root_resolved and root_resolved not in path.parents:
        print(f"[warn] source {source.get('id', '?')}: file path escapes ROOT: {raw_rel}", file=sys.stderr)
        return proxies
    if not path.is_file():
        print(f"[warn] file not found: {path}", file=sys.stderr)
        return proxies
    try:
        size = path.stat().st_size
    except OSError as exc:
        print(f"[warn] cannot stat file {path}: {exc}", file=sys.stderr)
        return proxies
    if size > max_source_bytes:
        print(
            f"[warn] source {source.get('id', '?')}: file exceeds {max_source_bytes} byte limit ({size} bytes)",
            file=sys.stderr,
        )
        return proxies

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            p = _safe_proxy(line, source_id=sid)
            if p is not None:
                proxies.append(p)
    return proxies


def fetch_inline_source(source: dict[str, Any]) -> list[Proxy]:
    """Load proxies from inline config."""
    sid = str(source.get("id") or "")
    proxies: list[Proxy] = []
    for raw in source.get("proxies", []):
        p = _safe_proxy(str(raw), source_id=sid)
        if p is not None:
            proxies.append(p)
    return proxies
