#!/usr/bin/env python3
"""
Proxy Pool — fetch, validate, and rotate HTTP/SOCKS proxies.

Usage:
  python tools/proxy_pool/proxy_pool.py fetch --sources proxy_sources.json
  python tools/proxy_pool/proxy_pool.py validate --proxy socks5://127.0.0.1:1080
  python tools/proxy_pool/proxy_pool.py list --pool pool_state.json
  python tools/proxy_pool/proxy_pool.py rotate --pool pool_state.json
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys
import time
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

import ssl

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler,
    validate_http_url,
)

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

_DEFAULT_PORTS = {"http": 8080, "https": 443, "socks4": 1080, "socks5": 1080, "socks5h": 1080}
DEFAULT_TEST_URL = "https://httpbin.org/ip"
MAX_SOURCE_BYTES = 16 * 1024 * 1024  # 16 MiB cap for local files and remote API feeds
_MAX_VALIDATE_BODY_BYTES = 4096


class _MissingDependencyError(RuntimeError):
    """Raised when an optional proxy transport dependency (e.g. httpx[socks]) is missing."""


@dataclass
class Proxy:
    url: str          # protocol://[user:pass@]host:port
    protocol: str = ""  # http, https, socks4, socks5, socks5h
    host: str = ""
    port: int = 0
    source_id: str = ""
    latency_ms: float = 0.0
    anon_level: str = "unknown"
    country: str = ""
    last_checked: float = 0.0
    failures: int = 0
    last_failure: float = 0.0

    def __post_init__(self):
        raw = self.url.strip()
        if not self.protocol or not self.host or not self.port or "://" not in raw:
            parse_target = raw if "://" in raw else f"{self.protocol or 'http'}://{raw}"
            parsed = urllib.parse.urlsplit(parse_target)
            if not self.protocol:
                self.protocol = (parsed.scheme or "http").lower()
            else:
                self.protocol = self.protocol.lower()
            if not self.host:
                self.host = parsed.hostname or ""
            if not self.port:
                try:
                    parsed_port = parsed.port
                except ValueError as exc:
                    raise ValueError(f"invalid proxy port in {self.url!r}") from exc
                self.port = parsed_port or _DEFAULT_PORTS.get(self.protocol, 8080)
            if not (1 <= int(self.port) <= 65535):
                raise ValueError(f"proxy port out of range (1-65535): {self.port}")
            if "://" not in raw and self.host:
                host_part = (
                    f"[{self.host}]"
                    if ":" in self.host and not self.host.startswith("[")
                    else self.host
                )
                if parsed.username is not None:
                    creds = (
                        parsed.username
                        if parsed.password is None
                        else f"{parsed.username}:{parsed.password}"
                    )
                    self.url = f"{self.protocol}://{creds}@{host_part}:{self.port}"
                else:
                    self.url = f"{self.protocol}://{host_part}:{self.port}"
            elif raw != self.url:
                self.url = raw
        else:
            self.protocol = self.protocol.lower()
            if raw != self.url:
                self.url = raw

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Proxy:
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    @property
    def is_socks(self) -> bool:
        return self.protocol in ("socks4", "socks5", "socks5h")

    @property
    def alive(self) -> bool:
        return self.latency_ms > 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ssl_context(*, verify: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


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


def _urllib_proxy_handler(proxy: Proxy) -> urllib.request.ProxyHandler:
    """Build a ProxyHandler for urllib that routes both HTTP and HTTPS strictly through an HTTP proxy."""
    if proxy.is_socks:
        raise ValueError(f"urllib ProxyHandler does not support {proxy.protocol} proxies")
    proxy_url = proxy.url if "://" in proxy.url else f"{proxy.protocol}://{proxy.host}:{proxy.port}"
    return _StrictProxyHandler({"http": proxy_url, "https": proxy_url})


# ---------------------------------------------------------------------------
# Source loaders
# ---------------------------------------------------------------------------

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


def fetch_api_source(source: dict[str, Any]) -> list[Proxy]:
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
        https_handler = urllib.request.HTTPSHandler(context=_ssl_context(verify=True))
        opener = urllib.request.build_opener(https_handler, SafeRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(MAX_SOURCE_BYTES + 1)
            if len(raw_bytes) > MAX_SOURCE_BYTES:
                raise ValueError(
                    f"API response exceeds {MAX_SOURCE_BYTES} byte limit for source {source.get('id', '?')}"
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


def fetch_file_source(source: dict[str, Any]) -> list[Proxy]:
    """Load proxies from a local file inside ROOT (bounded to MAX_SOURCE_BYTES)."""
    proxies: list[Proxy] = []
    sid = str(source.get("id") or "")
    raw_rel = str(source.get("path") or "").strip()
    if not raw_rel:
        print(f"[warn] source {source.get('id', '?')}: empty file path", file=sys.stderr)
        return proxies
    root_resolved = ROOT.resolve()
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
    if size > MAX_SOURCE_BYTES:
        print(
            f"[warn] source {source.get('id', '?')}: file exceeds {MAX_SOURCE_BYTES} byte limit ({size} bytes)",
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


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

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
    tls_context: bool | ssl.SSLContext = True if verify_tls else _ssl_context(verify=False)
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
    tls_context: bool | ssl.SSLContext = _ssl_context(verify=verify_tls)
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
            https_handler = urllib.request.HTTPSHandler(context=_ssl_context(verify=verify_tls))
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


# ---------------------------------------------------------------------------
# Pool state
# ---------------------------------------------------------------------------

def load_pool(pool_path: Path) -> dict[str, Any]:
    if pool_path.exists():
        return json.loads(pool_path.read_text(encoding="utf-8"))
    return {"schema": "reverselab.proxy_pool_state.v1", "proxies": [], "cursor": 0, "updated": 0.0}


def save_pool(pool_path: Path, pool: dict[str, Any]) -> None:
    pool["updated"] = time.time()
    pool_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = pool_path.with_name(f"{pool_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(pool, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(pool_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _normalize_pool_entry_url(entry: dict[str, Any]) -> str:
    """Return canonical Proxy.url for a raw pool_state.json entry dict."""
    try:
        return Proxy.from_dict(entry).url
    except (TypeError, ValueError):
        return str(entry.get("url") or "").strip()


def _proxies_from_pool(pool: dict[str, Any]) -> list[Proxy]:
    """Deserialize stored proxy dicts, evicting dead entries (3+ consecutive failures)."""
    proxies = [Proxy.from_dict(d) for d in pool.get("proxies", [])]
    cleaned: list[Proxy] = []
    for p in proxies:
        if p.failures >= 3 and not p.alive:
            continue  # evict persistently dead proxy
        cleaned.append(p)
    pool["proxies"] = [asdict(p) for p in cleaned]
    return cleaned


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_fetch(args: argparse.Namespace) -> int:
    config_path = Path(args.sources)
    if not config_path.exists():
        print(f"[error] sources config not found: {config_path}", file=sys.stderr)
        return 1

    sources = load_sources(config_path)
    all_proxies: list[Proxy] = []

    for src in sources:
        stype = src.get("type", "api")
        if stype == "api":
            all_proxies.extend(fetch_api_source(src))
        elif stype == "file":
            all_proxies.extend(fetch_file_source(src))
        elif stype == "inline":
            all_proxies.extend(fetch_inline_source(src))

    print(f"[info] fetched {len(all_proxies)} proxies from {len(sources)} source(s)", file=sys.stderr)

    if args.validate:
        if args.concurrency < 1:
            print("[error] --concurrency must be >= 1", file=sys.stderr)
            return 1
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        test_url = str(cfg.get("test_url") or "").strip() or DEFAULT_TEST_URL
        url_err = validate_http_url(test_url)
        if url_err:
            print(f"[error] invalid test_url: {url_err}", file=sys.stderr)
            return 1
        verify_tls = not getattr(args, "insecure", False)
        all_proxies = validate_batch(
            all_proxies, test_url, args.timeout, args.concurrency, verify_tls=verify_tls
        )
        alive = [p for p in all_proxies if p.alive]
        print(f"[info] {len(alive)}/{len(all_proxies)} alive", file=sys.stderr)
        all_proxies = alive

    if args.limit > 0:
        all_proxies = all_proxies[: args.limit]

    # Save to pool state
    pool = load_pool(Path(args.pool))
    existing_urls = {_normalize_pool_entry_url(p) for p in pool.get("proxies", [])}
    new_count = 0
    for p in all_proxies:
        if p.url not in existing_urls:
            pool["proxies"].append(asdict(p))
            existing_urls.add(p.url)
            new_count += 1
    save_pool(Path(args.pool), pool)
    print(f"[info] added {new_count} new proxies to pool", file=sys.stderr)

    # Print JSON output
    print(json.dumps([asdict(p) for p in all_proxies], ensure_ascii=False, indent=2))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    pool = load_pool(Path(args.pool))
    proxies = _proxies_from_pool(pool)
    if args.alive:
        proxies = [p for p in proxies if p.alive]
    if args.protocol:
        proxies = [p for p in proxies if p.protocol == args.protocol]
    if args.limit > 0:
        proxies = proxies[: args.limit]
    print(json.dumps([asdict(p) for p in proxies], ensure_ascii=False, indent=2))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    if args.concurrency < 1:
        print("[error] --concurrency must be >= 1", file=sys.stderr)
        return 1
    if args.proxy:
        proxies = []
        for raw_p in args.proxy:
            try:
                proxies.append(Proxy(url=raw_p))
            except ValueError as exc:
                print(f"[error] invalid proxy {raw_p!r}: {exc}", file=sys.stderr)
                return 1
    elif args.pool:
        pool = load_pool(Path(args.pool))
        proxies = _proxies_from_pool(pool)
        if args.limit > 0:
            proxies = proxies[: args.limit]
    else:
        print("[error] need --proxy or --pool", file=sys.stderr)
        return 1

    test_url = (args.test_url or "").strip() or DEFAULT_TEST_URL
    url_err = validate_http_url(test_url)
    if url_err:
        print(f"[error] invalid test_url: {url_err}", file=sys.stderr)
        return 1
    verify_tls = not getattr(args, "insecure", False)
    results = validate_batch(
        proxies, test_url, args.timeout, args.concurrency, verify_tls=verify_tls
    )
    alive = [p for p in results if p.alive]
    dead = [p for p in results if not p.alive]
    print(f"[info] {len(alive)} alive, {len(dead)} dead", file=sys.stderr)

    # Update pool if one was loaded
    if args.pool:
        pool = load_pool(Path(args.pool))
        url_map = {p.url: p for p in results}
        for entry in pool.get("proxies", []):
            entry_url = _normalize_pool_entry_url(entry)
            updated = url_map.get(entry_url)
            if updated is not None:
                entry["url"] = updated.url
                entry["protocol"] = updated.protocol
                entry["host"] = updated.host
                entry["port"] = updated.port
                entry["latency_ms"] = updated.latency_ms
                entry["last_checked"] = updated.last_checked
                entry["failures"] = updated.failures
                entry["last_failure"] = updated.last_failure
        _proxies_from_pool(pool)
        save_pool(Path(args.pool), pool)

    print(json.dumps([asdict(p) for p in results], ensure_ascii=False, indent=2))
    return 0


def _default_pool_strategy() -> str:
    example = ROOT / "tools/proxy_pool/proxy_sources.example.json"
    if example.exists():
        try:
            data = json.loads(example.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return str((data.get("pool") or {}).get("strategy", "round_robin"))
        except (OSError, ValueError):
            pass
    return "round_robin"


def cmd_rotate(args: argparse.Namespace) -> int:
    pool = load_pool(Path(args.pool))
    before_count = len(pool.get("proxies", []))
    proxies = _proxies_from_pool(pool)
    alive = [p for p in proxies if p.alive]
    if args.protocol:
        alive = [p for p in alive if p.protocol == args.protocol]

    if not alive:
        if len(pool.get("proxies", [])) != before_count:
            save_pool(Path(args.pool), pool)
        print("[error] no alive proxies in pool", file=sys.stderr)
        return 1

    strategy = args.strategy or _default_pool_strategy()

    if strategy == "random":
        chosen = random.choice(alive)
        if len(pool.get("proxies", [])) != before_count:
            save_pool(Path(args.pool), pool)
    elif strategy == "lowest_latency":
        alive.sort(key=lambda p: p.latency_ms)
        chosen = alive[0]
        if len(pool.get("proxies", [])) != before_count:
            save_pool(Path(args.pool), pool)
    else:
        # round_robin
        cursor = pool.get("cursor", 0) % len(alive)
        chosen = alive[cursor]
        pool["cursor"] = (cursor + 1) % len(alive)
        save_pool(Path(args.pool), pool)

    print(json.dumps(asdict(chosen), ensure_ascii=False, indent=2))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    pool = load_pool(Path(args.pool))
    proxies = _proxies_from_pool(pool)
    alive = [p for p in proxies if p.alive]
    dead = [p for p in proxies if not p.alive]
    stats = {
        "total": len(proxies),
        "alive": len(alive),
        "dead": len(dead),
        "avg_latency_ms": round(sum(p.latency_ms for p in alive) / len(alive), 1) if alive else 0,
        "protocols": {},
        "by_source": {},
        "pool_cursor": pool.get("cursor", 0),
        "last_updated": pool.get("updated", 0),
    }
    for p in proxies:
        stats["protocols"][p.protocol] = stats["protocols"].get(p.protocol, 0) + 1
        stats["by_source"][p.source_id] = stats["by_source"].get(p.source_id, 0) + 1
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="ReverseLab Proxy Pool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("fetch", help="Fetch proxies from configured sources")
    p.add_argument("--sources", default="tools/proxy_pool/proxy_sources.json")
    p.add_argument("--pool", default="tools/proxy_pool/pool_state.json")
    p.add_argument("--validate", action="store_true")
    p.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification during validation")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--concurrency", type=int, default=10)
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("list", help="List proxies in pool")
    p.add_argument("--pool", default="tools/proxy_pool/pool_state.json")
    p.add_argument("--alive", action="store_true")
    p.add_argument("--protocol")
    p.add_argument("--limit", type=int, default=0)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("validate", help="Validate proxies")
    p.add_argument("--proxy", nargs="*")
    p.add_argument("--pool")
    p.add_argument("--test-url", default="https://httpbin.org/ip")
    p.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--concurrency", type=int, default=10)
    p.add_argument("--limit", type=int, default=0)
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("rotate", help="Get next proxy from pool")
    p.add_argument("--pool", default="tools/proxy_pool/pool_state.json")
    p.add_argument("--strategy", choices=["round_robin", "random", "lowest_latency"])
    p.add_argument("--protocol")
    p.set_defaults(func=cmd_rotate)

    p = sub.add_parser("stats", help="Show pool statistics")
    p.add_argument("--pool", default="tools/proxy_pool/pool_state.json")
    p.set_defaults(func=cmd_stats)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
