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
import json
import random
import sys
from dataclasses import asdict
from pathlib import Path

_TOOL_DIR = Path(__file__).resolve().parent
ROOT = _TOOL_DIR.parents[1]
for _entry in (str(ROOT), str(_TOOL_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

import _pool_sources  # noqa: E402
import _pool_state  # noqa: E402
from _pool_models import (  # noqa: E402, F401
    _DEFAULT_PORTS,
    _MAX_VALIDATE_BODY_BYTES,
    DEFAULT_TEST_URL,
    MAX_SOURCE_BYTES,
    Proxy,
    _MissingDependencyError,
    _ssl_context,
    _StrictProxyHandler,
    _urllib_proxy_handler,
)
from _pool_sources import (  # noqa: E402, F401
    _safe_proxy,
    fetch_inline_source,
    load_sources,
)
from _pool_state import (  # noqa: E402, F401
    _normalize_pool_entry_url,
    _proxies_from_pool,
    load_pool,
    save_pool,
)
from _pool_validator import (  # noqa: E402, F401
    _validate_https_proxy,
    _validate_socks_proxy,
    validate_batch,
    validate_proxy,
)
from reverselab_core.http_safety import validate_http_url  # noqa: E402


def fetch_api_source(source: dict) -> list[Proxy]:
    """Fetch proxies from an API source (respecting module-level MAX_SOURCE_BYTES)."""
    return _pool_sources.fetch_api_source(source, max_source_bytes=MAX_SOURCE_BYTES)


def fetch_file_source(source: dict) -> list[Proxy]:
    """Load proxies from a local file inside ROOT (respecting module-level ROOT & MAX_SOURCE_BYTES)."""
    return _pool_sources.fetch_file_source(source, root=ROOT, max_source_bytes=MAX_SOURCE_BYTES)


def _default_pool_strategy() -> str:
    return _pool_state._default_pool_strategy(ROOT)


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
