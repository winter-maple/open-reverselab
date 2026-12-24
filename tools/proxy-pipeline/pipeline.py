#!/usr/bin/env python3
"""
Proxy Pipeline — multi-hop proxy chaining and routing.

Usage:
  python tools/proxy-pipeline/pipeline.py forward --listen 9090 --via socks5://127.0.0.1:1080
  python tools/proxy-pipeline/pipeline.py chain --config pipeline_config.json
  python tools/proxy-pipeline/pipeline.py route --config pipeline_config.json --rule rule_burp
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

_TOOL_DIR = Path(__file__).resolve().parent
ROOT = _TOOL_DIR.parents[1]
if str(_TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOL_DIR))

from _pipe_http import (  # noqa: E402, F401
    _HOP_BY_HOP_HEADERS,
    _PROTECTED_END_TO_END_HEADERS,
    _rewrite_http_forward_request,
)
from _pipe_protocol import (  # noqa: E402, F401
    _DEFAULT_PROXY_PORTS,
    MAX_CONNECT_HEADER_BYTES,
    MAX_RELAY_BUFFER,
    _BufferedSocket,
    _parse_host_port,
    _parse_proxy_url,
    _read_http_headers,
    _recv_exact,
    _validate_target,
)
from _pipe_relay import (  # noqa: E402, F401
    _is_tls_socket,
    _relay,
    _unwrap_socket,
    forward_server,
)
from _pipe_tunnel import (  # noqa: E402, F401
    _connect_via_proxy,
    connect_chain,
)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_forward(args: argparse.Namespace) -> int:
    if not args.via:
        print("[error] need at least one --via proxy URL", file=sys.stderr)
        return 1
    upstream = args.via[0]
    print(f"[proxy-pipeline] forward {args.listen}:{args.port} -> {upstream}", file=sys.stderr)
    forward_server(args.listen, args.port, upstream, args.timeout)
    return 0


def cmd_chain(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"[error] config not found: {config_path}", file=sys.stderr)
        return 1

    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        print(f"[error] config must be a JSON object: {config_path}", file=sys.stderr)
        return 1
    raw_hops = cfg.get("hops")
    hops = raw_hops if isinstance(raw_hops, list) else []
    enabled_hops = [h for h in hops if isinstance(h, dict) and h.get("enabled", True) and h.get("proxy")]
    hop_urls = [str(h["proxy"]) for h in enabled_hops]

    print(f"[proxy-pipeline] chain: {' -> '.join(hop_urls)}", file=sys.stderr)
    print("[info] multi-hop chaining requires a dedicated proxy library (see README)", file=sys.stderr)

    print(json.dumps({"hops": [{"id": h.get("id", ""), "proxy": h["proxy"]} for h in enabled_hops]}, ensure_ascii=False, indent=2))
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"[error] config not found: {config_path}", file=sys.stderr)
        return 1

    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        print(f"[error] config must be a JSON object: {config_path}", file=sys.stderr)
        return 1
    raw_rules = cfg.get("rules")
    rules = raw_rules if isinstance(raw_rules, list) else []
    rule = next((r for r in rules if isinstance(r, dict) and r.get("id") == args.rule), None)
    if not rule:
        print(f"[error] rule not found: {args.rule}", file=sys.stderr)
        return 1

    print(f"[proxy-pipeline] route {rule.get('id', '')}: {rule.get('comment', '')}", file=sys.stderr)
    listen = rule.get("listen") if isinstance(rule.get("listen"), dict) else {}
    host = listen.get("host", "127.0.0.1")
    port = listen.get("port", 9090)

    if rule.get("target") == "pool":
        pool_state = Path(rule.get("pool_state", "tools/proxy_pool/pool_state.json"))
        if not pool_state.exists():
            print("[error] pool state not found; run proxy_pool fetch first", file=sys.stderr)
            return 1
        pool = json.loads(pool_state.read_text(encoding="utf-8"))
        raw_proxies = pool.get("proxies") if isinstance(pool, dict) else None
        proxies = [
            p
            for p in (raw_proxies if isinstance(raw_proxies, list) else [])
            if isinstance(p, dict)
            and isinstance(p.get("latency_ms"), (int, float))
            and not isinstance(p.get("latency_ms"), bool)
            and p["latency_ms"] > 0
            and p.get("url")
        ]
        if not proxies:
            print("[error] no alive proxies in pool", file=sys.stderr)
            return 1
        proxies.sort(key=lambda p: p["latency_ms"])
        upstream = str(proxies[0]["url"])
        print(f"[proxy-pipeline] pool -> {upstream}", file=sys.stderr)
    else:
        raw_hops = cfg.get("hops")
        hops = raw_hops if isinstance(raw_hops, list) else []
        hop = next((h for h in hops if isinstance(h, dict) and h.get("id") == rule.get("target") and h.get("proxy")), None)
        if not hop:
            print(f"[error] target hop not found: {rule.get('target')}", file=sys.stderr)
            return 1
        upstream = str(hop["proxy"])
        print(f"[proxy-pipeline] hop -> {upstream}", file=sys.stderr)

    forward_server(host, port, upstream, args.timeout)
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """Test connectivity through a chain of proxies to a target."""
    target_host = args.target
    target_port = 443 if args.port is None else args.port
    hops = args.via or []

    print(f"[proxy-pipeline] test: {' -> '.join(hops)} -> {target_host}:{target_port}", file=sys.stderr)

    if isinstance(target_port, bool) or not (1 <= target_port <= 65535):
        print(
            json.dumps(
                {
                    "ok": False,
                    "target": f"{target_host}:{target_port}",
                    "hops": hops,
                    "latency_ms": 0.0,
                    "error": f"invalid port: {target_port}",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1
    if isinstance(args.timeout, bool) or args.timeout <= 0:
        print(
            json.dumps(
                {
                    "ok": False,
                    "target": f"{target_host}:{target_port}",
                    "hops": hops,
                    "latency_ms": 0.0,
                    "error": f"timeout must be positive: {args.timeout}",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1

    start = time.time()
    try:
        if not hops:
            sock = socket.create_connection((target_host, target_port), timeout=args.timeout)
        elif len(hops) == 1:
            sock = _connect_via_proxy(target_host, target_port, hops[0], args.timeout)
        else:
            print("[error] multi-hop test not yet supported", file=sys.stderr)
            return 1

        elapsed = round((time.time() - start) * 1000, 1)
        result = {
            "ok": True,
            "target": f"{target_host}:{target_port}",
            "hops": hops,
            "latency_ms": elapsed,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        sock.close()
        return 0
    except Exception as exc:
        elapsed = round((time.time() - start) * 1000, 1)
        result = {
            "ok": False,
            "target": f"{target_host}:{target_port}",
            "hops": hops,
            "latency_ms": elapsed,
            "error": str(exc),
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="ReverseLab Proxy Pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("forward", help="Start a local forward proxy → upstream proxy")
    p.add_argument("--listen", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9090)
    p.add_argument("--via", nargs="*", help="Upstream proxy URL(s)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.set_defaults(func=cmd_forward)

    p = sub.add_parser("chain", help="Show the proxy chain from config")
    p.add_argument("--config", default="tools/proxy-pipeline/pipeline_config.json")
    p.set_defaults(func=cmd_chain)

    p = sub.add_parser("route", help="Start a forward proxy using a named routing rule")
    p.add_argument("--config", default="tools/proxy-pipeline/pipeline_config.json")
    p.add_argument("--rule", required=True, help="Rule ID from pipeline config")
    p.add_argument("--timeout", type=float, default=10.0)
    p.set_defaults(func=cmd_route)

    p = sub.add_parser("test", help="Test connectivity through proxy chain to target")
    p.add_argument("target", help="Target hostname or IP")
    p.add_argument("--port", type=int, help="Target port (default: 443)")
    p.add_argument("--via", nargs="*", help="Proxy hops")
    p.add_argument("--timeout", type=float, default=10.0)
    p.set_defaults(func=cmd_test)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
