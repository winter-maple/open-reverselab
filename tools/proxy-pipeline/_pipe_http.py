"""HTTP forward request rewriting helpers for Proxy Pipeline."""

from __future__ import annotations

import urllib.parse

from _pipe_protocol import _parse_host_port, _validate_target

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
    }
)
_PROTECTED_END_TO_END_HEADERS: frozenset[str] = frozenset(
    {"host", "content-length", "transfer-encoding"}
)


def _rewrite_http_forward_request(header_bytes: bytes) -> tuple[str, int, bytes]:
    """Rewrite a client proxy HTTP request for direct origin forwarding.

    - Converts absolute-form request targets (`GET http://host/path HTTP/1.1`) to origin-form.
    - Strips hop-by-hop proxy headers (`Proxy-Authorization`, `Proxy-Connection`, etc.).
    - Normalizes `Host:` and appends `Connection: close` so the tunnel is never reused across origins.
    """
    lines = header_bytes.split(b"\r\n")
    first_line = lines[0].decode("latin-1", errors="replace")
    parts = first_line.split()
    if len(parts) != 3:
        raise ValueError(f"Malformed HTTP request line: {first_line!r}")

    method, target, version = parts
    if not version.upper().startswith("HTTP/"):
        raise ValueError(f"Unsupported HTTP version: {version!r}")

    raw_headers = lines[1:]
    dynamic_hop_by_hop: set[str] = set()
    host_header: str | None = None
    for line in raw_headers:
        if b":" not in line:
            continue
        name_b, val_b = line.split(b":", 1)
        name_lower = name_b.strip().decode("latin-1", errors="replace").lower()
        val_text = val_b.strip().decode("latin-1", errors="replace")
        if name_lower == "host" and host_header is None:
            host_header = val_text
        elif name_lower in {"connection", "proxy-connection"}:
            for token in val_text.split(","):
                tok = token.strip().lower()
                if tok and tok not in _PROTECTED_END_TO_END_HEADERS:
                    dynamic_hop_by_hop.add(tok)

    strip_names = _HOP_BY_HOP_HEADERS | dynamic_hop_by_hop

    if target.lower().startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(target)
        scheme = parsed.scheme.lower()
        if scheme != "http":
            raise ValueError(f"Non-CONNECT proxy forwarding only supports http:// URIs, got {scheme!r}")
        if not parsed.hostname:
            raise ValueError(f"Missing host in request URI: {target!r}")
        default_port = 80
        port = parsed.port if parsed.port is not None else default_port
        target_host, target_port, _authority = _validate_target(parsed.hostname, port)
        canonical_host = (
            f"[{target_host}]" if ":" in target_host else target_host
        )
        if target_port != default_port:
            canonical_host = f"{canonical_host}:{target_port}"
        request_target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        effective_host = canonical_host
    else:
        if not host_header:
            raise ValueError("Missing Host header in origin-form HTTP request")
        target_host, target_port = _parse_host_port(host_header, 80)
        request_target = target
        canonical_host = f"[{target_host}]" if ":" in target_host else target_host
        effective_host = (
            f"{canonical_host}:{target_port}" if target_port != 80 else canonical_host
        )

    out_lines: list[bytes] = [f"{method} {request_target} {version}".encode("latin-1")]
    saw_host = False
    for line in raw_headers:
        if not line:
            continue
        if b":" not in line:
            continue
        name_b, _ = line.split(b":", 1)
        name_lower = name_b.strip().decode("latin-1", errors="replace").lower()
        if name_lower in strip_names:
            continue
        if name_lower == "host":
            if not saw_host:
                out_lines.append(f"Host: {effective_host}".encode("latin-1"))
                saw_host = True
            continue
        out_lines.append(line)
    if not saw_host:
        out_lines.append(f"Host: {effective_host}".encode("latin-1"))
    out_lines.append(b"Connection: close")

    rewritten_headers = b"\r\n".join(out_lines) + b"\r\n\r\n"
    return target_host, target_port, rewritten_headers
