"""Protocol parsing, validation, and buffered socket primitives for Proxy Pipeline."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import Any

MAX_CONNECT_HEADER_BYTES = 16 * 1024
MAX_RELAY_BUFFER = 256 * 1024
_DEFAULT_PROXY_PORTS = {
    "http": 8080,
    "https": 443,
    "socks5": 1080,
    "socks5h": 1080,
    "socks4": 1080,
    "socks4a": 1080,
}


class _BufferedSocket:
    """Thin socket wrapper that replays leftover bytes read past HTTP CONNECT headers."""

    def __init__(self, sock: socket.socket, initial: bytes) -> None:
        self._sock = sock
        self._buf = bytearray(initial)

    def pop_buffered(self) -> bytes:
        data = bytes(self._buf)
        self._buf.clear()
        return data

    def has_buffered(self) -> bool:
        return bool(self._buf)

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        if self._buf and flags == 0:
            out = bytes(self._buf[:bufsize])
            del self._buf[:bufsize]
            return out
        return self._sock.recv(bufsize, flags)

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> _BufferedSocket:
        return self

    def __exit__(self, *exc: object) -> bool:
        self.close()
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _parse_proxy_url(proxy_url: str) -> tuple[str, str, int, str | None, str | None]:
    """Parse proxy URL with urllib.parse.urlsplit (supports user:pass and IPv6)."""
    raw = str(proxy_url or "").strip()
    if not raw:
        raise ValueError("Proxy URL must not be empty")
    parse_target = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlsplit(parse_target)
    protocol = (parsed.scheme or "http").lower()
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid proxy URL (missing host): {proxy_url!r}")
    port = parsed.port if parsed.port is not None else _DEFAULT_PROXY_PORTS.get(protocol, 8080)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid proxy port: {port}")
    username = urllib.parse.unquote(parsed.username) if parsed.username is not None else None
    password = urllib.parse.unquote(parsed.password) if parsed.password is not None else None
    return protocol, host, port, username, password


def _validate_target(target_host: str, target_port: int) -> tuple[str, int, str]:
    """Validate tunnel target host/port (reject CRLF/whitespace/control chars) and format authority."""
    if not isinstance(target_host, str) or not target_host:
        raise ValueError("Target host must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in target_host):
        raise ValueError(f"Invalid target host (forbidden whitespace/control char): {target_host!r}")
    if isinstance(target_port, bool):
        raise ValueError(f"Invalid target port: {target_port!r}")
    port = int(target_port)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid target port: {port}")

    clean_host = target_host
    if clean_host.startswith("[") and clean_host.endswith("]"):
        inner = clean_host[1:-1]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValueError(f"Invalid bracketed IPv6 target host: {target_host!r}") from exc
        clean_host = inner
        authority = f"[{clean_host}]:{port}"
    elif ":" in clean_host:
        try:
            ipaddress.IPv6Address(clean_host)
        except ValueError as exc:
            raise ValueError(f"Invalid target host (unexpected ':'): {target_host!r}") from exc
        authority = f"[{clean_host}]:{port}"
    else:
        if any(ch in clean_host for ch in ("/", "\\", "@", "?", "#")):
            raise ValueError(f"Invalid target host: {target_host!r}")
        authority = f"{clean_host}:{port}"

    return clean_host, port, authority


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Parse strict host[:port] or [ipv6][:port] safely via urlsplit."""
    raw = str(authority or "").strip()
    if not raw or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Invalid host/authority: {authority!r}")
    if any(ch in raw for ch in ("@", "/", "\\", "?", "#")):
        raise ValueError(f"Invalid host/authority (forbidden delimiter): {authority!r}")
    parsed = urllib.parse.urlsplit(f"http://{raw}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"Invalid host/authority (unexpected URI component): {authority!r}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"Missing host in authority: {authority!r}")
    port = parsed.port if parsed.port is not None else default_port
    clean_host, valid_port, _ = _validate_target(host, port)
    return clean_host, valid_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly `n` bytes from a blocking socket, handling TCP fragmentation."""
    if n < 0:
        raise ValueError(f"Expected non-negative byte count, got {n}")
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError(f"Peer closed connection after {n - remaining}/{n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_http_headers(sock: socket.socket, max_bytes: int = MAX_CONNECT_HEADER_BYTES) -> tuple[bytes, bytes]:
    """Read HTTP header block up to CRLFCRLF (bounded by `max_bytes`), returning (header_bytes, leftover)."""
    buf = bytearray()
    while True:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            if sep > max_bytes:
                raise ConnectionError(f"HTTP headers exceeded {max_bytes} bytes")
            return bytes(buf[:sep]), bytes(buf[sep + 4:])
        if len(buf) >= max_bytes + 4:
            raise ConnectionError(f"HTTP headers exceeded {max_bytes} bytes")
        to_read = min(4096, max_bytes + 4 - len(buf))
        chunk = sock.recv(to_read)
        if not chunk:
            raise ConnectionError("Connection closed before HTTP headers completed")
        buf.extend(chunk)
