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
import base64
import ipaddress
import json
import select
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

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


# ---------------------------------------------------------------------------
# Protocol parsing & validation helpers
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# CONNECT tunnel through a chain of proxies
# ---------------------------------------------------------------------------

def _connect_via_proxy(
    target_host: str,
    target_port: int,
    proxy_url: str,
    timeout: float = 10.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> socket.socket:
    """Establish a TCP connection to target through a single HTTP/HTTPS/SOCKS5 proxy."""
    clean_host, port_num, authority = _validate_target(target_host, target_port)
    protocol, proxy_host, proxy_port, username, password = _parse_proxy_url(proxy_url)

    if protocol in ("socks4", "socks4a"):
        raise ValueError("socks4 is not supported; use socks5 or http")
    if protocol not in ("http", "https", "socks5", "socks5h"):
        raise ValueError(f"Unsupported proxy protocol: {protocol}")

    sock: socket.socket = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        if protocol == "https":
            ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=proxy_host)

        if protocol in ("http", "https"):
            # HTTP CONNECT tunnel
            lines = [
                f"CONNECT {authority} HTTP/1.1",
                f"Host: {authority}",
            ]
            if username is not None:
                token = base64.b64encode(f"{username}:{password or ''}".encode()).decode("ascii")
                lines.append(f"Proxy-Authorization: Basic {token}")
            connect_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
            sock.sendall(connect_req)

            header_bytes, leftover = _read_http_headers(sock, MAX_CONNECT_HEADER_BYTES)
            status_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            status_parts = status_line.split()
            if len(status_parts) < 2 or status_parts[1] != "200":
                raise ConnectionError(f"Proxy CONNECT failed: {status_line}")
            if leftover:
                return _BufferedSocket(sock, leftover)  # type: ignore[return-value]
            return sock

        # SOCKS5 handshake (RFC 1928 + optional RFC 1929 user/pass auth)
        if username is not None:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting[0] != 0x05:
            raise ConnectionError(f"SOCKS5 greeting failed: {greeting.hex()}")
        chosen_method = greeting[1]
        if chosen_method == 0x02:
            if username is None:
                raise ConnectionError("SOCKS5 proxy requested username/password auth but none configured")
            u_bytes = username.encode("utf-8")
            p_bytes = (password or "").encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise ValueError("SOCKS5 credentials exceed 255 bytes")
            sock.sendall(b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
            auth_resp = _recv_exact(sock, 2)
            if auth_resp[1] != 0x00:
                raise ConnectionError(f"SOCKS5 auth failed: {auth_resp.hex()}")
        elif chosen_method != 0x00:
            raise ConnectionError(f"SOCKS5 auth method rejected: 0x{chosen_method:02x}")

        # Build SOCKS5 CONNECT request
        addr_part: bytes
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                addr_part = b"\x01" + ip_obj.packed
            else:
                addr_part = b"\x04" + ip_obj.packed
        except ValueError:
            host_bytes = clean_host.encode("utf-8")
            if not (1 <= len(host_bytes) <= 255):
                raise ValueError(f"SOCKS5 domain length out of range: {len(host_bytes)}") from None
            addr_part = b"\x03" + bytes([len(host_bytes)]) + host_bytes

        req = b"\x05\x01\x00" + addr_part + port_num.to_bytes(2, "big")
        sock.sendall(req)

        # Read SOCKS5 CONNECT reply header (VER, REP, RSV, ATYP) and exact BND.ADDR + BND.PORT
        reply_hdr = _recv_exact(sock, 4)
        ver, rep, _rsv, atyp = reply_hdr[0], reply_hdr[1], reply_hdr[2], reply_hdr[3]
        if ver != 0x05 or rep != 0x00:
            raise ConnectionError(f"SOCKS5 connect failed: {reply_hdr.hex()}")
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x03:
            domain_len = _recv_exact(sock, 1)[0]
            _recv_exact(sock, domain_len)
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        else:
            raise ConnectionError(f"Unsupported SOCKS5 reply ATYP: 0x{atyp:02x}")
        _recv_exact(sock, 2)  # BND.PORT
        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def connect_chain(target_host: str, target_port: int, hops: list[str], timeout: float = 10.0) -> socket.socket:
    """Connect through a chain of proxies. Only single-hop is currently supported."""
    if not hops:
        return socket.create_connection((target_host, target_port), timeout=timeout)

    if len(hops) >= 2:
        raise NotImplementedError(
            "Multi-hop proxy chaining requires a proper proxy library (e.g., aiohttp, httpx). "
            "Use a single proxy or tools like proxychains for multi-hop."
        )

    return _connect_via_proxy(target_host, target_port, hops[0], timeout)


# ---------------------------------------------------------------------------
# Forward proxy server (single hop)
# ---------------------------------------------------------------------------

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
        target_host, target_port, authority = _validate_target(parsed.hostname, port)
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


def forward_server(listen_host: str, listen_port: int, upstream_proxy: str, timeout: float = 10.0) -> None:
    """Run a simple HTTP forward proxy that routes through an upstream proxy."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen_host, listen_port))
    server.listen(5)
    print(f"[proxy-pipeline] listening on {listen_host}:{listen_port} -> {upstream_proxy}", file=sys.stderr)

    def handle_client(client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(timeout)
            try:
                header_bytes, client_leftover = _read_http_headers(client_sock, MAX_CONNECT_HEADER_BYTES)
            except ConnectionError:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                client_sock.close()
                return

            lines = header_bytes.split(b"\r\n")
            first_line = lines[0].decode("latin-1", errors="replace")
            parts = first_line.split()
            if len(parts) < 3:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                client_sock.close()
                return

            method, target, _ = parts
            if method.upper() == "CONNECT":
                try:
                    target_host, target_port = _parse_host_port(target, 443)
                except ValueError:
                    client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    client_sock.close()
                    return

                upstream: socket.socket | None = None
                try:
                    upstream = _connect_via_proxy(target_host, target_port, upstream_proxy, timeout)
                    client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                except Exception as exc:
                    if upstream is not None:
                        try:
                            upstream.close()
                        except Exception:
                            pass
                    try:
                        client_sock.sendall(f"HTTP/1.1 502 Bad Gateway\r\n\r\n{exc}".encode())
                    except Exception:
                        pass
                    client_sock.close()
                    return

                # Bidirectional relay (preserve any pipelined client bytes or upstream banner bytes)
                client_peer: Any = _BufferedSocket(client_sock, client_leftover) if client_leftover else client_sock
                _relay(client_peer, upstream)
            else:
                try:
                    target_host, target_port, rewritten_headers = _rewrite_http_forward_request(header_bytes)
                except ValueError:
                    client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    client_sock.close()
                    return

                raw_request = rewritten_headers + client_leftover
                upstream = None
                try:
                    upstream = _connect_via_proxy(target_host, target_port, upstream_proxy, timeout)
                    upstream.sendall(raw_request)
                except Exception as exc:
                    if upstream is not None:
                        try:
                            upstream.close()
                        except Exception:
                            pass
                    try:
                        client_sock.sendall(f"HTTP/1.1 502 Bad Gateway\r\n\r\n{exc}".encode())
                    except Exception:
                        pass
                    client_sock.close()
                    return

                _relay(client_sock, upstream)

        except Exception as exc:
            print(f"[proxy-pipeline] client error: {exc}", file=sys.stderr)
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    while True:
        try:
            client, _addr = server.accept()
            t = threading.Thread(target=handle_client, args=(client,), daemon=True)
            t.start()
        except KeyboardInterrupt:
            print("\n[proxy-pipeline] shutting down", file=sys.stderr)
            break

    server.close()


def _unwrap_socket(sock: Any) -> tuple[socket.socket, bytes]:
    if isinstance(sock, _BufferedSocket):
        return sock._sock, sock.pop_buffered()
    return sock, b""


def _is_tls_socket(sock: Any) -> bool:
    return isinstance(sock, ssl.SSLSocket) or callable(getattr(sock, "pending", None))


def _relay(a: Any, b: Any, *, idle_timeout: float = 30.0) -> None:
    """Non-blocking buffered bidirectional relay supporting backpressure, TLS want-read/write, and half-close."""
    sock_a, init_from_a = _unwrap_socket(a)
    sock_b, init_from_b = _unwrap_socket(b)
    buf_to_b = bytearray(init_from_a)
    buf_to_a = bytearray(init_from_b)
    eof_a = False
    eof_b = False
    shut_wr_a = False
    shut_wr_b = False
    is_tls_a = _is_tls_socket(sock_a)
    is_tls_b = _is_tls_socket(sock_b)
    send_wants_read_a = False
    send_wants_read_b = False
    recv_wants_write_a = False
    recv_wants_write_b = False

    sock_a.setblocking(False)
    sock_b.setblocking(False)
    try:
        while True:
            if eof_a and not buf_to_b and not shut_wr_b:
                # Never call SSLSocket.shutdown(SHUT_WR) while still reading from the TLS peer:
                # Python's SSLSocket.shutdown() clears _sslobj and breaks subsequent TLS recv().
                if not is_tls_b or eof_b:
                    try:
                        sock_b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                shut_wr_b = True
                send_wants_read_b = False
            if eof_b and not buf_to_a and not shut_wr_a:
                if not is_tls_a or eof_a:
                    try:
                        sock_a.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                shut_wr_a = True
                send_wants_read_a = False
            if eof_a and eof_b and not buf_to_b and not buf_to_a:
                break

            want_recv_a = (not eof_a) and (len(buf_to_b) < MAX_RELAY_BUFFER)
            want_recv_b = (not eof_b) and (len(buf_to_a) < MAX_RELAY_BUFFER)
            want_send_a = bool(buf_to_a) and (not shut_wr_a)
            want_send_b = bool(buf_to_b) and (not shut_wr_b)

            if not want_recv_a:
                recv_wants_write_a = False
            if not want_recv_b:
                recv_wants_write_b = False
            if not want_send_a:
                send_wants_read_a = False
            if not want_send_b:
                send_wants_read_b = False

            rlist: list[socket.socket] = []
            wlist: list[socket.socket] = []

            if (want_recv_a and not recv_wants_write_a and not send_wants_read_a) or (
                want_send_a and send_wants_read_a
            ):
                rlist.append(sock_a)
            if (want_send_a and not send_wants_read_a and not recv_wants_write_a) or (
                want_recv_a and recv_wants_write_a
            ):
                wlist.append(sock_a)

            if (want_recv_b and not recv_wants_write_b and not send_wants_read_b) or (
                want_send_b and send_wants_read_b
            ):
                rlist.append(sock_b)
            if (want_send_b and not send_wants_read_b and not recv_wants_write_b) or (
                want_recv_b and recv_wants_write_b
            ):
                wlist.append(sock_b)

            if not rlist and not wlist:
                break

            pending_readable: list[socket.socket] = []
            if (
                want_recv_a
                and not recv_wants_write_a
                and not send_wants_read_a
                and callable(getattr(sock_a, "pending", None))
                and sock_a.pending() > 0
            ):
                pending_readable.append(sock_a)
            if (
                want_recv_b
                and not recv_wants_write_b
                and not send_wants_read_b
                and callable(getattr(sock_b, "pending", None))
                and sock_b.pending() > 0
            ):
                pending_readable.append(sock_b)

            if pending_readable:
                readable = pending_readable
                writable: list[socket.socket] = []
                if wlist:
                    _, writable, exceptional = select.select([], wlist, wlist, 0)
                    if exceptional:
                        break
            else:
                xlist_in = list(dict.fromkeys(rlist + wlist))
                readable, writable, exceptional = select.select(rlist, wlist, xlist_in, idle_timeout)
                if not readable and not writable and not exceptional:
                    break  # idle timeout
                if exceptional:
                    break

            send_ready: list[socket.socket] = []
            if want_send_b and not recv_wants_write_b:
                if (sock_b in readable) if send_wants_read_b else (sock_b in writable):
                    send_ready.append(sock_b)
            if want_send_a and not recv_wants_write_a:
                if (sock_a in readable) if send_wants_read_a else (sock_a in writable):
                    send_ready.append(sock_a)

            # Drain send buffers first so reads can resume under backpressure
            for sock in send_ready:
                is_b = sock is sock_b
                buf = buf_to_b if is_b else buf_to_a
                if not buf:
                    continue
                try:
                    sent = sock.send(buf)
                    if sent == 0:
                        buf.clear()
                        if is_b:
                            eof_a = True
                            shut_wr_b = True
                            send_wants_read_b = False
                            recv_wants_write_a = False
                        else:
                            eof_b = True
                            shut_wr_a = True
                            send_wants_read_a = False
                            recv_wants_write_b = False
                    else:
                        del buf[:sent]
                        if is_b:
                            send_wants_read_b = False
                        else:
                            send_wants_read_a = False
                except ssl.SSLWantReadError:
                    if is_b:
                        send_wants_read_b = True
                    else:
                        send_wants_read_a = True
                except (BlockingIOError, ssl.SSLWantWriteError):
                    if is_b:
                        send_wants_read_b = False
                    else:
                        send_wants_read_a = False
                except (ConnectionError, OSError):
                    buf.clear()
                    if is_b:
                        eof_a = True
                        shut_wr_b = True
                        send_wants_read_b = False
                        recv_wants_write_a = False
                    else:
                        eof_b = True
                        shut_wr_a = True
                        send_wants_read_a = False
                        recv_wants_write_b = False

            recv_ready: list[socket.socket] = []
            if want_recv_a and not eof_a and not send_wants_read_a:
                if (sock_a in writable) if recv_wants_write_a else (sock_a in readable):
                    recv_ready.append(sock_a)
            if want_recv_b and not eof_b and not send_wants_read_b:
                if (sock_b in writable) if recv_wants_write_b else (sock_b in readable):
                    recv_ready.append(sock_b)

            for sock in recv_ready:
                is_a = sock is sock_a
                buf = buf_to_b if is_a else buf_to_a
                budget = MAX_RELAY_BUFFER - len(buf)
                if budget <= 0:
                    continue
                try:
                    data = sock.recv(min(16384, budget))
                except ssl.SSLWantWriteError:
                    if is_a:
                        recv_wants_write_a = True
                    else:
                        recv_wants_write_b = True
                    continue
                except (BlockingIOError, ssl.SSLWantReadError):
                    if is_a:
                        recv_wants_write_a = False
                    else:
                        recv_wants_write_b = False
                    continue
                except (ConnectionError, OSError):
                    data = b""
                if is_a:
                    recv_wants_write_a = False
                else:
                    recv_wants_write_b = False
                if not data:
                    if is_a:
                        eof_a = True
                    else:
                        eof_b = True
                else:
                    buf.extend(data)
    except Exception:
        pass
    finally:
        try:
            sock_a.close()
        except Exception:
            pass
        try:
            sock_b.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_forward(args: argparse.Namespace) -> int:
    if not args.via:
        print("[error] need at least one --via proxy URL", file=sys.stderr)
        return 1
    # Use first proxy as the upstream (multi-hop not yet implemented)
    upstream = args.via[0]
    print(f"[proxy-pipeline] forward {args.listen}:{args.port} → {upstream}", file=sys.stderr)
    forward_server(args.listen, args.port, upstream, args.timeout)
    return 0


def cmd_chain(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"[error] config not found: {config_path}", file=sys.stderr)
        return 1

    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    hops = cfg.get("hops", [])
    enabled_hops = [h for h in hops if h.get("enabled", True)]
    hop_urls = [h["proxy"] for h in enabled_hops]

    print(f"[proxy-pipeline] chain: {' → '.join(hop_urls)}", file=sys.stderr)
    print("[info] multi-hop chaining requires a dedicated proxy library (see README)", file=sys.stderr)

    # Print the configured chain as JSON for external tools to consume
    print(json.dumps({"hops": [{"id": h["id"], "proxy": h["proxy"]} for h in enabled_hops]}, ensure_ascii=False, indent=2))
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"[error] config not found: {config_path}", file=sys.stderr)
        return 1

    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    rules = cfg.get("rules", [])
    rule = next((r for r in rules if r["id"] == args.rule), None)
    if not rule:
        print(f"[error] rule not found: {args.rule}", file=sys.stderr)
        return 1

    print(f"[proxy-pipeline] route {rule['id']}: {rule.get('comment', '')}", file=sys.stderr)
    listen = rule.get("listen", {})
    host = listen.get("host", "127.0.0.1")
    port = listen.get("port", 9090)

    if rule.get("target") == "pool":
        pool_state = Path(rule.get("pool_state", "tools/proxy_pool/pool_state.json"))
        if not pool_state.exists():
            print("[error] pool state not found; run proxy_pool fetch first", file=sys.stderr)
            return 1
        pool = json.loads(pool_state.read_text(encoding="utf-8"))
        proxies = [p for p in pool.get("proxies", []) if p.get("latency_ms", 0) > 0]
        if not proxies:
            print("[error] no alive proxies in pool", file=sys.stderr)
            return 1
        proxies.sort(key=lambda p: p.get("latency_ms", 99999))
        upstream = proxies[0]["url"]
        print(f"[proxy-pipeline] pool → {upstream}", file=sys.stderr)
    else:
        # Direct hop reference
        hops = cfg.get("hops", [])
        hop = next((h for h in hops if h["id"] == rule["target"]), None)
        if not hop:
            print(f"[error] target hop not found: {rule['target']}", file=sys.stderr)
            return 1
        upstream = hop["proxy"]
        print(f"[proxy-pipeline] hop → {upstream}", file=sys.stderr)

    forward_server(host, port, upstream, args.timeout)
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """Test connectivity through a chain of proxies to a target."""
    target_host = args.target
    target_port = args.port or 443
    hops = args.via or []

    print(f"[proxy-pipeline] test: {' → '.join(hops)} → {target_host}:{target_port}", file=sys.stderr)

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
