"""Upstream HTTP/HTTPS CONNECT and SOCKS5 tunneling helpers for Proxy Pipeline."""

from __future__ import annotations

import base64
import ipaddress
import socket
import ssl

from _pipe_protocol import (
    MAX_CONNECT_HEADER_BYTES,
    _BufferedSocket,
    _parse_proxy_url,
    _read_http_headers,
    _recv_exact,
    _validate_target,
)


def _connect_http_tunnel(
    sock: socket.socket,
    authority: str,
    username: str | None,
    password: str | None,
) -> socket.socket:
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


def _connect_socks5_tunnel(
    sock: socket.socket,
    clean_host: str,
    port_num: int,
    username: str | None,
    password: str | None,
) -> socket.socket:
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
            return _connect_http_tunnel(sock, authority, username, password)

        return _connect_socks5_tunnel(sock, clean_host, port_num, username, password)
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
