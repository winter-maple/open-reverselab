"""Non-blocking bidirectional relay and single-hop forward server for Proxy Pipeline."""

from __future__ import annotations

import select
import socket
import ssl
import sys
import threading
from typing import Any

from _pipe_http import _rewrite_http_forward_request
from _pipe_protocol import (
    MAX_CONNECT_HEADER_BYTES,
    MAX_RELAY_BUFFER,
    _BufferedSocket,
    _parse_host_port,
    _read_http_headers,
)
from _pipe_tunnel import _connect_via_proxy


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
