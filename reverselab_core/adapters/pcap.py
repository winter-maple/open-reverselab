"""Zero-dependency pure-Python PCAP / PCAPNG packet-capture static analyzer."""

from __future__ import annotations

import hashlib
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from .._binary import PCAP_MAGICS, u16_be
from ._pcap_protocols import (
    _HTTP_REQ_RE as _HTTP_REQ_RE,
    _HTTP_RESP_RE as _HTTP_RESP_RE,
    _decode_l2 as _decode_l2,
    _decode_l3 as _decode_l3,
    _parse_dns_qname as _parse_dns_qname,
    _parse_dns_query as _parse_dns_query,
    _parse_http_headers as _parse_http_headers,
    _parse_tls_sni as _parse_tls_sni,
)

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_PACKETS_HARD = 100_000
_MAX_HTTP_ROWS_HARD = 2_000
_MAX_DNS_QUERIES = 200
_MAX_TLS_SNI = 200
_MAX_CONVERSATIONS = 100
_MAX_TOP_ITEMS = 20

_LINKTYPE_NAMES: dict[int, str] = {
    0: "null",
    1: "ethernet",
    101: "raw_ip",
    113: "linux_sll",
    276: "linux_sll2",
}


def _empty_result(name: str, data: bytes) -> dict[str, Any]:
    return {
        "is_pcap": False,
        "name": name,
        "file_size": len(data),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest().upper(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest().upper(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "unknowns": [],
    }


def _unpack_u16(data: bytes, offset: int, endian: str) -> int:
    return int(struct.unpack_from(f"{endian}H", data, offset)[0])


def _unpack_u32(data: bytes, offset: int, endian: str) -> int:
    return int(struct.unpack_from(f"{endian}I", data, offset)[0])


def _iter_classic_pcap(
    data: bytes,
    max_packets: int,
) -> tuple[str, str, str, list[int], list[tuple[int, int, bytes]], bool]:
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        endian = ">"
    precision = "ns" if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else "us"
    if len(data) < 24:
        return "little" if endian == "<" else "big", precision, "", [], [], True
    maj = _unpack_u16(data, 4, endian)
    minor = _unpack_u16(data, 6, endian)
    linktype = _unpack_u32(data, 20, endian)
    version = f"{maj}.{minor}"

    limit = _MAX_PACKETS_HARD if max_packets <= 0 else min(max_packets, _MAX_PACKETS_HARD)
    packets: list[tuple[int, int, bytes]] = []
    truncated = False
    pos = 24
    file_size = len(data)
    frame_no = 0
    while pos + 16 <= file_size:
        if frame_no >= limit:
            truncated = True
            break
        incl_len = _unpack_u32(data, pos + 8, endian)
        pkt_start = pos + 16
        pkt_end = pkt_start + incl_len
        if pkt_end > file_size:
            truncated = True
            break
        frame_no += 1
        packets.append((frame_no, linktype, data[pkt_start:pkt_end]))
        pos = pkt_end
    return ("little" if endian == "<" else "big"), precision, version, [linktype], packets, truncated


def _iter_pcapng(
    data: bytes,
    max_packets: int,
) -> tuple[str, str, str, list[int], list[tuple[int, int, bytes]], bool]:
    file_size = len(data)
    if file_size < 28:
        return "little", "ns", "", [], [], True
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        return "unknown", "ns", "", [], [], True

    limit = _MAX_PACKETS_HARD if max_packets <= 0 else min(max_packets, _MAX_PACKETS_HARD)
    endian_label = "little" if endian == "<" else "big"
    version = ""
    if_linktypes: list[int] = []
    seen_linktypes: list[int] = []
    packets: list[tuple[int, int, bytes]] = []
    truncated = False
    pos = 0
    frame_no = 0

    while pos + 12 <= file_size:
        block_type = _unpack_u32(data, pos, endian)
        block_len = _unpack_u32(data, pos + 4, endian)
        if block_len < 12 or (block_len % 4) != 0 or pos + block_len > file_size:
            truncated = True
            break
        body_start = pos + 8
        body_end = pos + block_len - 4

        if block_type == 0x0A0D0D0A and body_end - body_start >= 16:
            maj = _unpack_u16(data, body_start + 4, endian)
            minor = _unpack_u16(data, body_start + 6, endian)
            version = f"{maj}.{minor}"
            if_linktypes = []
        elif block_type == 0x00000001 and body_end - body_start >= 8:
            lt = _unpack_u16(data, body_start, endian)
            if_linktypes.append(lt)
            if lt not in seen_linktypes:
                seen_linktypes.append(lt)
        elif block_type == 0x00000006 and body_end - body_start >= 20:
            if frame_no >= limit:
                truncated = True
                break
            iface_id = _unpack_u32(data, body_start, endian)
            cap_len = _unpack_u32(data, body_start + 12, endian)
            pkt_start = body_start + 20
            pkt_end = min(body_end, pkt_start + cap_len)
            lt = if_linktypes[iface_id] if iface_id < len(if_linktypes) else (if_linktypes[0] if if_linktypes else 1)
            frame_no += 1
            packets.append((frame_no, lt, data[pkt_start:pkt_end]))
        elif block_type == 0x00000003 and body_end - body_start >= 4:
            if frame_no >= limit:
                truncated = True
                break
            pkt_start = body_start + 4
            lt = if_linktypes[0] if if_linktypes else 1
            frame_no += 1
            packets.append((frame_no, lt, data[pkt_start:body_end]))

        pos += block_len

    return endian_label, "ns", version, seen_linktypes, packets, truncated



def inspect_pcap_bytes(
    data: bytes,
    name: str = "",
    *,
    max_packets: int = 0,
    max_http_rows: int = 500,
) -> dict[str, Any]:
    """Parse PCAP or PCAPNG capture bytes with zero external dependencies."""
    file_size = len(data)
    if file_size < 4 or data[:4] not in PCAP_MAGICS:
        return _empty_result(name, data)

    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    sha256 = hashlib.sha256(data).hexdigest()

    if data[:4] == b"\x0a\x0d\x0d\x0a":
        fmt = "pcapng"
        endianness, precision, version, linktypes, packets, truncated = _iter_pcapng(data, max_packets)
    else:
        fmt = "pcap"
        endianness, precision, version, linktypes, packets, truncated = _iter_classic_pcap(data, max_packets)

    http_limit = max(1, min(max_http_rows, _MAX_HTTP_ROWS_HARD))
    protocols: Counter[str] = Counter()
    endpoints: Counter[str] = Counter()
    ports: Counter[int] = Counter()
    conversations: Counter[str] = Counter()
    tcp_streams: dict[tuple[tuple[str, int], tuple[str, int]], int] = {}
    http_requests: list[dict[str, str]] = []
    http_responses: list[dict[str, str]] = []
    dns_queries: list[str] = []
    dns_seen: set[str] = set()
    tls_sni: list[str] = []
    tls_seen: set[str] = set()
    suspicious_indicators: list[str] = []
    susp_seen: set[str] = set()
    total_captured_bytes = 0

    for frame_no, linktype, frame in packets:
        total_captured_bytes += len(frame)
        ethertype, l3_payload = _decode_l2(frame, linktype)
        if not ethertype:
            continue
        l3_proto, src_ip, dst_ip, l4_proto, l4_payload = _decode_l3(ethertype, l3_payload)
        if l3_proto:
            protocols[l3_proto] += 1
        if src_ip:
            endpoints[src_ip] += 1
        if dst_ip:
            endpoints[dst_ip] += 1

        if l4_proto == 6 and len(l4_payload) >= 20:  # TCP
            protocols["tcp"] += 1
            src_port = u16_be(l4_payload, 0)
            dst_port = u16_be(l4_payload, 2)
            data_off = ((l4_payload[12] >> 4) & 0x0F) * 4
            ports[src_port] += 1
            ports[dst_port] += 1
            ep_a = (src_ip, src_port)
            ep_b = (dst_ip, dst_port)
            stream_key = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
            if stream_key not in tcp_streams:
                tcp_streams[stream_key] = len(tcp_streams)
            stream_id = tcp_streams[stream_key]
            conv_label = f"{stream_key[0][0]}:{stream_key[0][1]} <-> {stream_key[1][0]}:{stream_key[1][1]} (tcp)"
            conversations[conv_label] += 1

            if 20 <= data_off < len(l4_payload):
                app = l4_payload[data_off:]
                head_end = app.find(b"\r\n\r\n")
                head = app[:head_end] if head_end > 0 else app[:1024]

                req_m = _HTTP_REQ_RE.match(app)
                if req_m:
                    protocols["http"] += 1
                    hdrs = _parse_http_headers(head)
                    method = req_m.group(1).decode("ascii", errors="replace")
                    uri = req_m.group(2).decode("latin-1", errors="replace")
                    if len(http_requests) < http_limit:
                        http_requests.append(
                            {
                                "frame.number": str(frame_no),
                                "ip.src": src_ip,
                                "ip.dst": dst_ip,
                                "tcp.stream": str(stream_id),
                                "http.host": hdrs.get("host", ""),
                                "http.request.method": method,
                                "http.request.uri": uri,
                                "http.user_agent": hdrs.get("user-agent", ""),
                            }
                        )
                    auth_val = hdrs.get("authorization", "")
                    if auth_val:
                        scheme = auth_val.split(" ", 1)[0].strip()
                        if scheme.lower() in {"basic", "bearer"}:
                            note = f"cleartext HTTP Authorization ({scheme}) on {uri[:120]}"
                            if note not in susp_seen:
                                susp_seen.add(note)
                                suspicious_indicators.append(note)
                    continue

                resp_m = _HTTP_RESP_RE.match(app)
                if resp_m:
                    protocols["http"] += 1
                    hdrs = _parse_http_headers(head)
                    if len(http_responses) < http_limit:
                        http_responses.append(
                            {
                                "frame.number": str(frame_no),
                                "ip.src": src_ip,
                                "ip.dst": dst_ip,
                                "tcp.stream": str(stream_id),
                                "http.response.code": resp_m.group(1).decode("ascii", errors="replace"),
                                "http.content_type": hdrs.get("content-type", ""),
                                "http.content_length": hdrs.get("content-length", ""),
                            }
                        )
                    continue

                if len(app) >= 5 and app[0] == 0x16 and app[1] == 0x03:
                    protocols["tls"] += 1
                    sni = _parse_tls_sni(app)
                    if sni and sni not in tls_seen and len(tls_sni) < _MAX_TLS_SNI:
                        tls_seen.add(sni)
                        tls_sni.append(sni)
                elif (src_port == 53 or dst_port == 53) and len(app) >= 15:
                    dns_len = u16_be(app, 0)
                    if 12 <= dns_len <= len(app) - 2:
                        qname = _parse_dns_query(app[2 : 2 + dns_len])
                        if qname:
                            protocols["dns"] += 1
                            if qname not in dns_seen and len(dns_queries) < _MAX_DNS_QUERIES:
                                dns_seen.add(qname)
                                dns_queries.append(qname)

        elif l4_proto == 17 and len(l4_payload) >= 8:  # UDP
            protocols["udp"] += 1
            src_port = u16_be(l4_payload, 0)
            dst_port = u16_be(l4_payload, 2)
            ports[src_port] += 1
            ports[dst_port] += 1
            ep_a = (src_ip, src_port)
            ep_b = (dst_ip, dst_port)
            stream_key = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
            conv_label = f"{stream_key[0][0]}:{stream_key[0][1]} <-> {stream_key[1][0]}:{stream_key[1][1]} (udp)"
            conversations[conv_label] += 1
            if src_port == 53 or dst_port == 53:
                qname = _parse_dns_query(l4_payload[8:])
                if qname:
                    protocols["dns"] += 1
                    if qname not in dns_seen and len(dns_queries) < _MAX_DNS_QUERIES:
                        dns_seen.add(qname)
                        dns_queries.append(qname)

        elif l4_proto == 1:
            protocols["icmp"] += 1
        elif l4_proto == 58:
            protocols["icmpv6"] += 1

    hierarchy_lines = [
        f"Format: {fmt} (v{version or 'unknown'}, {endianness}-endian, {precision})",
        f"Packets: {len(packets)} ({total_captured_bytes} bytes)",
    ]
    for proto_name, count in sorted(protocols.items(), key=lambda kv: (-kv[1], kv[0])):
        hierarchy_lines.append(f"  {proto_name:<10} frames:{count}")
    protocol_hierarchy_text = "\n".join(hierarchy_lines)

    unknowns: list[dict[str, str]] = []
    if protocols.get("tls") or tls_sni:
        unknowns.append({
            "scope": "tls_encrypted_payload",
            "detail": "Encrypted TLS flows detected; application payload requires key log (SSLKEYLOGFILE) or runtime hooking.",
        })
    if truncated:
        unknowns.append({
            "scope": "pcap_truncated",
            "detail": "Packet iteration stopped early (packet limit or truncated record).",
        })

    return {
        "is_pcap": True,
        "name": name,
        "format": fmt,
        "file_size": file_size,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "endianness": endianness,
        "precision": precision,
        "version": version,
        "link_types": [_LINKTYPE_NAMES.get(lt, str(lt)) for lt in linktypes],
        "packet_count": len(packets),
        "total_captured_bytes": total_captured_bytes,
        "truncated": truncated,
        "protocols": dict(protocols),
        "protocol_hierarchy_text": protocol_hierarchy_text,
        "top_endpoints": [{"ip": ip, "packets": cnt} for ip, cnt in endpoints.most_common(_MAX_TOP_ITEMS)],
        "top_ports": [{"port": port, "packets": cnt} for port, cnt in ports.most_common(_MAX_TOP_ITEMS)],
        "conversations": [
            {"flow": flow, "packets": cnt}
            for flow, cnt in conversations.most_common(_MAX_CONVERSATIONS)
        ],
        "http_requests": http_requests,
        "http_responses": http_responses,
        "dns_queries": dns_queries,
        "tls_sni": tls_sni,
        "suspicious_indicators": suspicious_indicators,
        "unknowns": unknowns,
    }


def inspect_pcap(
    path: str | Path,
    *,
    max_packets: int = 0,
    max_http_rows: int = 500,
) -> dict[str, Any]:
    """Read and inspect a PCAP/PCAPNG capture from disk with zero external dependencies."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"target file does not exist: {target}")
    with target.open("rb") as fh:
        data = fh.read(_MAX_FILE_BYTES)
    return inspect_pcap_bytes(data, name=target.name, max_packets=max_packets, max_http_rows=max_http_rows)
