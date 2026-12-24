"""Pure L2/L3/DNS/TLS-SNI/HTTP protocol decoders for `reverselab_core.adapters.pcap`."""

from __future__ import annotations

import re
import socket

from .._binary import u16_be, u32_le

_HTTP_REQ_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]\r\n"
)
_HTTP_RESP_RE = re.compile(rb"^HTTP/1\.[01] (\d{3})(?: [^\r\n]*)?\r\n")


def _decode_l2(frame: bytes, linktype: int) -> tuple[int, bytes]:
    """Return `(ethertype, l3_payload)` or `(0, b'')`."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return 0, b""
        ethertype = u16_be(frame, 12)
        pos = 14
        # Peel 802.1Q / 802.1ad VLAN tags
        while ethertype in (0x8100, 0x88A8) and pos + 4 <= len(frame):
            ethertype = u16_be(frame, pos + 2)
            pos += 4
        return ethertype, frame[pos:]
    if linktype == 0:  # BSD loopback
        if len(frame) < 4:
            return 0, b""
        family = u32_le(frame, 0)
        if family == 2:
            return 0x0800, frame[4:]
        if family in (24, 28, 30):
            return 0x86DD, frame[4:]
        return 0, b""
    if linktype == 101:  # Raw IP
        if not frame:
            return 0, b""
        ver = frame[0] >> 4
        if ver == 4:
            return 0x0800, frame
        if ver == 6:
            return 0x86DD, frame
        return 0, b""
    if linktype == 113:  # Linux SLL
        if len(frame) < 16:
            return 0, b""
        return u16_be(frame, 14), frame[16:]
    if linktype == 276:  # Linux SLL2
        if len(frame) < 20:
            return 0, b""
        return u16_be(frame, 0), frame[20:]
    return 0, b""


def _decode_l3(ethertype: int, payload: bytes) -> tuple[str, str, str, int, bytes]:
    """Return `(l3_proto, src_ip, dst_ip, l4_proto_num, l4_payload)`."""
    if ethertype == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or ihl > len(payload):
            return "ipv4", "", "", 0, b""
        total_len = u16_be(payload, 2)
        end = min(len(payload), total_len) if total_len >= ihl else len(payload)
        src = socket.inet_ntoa(payload[12:16])
        dst = socket.inet_ntoa(payload[16:20])
        return "ipv4", src, dst, payload[9], payload[ihl:end]
    if ethertype == 0x86DD and len(payload) >= 40:
        src = socket.inet_ntop(socket.AF_INET6, payload[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, payload[24:40])
        payload_len = u16_be(payload, 4)
        body = (
            payload[40 : 40 + payload_len]
            if payload_len > 0 and 40 + payload_len <= len(payload)
            else payload[40:]
        )
        next_hdr = payload[6]
        pos = 0
        for _ in range(8):
            if next_hdr in (0, 43, 60):  # Hop-by-Hop, Routing, Destination Options
                if pos + 2 > len(body):
                    break
                ext_len = (body[pos + 1] + 1) * 8
                if pos + ext_len > len(body):
                    break
                next_hdr = body[pos]
                pos += ext_len
            elif next_hdr == 51:  # Authentication Header
                if pos + 2 > len(body):
                    break
                ext_len = (body[pos + 1] + 2) * 4
                if pos + ext_len > len(body):
                    break
                next_hdr = body[pos]
                pos += ext_len
            elif next_hdr == 44:  # Fragment Header
                if pos + 8 > len(body):
                    break
                frag_off = (u16_be(body, pos + 2) >> 3) & 0x1FFF
                if frag_off != 0:
                    return "ipv6", src, dst, 44, body[pos:]
                next_hdr = body[pos]
                pos += 8
            else:
                break
        return "ipv6", src, dst, next_hdr, body[pos:]
    if ethertype == 0x0806:
        return "arp", "", "", 0, b""
    return "", "", "", 0, b""


def _parse_dns_qname(msg: bytes, start: int = 12) -> str:
    labels: list[str] = []
    pos = start
    visited: set[int] = set()
    limit = len(msg)
    for _ in range(64):
        if pos >= limit or pos in visited:
            break
        visited.add(pos)
        length = msg[pos]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= limit:
                break
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            continue
        pos += 1
        end = pos + length
        if end > limit:
            break
        labels.append(msg[pos:end].decode("ascii", errors="replace"))
        pos = end
    return ".".join(labels)


def _parse_dns_query(payload: bytes) -> str:
    if len(payload) < 13:
        return ""
    flags = u16_be(payload, 2)
    if flags & 0x8000:  # response, not query
        return ""
    qdcount = u16_be(payload, 4)
    if qdcount < 1:
        return ""
    qname = _parse_dns_qname(payload, 12)
    return qname if "." in qname or len(qname) >= 2 else ""


def _parse_tls_sni(payload: bytes) -> str:
    """Extract Server Name Indication from a single-segment TLS ClientHello."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return ""
    rec_len = u16_be(payload, 3)
    rec_end = min(len(payload), 5 + rec_len)
    if payload[5] != 0x01 or 5 + 38 > rec_end:
        return ""
    pos = 5 + 4 + 2 + 32  # handshake header + version + random
    if pos >= rec_end:
        return ""
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > rec_end:
        return ""
    cs_len = u16_be(payload, pos)
    pos += 2 + cs_len
    if pos >= rec_end:
        return ""
    cm_len = payload[pos]
    pos += 1 + cm_len
    if pos + 2 > rec_end:
        return ""
    ext_total = u16_be(payload, pos)
    pos += 2
    ext_end = min(rec_end, pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type = u16_be(payload, pos)
        ext_len = u16_be(payload, pos + 2)
        pos += 4
        next_pos = pos + ext_len
        if next_pos > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            list_len = u16_be(payload, pos)
            item_pos = pos + 2
            list_end = min(next_pos, item_pos + list_len)
            while item_pos + 3 <= list_end:
                name_type = payload[item_pos]
                name_len = u16_be(payload, item_pos + 1)
                item_pos += 3
                if item_pos + name_len > list_end:
                    break
                if name_type == 0 and name_len > 0:
                    return payload[item_pos : item_pos + name_len].decode("ascii", errors="ignore")
                item_pos += name_len
        pos = next_pos
    return ""


def _parse_http_headers(head_bytes: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in head_bytes.split(b"\r\n")[1:64]:
        if b":" not in line:
            continue
        key, val = line.split(b":", 1)
        k = key.decode("latin-1", errors="ignore").strip().lower()
        if k and k not in headers:
            headers[k] = val.decode("latin-1", errors="ignore").strip()
    return headers
