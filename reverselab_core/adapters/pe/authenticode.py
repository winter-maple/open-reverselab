"""Zero-dependency pure-Python PE Authenticode (`DataDirectory[4]`) & ASN.1 DER parser.

Inspects `WIN_CERTIFICATE` entries and walks the embedded PKCS#7 `SignedData` DER
structure without requiring `cryptography` or OpenSSL:
  - `WIN_CERTIFICATE` header (`dwLength`, `wRevision`, `wCertificateType`)
  - X.509 certificates: `subject` / `issuer` RDNs (`CN`, `O`, `OU`, `C`, `L`, `ST`),
    serial number, and validity dates (`not_before`, `not_after`)
  - Digest algorithms (`SHA-256`, `SHA-1`, `SHA-384`, `SHA-512`) and timestamp/countersignature OIDs
  - Tampering/evasion anomaly detection: PKCS#7 cert-table trailing bloat/padding
    (CVE-2013-3900 / AV-evasion padding), non-PKCS#7 certificate type, malformed DER,
    weak SHA-1-only digest, and truncated security directory
"""

from __future__ import annotations

import re
import struct
from typing import Any

_MAX_DER_DEPTH = 20
_MAX_DER_NODES = 4096
_MAX_CERTS = 16
_MAX_OID_BYTES = 256
_MAX_OID_ARC_BYTES = 16
_ZERO_PADDING_BLOAT_THRESHOLD = 512

_CERT_TYPES: dict[int, str] = {
    0x0001: "X509",
    0x0002: "PKCS_SIGNED_DATA",
    0x0003: "RESERVED_1",
    0x0004: "TS_STACK_SIGNED",
}

_RDN_OIDS: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}

_DIGEST_OIDS: dict[str, str] = {
    "1.3.14.3.2.26": "SHA-1",
    "1.2.840.113549.2.5": "MD5",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "1.2.840.113549.1.1.5": "SHA-1",
    "1.2.840.113549.1.1.11": "SHA-256",
    "1.2.840.113549.1.1.12": "SHA-384",
    "1.2.840.113549.1.1.13": "SHA-512",
}

_TIMESTAMP_OIDS: frozenset[str] = frozenset(
    {
        "1.2.840.113549.1.9.6",          # PKCS#9 counterSignature
        "1.2.840.113549.1.9.16.2.14",    # RFC 3161 id-aa-timeStampToken
        "1.3.6.1.4.1.311.3.3.1",         # Microsoft nested/RFC3161 timestamp
    }
)


def _read_tlv(buf: bytes, pos: int, end: int, *, _depth: int = 0) -> tuple[int, int, int, int] | None:
    """Read one ASN.1 DER/BER TLV at `pos`, returning `(tag, val_start, val_end, next_pos)`."""
    if pos >= end or _depth > _MAX_DER_DEPTH:
        return None
    tag = buf[pos]
    pos += 1
    if (tag & 0x1F) == 0x1F:
        # High-tag-number form (rare in PKCS#7/X.509)
        tag_bytes = 0
        while pos < end and (buf[pos] & 0x80):
            pos += 1
            tag_bytes += 1
            if tag_bytes > 8:
                return None
        if pos >= end:
            return None
        pos += 1
    if pos >= end:
        return None
    first_len = buf[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
        val_start = pos
        val_end = val_start + length
        if val_end > end:
            return None
        return tag, val_start, val_end, val_end
    if first_len == 0x80:
        # BER indefinite-length form (valid only for constructed tags; terminated by 0x00 0x00 EOC)
        if not (tag & 0x20):
            return None
        val_start = pos
        cur = pos
        children = 0
        while cur + 2 <= end and children < _MAX_DER_NODES:
            if buf[cur] == 0x00 and buf[cur + 1] == 0x00:
                return tag, val_start, cur, cur + 2
            child = _read_tlv(buf, cur, end, _depth=_depth + 1)
            if child is None or child[3] <= cur:
                return None
            cur = child[3]
            children += 1
        return None
    num_octets = first_len & 0x7F
    if num_octets > 4 or pos + num_octets > end:
        return None
    length = int.from_bytes(buf[pos : pos + num_octets], "big")
    pos += num_octets
    val_start = pos
    val_end = val_start + length
    if val_end > end:
        return None
    return tag, val_start, val_end, val_end


def _decode_oid(raw: bytes) -> str:
    """Decode an ASN.1 OBJECT IDENTIFIER per ITU-T X.690 §8.19 with strict VLQ bounds."""
    if not raw or len(raw) > _MAX_OID_BYTES:
        return ""
    arcs: list[int] = []
    val = 0
    arc_bytes = 0
    first_subid_done = False
    for b in raw:
        arc_bytes += 1
        if arc_bytes > _MAX_OID_ARC_BYTES:
            return ""
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            if not first_subid_done:
                first_subid_done = True
                if val < 80:
                    arcs.append(val // 40)
                    arcs.append(val % 40)
                else:
                    arcs.append(2)
                    arcs.append(val - 80)
            else:
                arcs.append(val)
            val = 0
            arc_bytes = 0
            if len(arcs) > 32:
                break
    if not first_subid_done or arc_bytes != 0:
        return ""
    return ".".join(str(a) for a in arcs)


def _decode_asn1_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:  # BMPString (UTF-16BE)
        return raw.decode("utf-16-be", errors="replace").strip()
    if tag == 0x1C:  # UniversalString (UTF-32BE)
        return raw.decode("utf-32-be", errors="replace").strip()
    return raw.decode("utf-8", errors="replace").strip()


def _parse_x509_name(buf: bytes, start: int, end: int) -> dict[str, str]:
    """Parse X.509 `Name` (`SEQUENCE OF RelativeDistinguishedName`)."""
    rdns: dict[str, str] = {}
    pos = start
    steps = 0
    while pos < end and steps < 32:
        steps += 1
        set_tlv = _read_tlv(buf, pos, end)
        if set_tlv is None:
            break
        set_tag, set_s, set_e, pos = set_tlv
        if set_tag != 0x31:  # SET
            continue
        inner_pos = set_s
        while inner_pos < set_e:
            seq_tlv = _read_tlv(buf, inner_pos, set_e)
            if seq_tlv is None:
                break
            seq_tag, seq_s, seq_e, inner_pos = seq_tlv
            if seq_tag != 0x30:
                continue
            oid_tlv = _read_tlv(buf, seq_s, seq_e)
            if oid_tlv is None or oid_tlv[0] != 0x06:
                continue
            oid_str = _decode_oid(buf[oid_tlv[1] : oid_tlv[2]])
            val_tlv = _read_tlv(buf, oid_tlv[3], seq_e)
            if val_tlv is None:
                continue
            label = _RDN_OIDS.get(oid_str)
            if label:
                val = _decode_asn1_string(val_tlv[0], buf[val_tlv[1] : val_tlv[2]])
                if val:
                    rdns.setdefault(label, val[:200])
    return rdns


def _format_asn1_time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", errors="replace").strip()
    if tag == 0x17 and len(text) >= 12 and text[:12].isdigit():
        yy = int(text[:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return f"{year:04d}-{text[2:4]}-{text[4:6]}T{text[6:8]}:{text[8:10]}:{text[10:12]}Z"
    if tag == 0x18 and len(text) >= 14 and text[:14].isdigit():
        return f"{text[0:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"
    return text


def _parse_x509_cert(buf: bytes, start: int, end: int) -> dict[str, Any] | None:
    """Parse a DER X.509 Certificate SEQUENCE body `(start..end)`."""
    tbs_tlv = _read_tlv(buf, start, end)
    if tbs_tlv is None or tbs_tlv[0] != 0x30:
        return None
    pos, tbs_end = tbs_tlv[1], tbs_tlv[2]

    # Optional [0] version
    first = _read_tlv(buf, pos, tbs_end)
    if first is None:
        return None
    if first[0] == 0xA0:
        pos = first[3]
        serial_tlv = _read_tlv(buf, pos, tbs_end)
    else:
        serial_tlv = first
    if serial_tlv is None or serial_tlv[0] != 0x02:
        return None
    serial_hex = buf[serial_tlv[1] : serial_tlv[2]].hex()
    pos = serial_tlv[3]

    # signature AlgorithmIdentifier
    sig_alg_tlv = _read_tlv(buf, pos, tbs_end)
    if sig_alg_tlv is None or sig_alg_tlv[0] != 0x30:
        return None
    pos = sig_alg_tlv[3]

    # issuer Name
    issuer_tlv = _read_tlv(buf, pos, tbs_end)
    if issuer_tlv is None or issuer_tlv[0] != 0x30:
        return None
    issuer = _parse_x509_name(buf, issuer_tlv[1], issuer_tlv[2])
    pos = issuer_tlv[3]

    # validity SEQUENCE { notBefore, notAfter }
    val_tlv = _read_tlv(buf, pos, tbs_end)
    if val_tlv is None or val_tlv[0] != 0x30:
        return None
    not_before = ""
    not_after = ""
    nb = _read_tlv(buf, val_tlv[1], val_tlv[2])
    if nb is not None:
        not_before = _format_asn1_time(nb[0], buf[nb[1] : nb[2]])
        na = _read_tlv(buf, nb[3], val_tlv[2])
        if na is not None:
            not_after = _format_asn1_time(na[0], buf[na[1] : na[2]])
    pos = val_tlv[3]

    # subject Name
    subj_tlv = _read_tlv(buf, pos, tbs_end)
    if subj_tlv is None or subj_tlv[0] != 0x30:
        return None
    subject = _parse_x509_name(buf, subj_tlv[1], subj_tlv[2])

    return {
        "serial_hex": serial_hex,
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "is_self_signed": bool(subject and subject == issuer),
    }


def _collect_oids_and_certs(buf: bytes, start: int, end: int) -> tuple[list[str], list[dict[str, Any]]]:
    """Walk PKCS#7 DER tree to gather OIDs and embedded X.509 certificates."""
    oids: list[str] = []
    seen_oids: set[str] = set()
    certs: list[dict[str, Any]] = []
    nodes_visited = 0

    def _walk(pos: int, limit: int, depth: int) -> None:
        nonlocal nodes_visited
        if depth > _MAX_DER_DEPTH or nodes_visited >= _MAX_DER_NODES:
            return
        cur = pos
        while cur < limit and nodes_visited < _MAX_DER_NODES:
            tlv = _read_tlv(buf, cur, limit)
            if tlv is None:
                break
            nodes_visited += 1
            tag, vs, ve, cur = tlv
            if tag == 0x06:  # OBJECT IDENTIFIER
                oid = _decode_oid(buf[vs:ve])
                if oid and oid not in seen_oids:
                    seen_oids.add(oid)
                    oids.append(oid)
            elif tag == 0xA0:
                # In PKCS#7 SignedData, context tag [0] holds IMPLICIT SET OF Certificate.
                # Always classify [0] certificate sets even after _MAX_CERTS so we never
                # fall through into X.509 TBS bodies and leak CA signature OIDs into digest_algs.
                c_pos = vs
                parsed_any = False
                cert_steps = 0
                while c_pos < ve and cert_steps < _MAX_CERTS * 4:
                    cert_steps += 1
                    c_tlv = _read_tlv(buf, c_pos, ve)
                    if c_tlv is None:
                        break
                    c_tag, c_vs, c_ve, c_pos = c_tlv
                    if c_tag == 0x30:
                        cert = _parse_x509_cert(buf, c_vs, c_ve)
                        if cert is not None and (cert["subject"] or cert["issuer"]):
                            parsed_any = True
                            if len(certs) < _MAX_CERTS:
                                certs.append(cert)
                if not parsed_any:
                    _walk(vs, ve, depth + 1)
            elif tag & 0x20:  # Constructed tag (SEQUENCE/SET/context-specific)
                _walk(vs, ve, depth + 1)

    _walk(start, end, 0)
    return oids, certs


def parse_authenticode(data: bytes, sec_dir_off: int, sec_dir_size: int) -> dict[str, Any]:
    """Parse PE Security Directory (`DataDirectory[4]`) `WIN_CERTIFICATE` & PKCS#7 DER."""
    file_size = len(data)
    if sec_dir_off <= 0 or sec_dir_size <= 0 or sec_dir_off >= file_size:
        return {
            "present": False,
            "offset": 0,
            "size": 0,
            "certificate_count": 0,
            "certificates": [],
            "signer_cn": "",
            "signer_org": "",
            "digest_algorithms": [],
            "has_timestamp": False,
            "trailing_padding_bytes": 0,
            "anomalies": [],
        }

    anomalies: list[str] = []
    if sec_dir_off + sec_dir_size > file_size:
        anomalies.append("truncated_security_dir")

    sec_end = min(file_size, sec_dir_off + sec_dir_size)
    pos = sec_dir_off
    all_certs: list[dict[str, Any]] = []
    digest_algs: list[str] = []
    has_timestamp = False
    is_pkcs7 = False
    cert_types: list[str] = []
    total_trailing_padding = 0
    win_cert_count = 0

    while pos + 8 <= sec_end and win_cert_count < 8:
        dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", data, pos)
        if dw_length == 0 and win_cert_count > 0:
            rem = data[pos:sec_end]
            rem_len = len(rem)
            non_zero_rem = any(b != 0 for b in rem)
            if not non_zero_rem and rem_len <= _ZERO_PADDING_BLOAT_THRESHOLD:
                # Clean PE FileAlignment zero padding after the final WIN_CERTIFICATE
                break
            total_trailing_padding += rem_len
            anomalies.append(f"cert_table_padding_bloat:{rem_len}B")
            break
        if dw_length < 8 or pos + dw_length > sec_end:
            anomalies.append("malformed_win_certificate_header")
            break
        win_cert_count += 1
        cert_type_name = _CERT_TYPES.get(w_cert_type, f"0x{w_cert_type:04x}")
        cert_types.append(cert_type_name)
        body_end = min(sec_end, pos + dw_length)
        body = data[pos + 8 : body_end]

        if w_cert_type != 0x0002:
            anomalies.append(f"non_pkcs7_cert_type:{cert_type_name}")
        else:
            is_pkcs7 = True
            outer = _read_tlv(body, 0, len(body))
            if outer is None or outer[0] != 0x30:
                anomalies.append("malformed_der")
            else:
                _tag, vs, ve, der_end = outer
                trailing = len(body) - der_end
                if trailing > 0:
                    total_trailing_padding += trailing
                    trailing_slice = body[der_end:]
                    non_zero_tail = any(b != 0 for b in trailing_slice)
                    if non_zero_tail or trailing > _ZERO_PADDING_BLOAT_THRESHOLD:
                        anomalies.append(f"cert_table_padding_bloat:{trailing}B")
                oids, certs = _collect_oids_and_certs(body, vs, ve)
                for oid in oids:
                    alg = _DIGEST_OIDS.get(oid)
                    if alg and alg not in digest_algs:
                        digest_algs.append(alg)
                    if oid in _TIMESTAMP_OIDS:
                        has_timestamp = True
                all_certs.extend(certs)

        next_pos = pos + ((dw_length + 7) & ~7)
        if next_pos <= pos:
            break
        pos = next_pos

    if win_cert_count > 0 and pos < sec_end and (sec_end - pos) > 0:
        rem = data[pos:sec_end]
        if any(b != 0 for b in rem) or len(rem) > _ZERO_PADDING_BLOAT_THRESHOLD:
            total_trailing_padding += len(rem)
            anomalies.append(f"cert_table_padding_bloat:{len(rem)}B")

    if digest_algs and set(digest_algs) <= {"SHA-1", "MD5"}:
        anomalies.append("weak_digest_sha1")

    # Select leaf signer certificate: prefer a cert whose subject is not another cert's issuer
    # (skipping timestamp-authority leaf certs when a code-signing leaf is also present).
    issuer_cns = {str((c.get("issuer") or {}).get("CN") or "") for c in all_certs if c.get("issuer")}
    non_ca_leaves = [
        c
        for c in all_certs
        if (c.get("subject") or {}).get("CN")
        and not c.get("is_self_signed")
        and str((c.get("subject") or {}).get("CN") or "") not in issuer_cns
    ]
    leaf: dict[str, Any] | None = None
    for cert in non_ca_leaves:
        cn_norm = re.sub(r"[\s_-]+", " ", str((cert.get("subject") or {}).get("CN") or "").lower())
        if "timestamp" not in cn_norm and "time stamp" not in cn_norm and "tsa" not in cn_norm:
            leaf = cert
            break
    if leaf is None and non_ca_leaves:
        leaf = non_ca_leaves[0]
    if leaf is None:
        for cert in all_certs:
            if (cert.get("subject") or {}).get("CN") and not cert.get("is_self_signed"):
                leaf = cert
                break
    if leaf is None and all_certs:
        leaf = all_certs[0]

    signer_cn = str((leaf.get("subject") or {}).get("CN") or "") if leaf else ""
    signer_org = str((leaf.get("subject") or {}).get("O") or "") if leaf else ""

    return {
        "present": True,
        "offset": sec_dir_off,
        "size": sec_dir_size,
        "win_certificate_count": win_cert_count,
        "cert_types": cert_types,
        "is_pkcs7": is_pkcs7,
        "certificate_count": len(all_certs),
        "certificates": all_certs[:_MAX_CERTS],
        "signer_cn": signer_cn,
        "signer_org": signer_org,
        "digest_algorithms": digest_algs,
        "has_timestamp": has_timestamp,
        "trailing_padding_bytes": total_trailing_padding,
        "anomalies": sorted(set(anomalies)),
    }
