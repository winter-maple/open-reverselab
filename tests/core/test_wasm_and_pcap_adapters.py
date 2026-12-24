"""Unit and integration tests for zero-dependency WASM/PCAP adapters, MCP fallbacks, and .NET PE dedup."""

from __future__ import annotations

import hashlib
import socket
import struct
from pathlib import Path

import pytest

from reverselab_core.adapters.pcap import inspect_pcap, inspect_pcap_bytes
from reverselab_core.adapters.pe import inspect_dotnet_metadata_bytes, pe_info_bytes
from reverselab_core.adapters.wasm import inspect_wasm, inspect_wasm_bytes
from reverselab_core.bench.fixtures import build_pe_dotnet_fixture
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop

ROOT = Path(__file__).resolve().parents[2]


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb128(len(raw)) + raw


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb128(len(payload)) + payload


def _build_wasm_fixture(*, with_high_entropy: bool = True, with_name_section: bool = True) -> bytes:
    """Build a valid synthetic WebAssembly v1 module exercising all core sections."""
    out = bytearray(b"\x00asm\x01\x00\x00\x00")

    # Section 1: Type — (i32, i32) -> (i32) and () -> ()
    t_payload = (
        _uleb128(2)
        + bytes([0x60]) + _uleb128(2) + b"\x7f\x7f" + _uleb128(1) + b"\x7f"
        + bytes([0x60, 0x00, 0x00])
    )
    out += _wasm_section(1, t_payload)

    # Section 2: Import — WASI fd_write + env.emscripten_notify
    imp_items = (
        _wasm_name("wasi_snapshot_preview1") + _wasm_name("fd_write") + b"\x00" + _uleb128(0)
        + _wasm_name("env") + _wasm_name("_emscripten_memcpy_big") + b"\x00" + _uleb128(0)
        + _wasm_name("env") + _wasm_name("__linear_memory") + b"\x02" + b"\x01" + _uleb128(1) + _uleb128(4)
        + _wasm_name("env") + _wasm_name("__stack_pointer") + b"\x03" + b"\x7f\x01"
    )
    out += _wasm_section(2, _uleb128(4) + imp_items)

    # Section 3: Function — 2 defined functions (func 2: type 0 verify_license, func 3: type 1 _init)
    out += _wasm_section(3, _uleb128(2) + _uleb128(0) + _uleb128(1))

    # Section 5: Memory — min 2, max 16 pages
    out += _wasm_section(5, _uleb128(1) + b"\x01" + _uleb128(2) + _uleb128(16))

    # Section 7: Export — verify_license (func 2) and memory (mem 0)
    exp_items = (
        _wasm_name("verify_license") + b"\x00" + _uleb128(2)
        + _wasm_name("memory") + b"\x02" + _uleb128(0)
    )
    out += _wasm_section(7, _uleb128(2) + exp_items)

    # Section 8: Start — func 3 (() -> ())
    out += _wasm_section(8, _uleb128(3))

    # Section 10: Code — 2 bodies (verify_license: add; _init: nop/end)
    body_verify = b"\x00\x20\x00\x20\x01\x6a\x0b"
    body_init = b"\x00\x0b"
    out += _wasm_section(
        10,
        _uleb128(2) + _uleb128(len(body_verify)) + body_verify + _uleb128(len(body_init)) + body_init,
    )

    # Section 11: Data — embedded printable string
    seg_bytes = b"rustc 1.80.0 license-check failed!"
    data_payload = _uleb128(1) + b"\x00\x41\x00\x0b" + _uleb128(len(seg_bytes)) + seg_bytes
    out += _wasm_section(11, data_payload)

    # Section 0: Custom "name" (debug info) — valid module-name subsection (id=0)
    if with_name_section:
        mod_name = _wasm_name("demo")
        out += _wasm_section(0, _wasm_name("name") + b"\x00" + _uleb128(len(mod_name)) + mod_name)

    # Section 0: Custom high-entropy blob
    if with_high_entropy:
        blob = b"".join(hashlib.sha256(f"wasm-enc-{i}".encode("ascii")).digest() for i in range(12))
        out += _wasm_section(0, _wasm_name("enc_payload") + blob)

    return bytes(out)


def _eth_ipv4(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    total_len = 20 + len(l4)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return eth + ip + l4


def _tcp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, (5 << 4), 0x18, 8192, 0, 0)
    return hdr + payload


def _udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _build_dns_query_packet(hostname: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in hostname.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    return _eth_ipv4("10.0.0.2", "8.8.8.8", 17, _udp(53000, 53, dns))


def _build_tls_client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_ext_data = struct.pack("!H", len(sni_entry)) + sni_entry
    exts = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return _eth_ipv4("10.0.0.2", "93.184.216.34", 6, _tcp(54000, 443, record))


def _build_http_req_frame() -> bytes:
    req = (
        b"GET /api/v1/flag HTTP/1.1\r\n"
        b"Host: example.invalid\r\n"
        b"User-Agent: ReLabProbe/1.0\r\n"
        b"Authorization: Basic c2VjcmV0OnRva2Vu\r\n"
        b"\r\n"
    )
    return _eth_ipv4("10.0.0.2", "10.0.0.10", 6, _tcp(52000, 80, req))


def _build_http_resp_frame() -> bytes:
    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 13\r\n"
        b"\r\n"
        b'{"ok": true}'
    )
    return _eth_ipv4("10.0.0.10", "10.0.0.2", 6, _tcp(80, 52000, resp))


def _wrap_pcap(frames: list[bytes], *, big_endian: bool = False) -> bytes:
    endian = ">" if big_endian else "<"
    magic = 0xA1B2C3D4
    out = bytearray(struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames):
        out += struct.pack(f"{endian}IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    return bytes(out)


def _wrap_pcapng(frames: list[bytes]) -> bytes:
    def _block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        padded = body + (b"\x00" * pad)
        total = 12 + len(padded)
        return struct.pack("<II", btype, total) + padded + struct.pack("<I", total)

    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epbs = b"".join(
        _block(0x00000006, struct.pack("<IIIII", 0, 0, i * 1000, len(f), len(f)) + f)
        for i, f in enumerate(frames)
    )
    return shb + idb + epbs


def test_wasm_adapter_parses_sections_imports_exports_and_hints(tmp_path: Path) -> None:
    raw = _build_wasm_fixture()
    res = inspect_wasm_bytes(raw, name="demo.wasm")
    assert res["is_wasm"] is True
    assert res["version"] == 1
    assert res["type_count"] == 2
    assert res["types"] == ["(i32, i32) -> (i32)", "() -> ()"]
    assert res["import_count"] == 4
    assert res["defined_function_count"] == 2
    assert res["export_count"] == 2
    assert "verify_license" in res["interesting_exports"]
    assert res["start_function_index"] == 3
    assert res["code_body_count"] == 2
    assert res["data_segment_count"] == 1
    assert res["has_debug_info"] is True
    assert "custom:enc_payload" in res["high_entropy_sections"]
    assert {"wasi", "emscripten", "rust"} <= set(res["runtime_hints"])
    assert any("license-check" in s for s in res["strings"])

    no_ext = tmp_path / "module_blob"
    no_ext.write_bytes(raw)
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["wasm"]
    assert inspect_wasm(no_ext)["is_wasm"] is True
    assert inspect_wasm_bytes(b"not-wasm")["is_wasm"] is False


def test_pcap_and_pcapng_adapters_decode_http_dns_and_tls_sni(tmp_path: Path) -> None:
    frames = [
        _build_http_req_frame(),
        _build_http_resp_frame(),
        _build_dns_query_packet("c2.example.invalid"),
        _build_tls_client_hello("api.example.invalid"),
    ]
    for label, blob, fmt in (
        ("le", _wrap_pcap(frames, big_endian=False), "pcap"),
        ("be", _wrap_pcap(frames, big_endian=True), "pcap"),
        ("ng", _wrap_pcapng(frames), "pcapng"),
    ):
        res = inspect_pcap_bytes(blob, name=f"cap_{label}")
        assert res["is_pcap"] is True, label
        assert res["format"] == fmt, label
        assert res["packet_count"] == 4, label
        assert res["http_requests"][0]["http.request.method"] == "GET"
        assert res["http_requests"][0]["http.request.uri"] == "/api/v1/flag"
        assert res["http_requests"][0]["http.host"] == "example.invalid"
        assert res["http_responses"][0]["http.response.code"] == "200"
        assert res["dns_queries"] == ["c2.example.invalid"]
        assert res["tls_sni"] == ["api.example.invalid"]
        # Ensure cleartext auth indicator never leaks raw token value
        assert any("Authorization (Basic)" in ind for ind in res["suspicious_indicators"])
        assert all("c2VjcmV0OnRva2Vu" not in ind for ind in res["suspicious_indicators"])
        assert any(u["scope"] == "tls_encrypted_payload" for u in res["unknowns"])

    no_ext = tmp_path / "capture_blob"
    no_ext.write_bytes(_wrap_pcapng(frames))
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["pcap"]
    assert inspect_pcap(no_ext)["format"] == "pcapng"
    assert inspect_pcap_bytes(b"not-a-pcap")["is_pcap"] is False


def test_re_loop_routes_wasm_and_pcap_signals_to_kb(tmp_path: Path) -> None:
    wasm_path = tmp_path / "check_mod.wasm"
    wasm_path.write_bytes(_build_wasm_fixture())
    res_w = run_autonomous_re_loop(wasm_path, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_w["planned_adapters"] == ["wasm"]
    assert any(sig["category"] == "wasm_module" for sig in res_w["signals"])
    assert any(sig["category"] == "encryption" for sig in res_w["signals"])
    assert res_w["kb_hits"]

    pcap_path = tmp_path / "traffic.pcapng"
    pcap_path.write_bytes(
        _wrap_pcapng([_build_http_req_frame(), _build_http_resp_frame(), _build_tls_client_hello("api.example.invalid")])
    )
    res_p = run_autonomous_re_loop(pcap_path, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert res_p["planned_adapters"] == ["pcap"]
    assert any(sig["category"] == "network_capture" for sig in res_p["signals"])
    assert any(sig["category"] == "http_traffic" for sig in res_p["signals"])
    assert any(sig["category"] == "tls_traffic" for sig in res_p["signals"])
    assert res_p["kb_hits"]


def test_mcp_wasm_and_pcap_zero_dep_fallbacks_and_invalid_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import pcap, wasm

    samples = tmp_path / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])

    for env in ("WASM_OBJDUMP", "WASM2WAT", "TSHARK_COMMAND", "CAPINFOS_COMMAND"):
        monkeypatch.delenv(env, raising=False)

    monkeypatch.setattr(wasm, "_find", lambda _env, _names: None)
    monkeypatch.setattr(pcap, "_tshark", lambda: None)
    monkeypatch.setattr(pcap, "_capinfos", lambda: None)

    mod = samples / "mod.wasm"
    mod.write_bytes(_build_wasm_fixture())
    w_res = wasm.wasm_info(str(mod))
    assert w_res["ok"] is True
    assert w_res["findings"]["fallback_used"] is True
    assert w_res["findings"]["wasm_inspect"]["export_count"] == 2
    assert w_res["coverage"]["complete"] is False

    bad_wasm = samples / "bad.wasm"
    bad_wasm.write_bytes(b"NOPE")
    assert wasm.wasm_info(str(bad_wasm))["error"]["kind"] == "unsupported"

    cap = samples / "demo.pcap"
    cap.write_bytes(_wrap_pcap([_build_http_req_frame(), _build_http_resp_frame(), _build_dns_query_packet("a.invalid")]))
    ps = pcap.pcap_summary(str(cap), display_filter="http")
    assert ps["ok"] is True
    assert ps["findings"]["fallback_used"] is True
    assert "http" in ps["findings"]["protocol_hierarchy"]
    assert "display filter not evaluated" in ps["coverage"]["reason"]

    ph = pcap.pcap_extract_http(str(cap), kind="both", max_rows=10)
    assert ph["ok"] is True
    assert ph["findings"]["fallback_used"] is True
    assert ph["findings"]["request"]["count"] == 1
    assert ph["findings"]["response"]["count"] == 1
    assert ph["findings"]["dns_queries"] == ["a.invalid"]

    bad_cap = samples / "bad.pcap"
    bad_cap.write_bytes(b"BAD!")
    assert pcap.pcap_summary(str(bad_cap))["error"]["kind"] == "unsupported"
    assert pcap.pcap_extract_http(str(bad_cap))["error"]["kind"] == "unsupported"
    assert pcap.pcap_extract_http(str(cap), kind="bogus")["error"]["kind"] == "invalid_argument"


def test_dotnet_metadata_delegates_to_canonical_pe_adapter() -> None:
    raw = build_pe_dotnet_fixture()
    info = pe_info_bytes(raw)
    assert info["bits"] == 64
    assert info["directory_count"] >= 15

    meta = inspect_dotnet_metadata_bytes(raw)
    assert meta["is_managed"] is True
    assert meta["metadata_root"]["runtime_version"] == "v4.0.30319"
    assert "#~" in meta["metadata_root"]["streams"]

    with pytest.raises(ValueError):
        inspect_dotnet_metadata_bytes(b"not-a-pe")


def test_pcap_ipv6_extension_headers_and_non_initial_fragment() -> None:
    import socket

    def _eth_v6(nxt: int, body: bytes) -> bytes:
        src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
        v6 = struct.pack(">IHBB16s16s", 0x60000000, len(body), nxt, 64, src, dst) + body
        return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x86\xdd" + v6

    # Hop-by-Hop (0) -> UDP DNS query
    dns_q = (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + b"\x03ext\x04ipv6\x07invalid\x00"
        + struct.pack(">HH", 1, 1)
    )
    udp_dns = struct.pack(">HHHH", 53000, 53, 8 + len(dns_q), 0) + dns_q
    hbh = struct.pack(">BB6s", 17, 0, b"\x00" * 6)
    f_dns = _eth_v6(0, hbh + udp_dns)

    # Destination Options (60) -> TCP TLS ClientHello SNI
    sni = b"ext.tls.invalid"
    sni_item = struct.pack(">BH", 0, len(sni)) + sni
    sni_ext = struct.pack(">HHH", 0x0000, len(sni_item) + 2, len(sni_item)) + sni_item
    body = (
        struct.pack(">H", 0x0303)
        + b"\xaa" * 32
        + b"\x00"
        + struct.pack(">HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack(">H", len(sni_ext))
        + sni_ext
    )
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    tls = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    tcp_tls = struct.pack(">HHIIBBHHH", 50001, 443, 1, 1, 0x50, 0x18, 8192, 0, 0) + tls
    dstopt = struct.pack(">BB6s", 6, 0, b"\x00" * 6)
    f_tls = _eth_v6(60, dstopt + tcp_tls)

    # Non-initial IPv6 fragment (next_hdr=44, frag_off > 0) must not crash or misparse L4
    frag_hdr = struct.pack(">BBHI", 17, 0, (128 << 3) | 0, 0xDEADBEEF)
    f_frag = _eth_v6(44, frag_hdr + b"\x00" * 32)

    res = inspect_pcap_bytes(_wrap_pcap([f_dns, f_tls, f_frag]))
    assert res["packet_count"] == 3
    assert res["protocols"]["ipv6"] == 3
    assert res["dns_queries"] == ["ext.ipv6.invalid"]
    assert res["tls_sni"] == ["ext.tls.invalid"]


def test_wasm_excludes_dwarf_debug_sections_from_high_entropy_alerts() -> None:
    import random

    def _leb128(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    def _custom_section(name: str, body: bytes) -> bytes:
        nb = name.encode("utf-8")
        payload = _leb128(len(nb)) + nb + body
        return b"\x00" + _leb128(len(payload)) + payload

    rng = random.Random(7)
    blob_dbg = (
        b"\x00asm\x01\x00\x00\x00"
        + _custom_section(".debug_info", rng.randbytes(4096))
        + _custom_section(".zdebug_line", rng.randbytes(2048))
    )
    res_dbg = inspect_wasm_bytes(blob_dbg, name="dwarf.wasm")
    assert res_dbg["has_debug_info"] is True
    assert res_dbg["high_entropy_sections"] == []
    assert all(u["scope"] != "wasm_high_entropy" for u in res_dbg["unknowns"])
    dbg_sec = next(s for s in res_dbg["sections"] if s.get("custom_name") == ".debug_info")
    assert dbg_sec["entropy"] >= 7.0

    blob_enc = blob_dbg + _custom_section("enc_payload", rng.randbytes(2048))
    res_enc = inspect_wasm_bytes(blob_enc, name="enc.wasm")
    assert res_enc["high_entropy_sections"] == ["custom:enc_payload"]
    assert any(u["scope"] == "wasm_high_entropy" for u in res_enc["unknowns"])
