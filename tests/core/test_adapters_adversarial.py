"""Adversarial & malformed-input hardening tests across all 18 zero-dependency adapters."""

from __future__ import annotations

import socket
import struct
import zipfile
from pathlib import Path

import pytest

from reverselab_core.adapters import (
    AsarArchive,
    inspect_apk,
    inspect_delivery_artifact,
    inspect_dex,
    inspect_dex_bytes,
    inspect_dotnet_metadata_bytes,
    inspect_electron_app,
    inspect_elf,
    inspect_firmware_image,
    inspect_go_binary,
    inspect_il2cpp_metadata,
    inspect_java_archive,
    inspect_macho,
    inspect_minidump,
    inspect_pcap,
    inspect_pcap_bytes,
    inspect_pe,
    inspect_pe_bytes,
    inspect_python_bundle,
    inspect_rust_binary,
    inspect_script_artifact,
    inspect_script_artifact_bytes,
    inspect_shellcode,
    inspect_wasm,
    inspect_wasm_bytes,
    inspect_windows_dfir,
    pe_info_bytes,
    rva_to_file_offset,
)
from reverselab_core.carve import carve_payloads_bytes
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop
from reverselab_core.yara_eval import evaluate_yara_bytes

ROOT = Path(__file__).resolve().parents[2]

_HOSTILE_STUBS: list[tuple[str, bytes]] = [
    ("empty", b""),
    ("one_nul", b"\x00"),
    ("ff_16", b"\xff" * 16),
    ("nul_512", b"\x00" * 512),
    ("ff_512", b"\xff" * 512),
    ("mz_only", b"MZ"),
    ("elf_only", b"\x7fELF"),
    ("macho64_only", b"\xcf\xfa\xed\xfe"),
    ("fat_magic_1", b"\xca\xfe\xba\xbe\x00\x00\x00\x01"),
    ("zip_only", b"PK\x03\x04"),
    ("dex_magic_only", b"dex\n035\x00"),
    ("wasm_magic", b"\x00asm"),
    ("wasm_header", b"\x00asm\x01\x00\x00\x00"),
    ("pcap_magic", b"\xd4\xc3\xb2\xa1"),
    ("pcapng_magic", b"\x0a\x0d\x0d\x0a"),
    ("uimage_magic", b"\x27\x05\x19\x56"),
    ("squashfs_magic", b"hsqs"),
    ("pyinstaller_cookie", b"MEI\x0c\x0b\x0a\x0b\x0e"),
    ("mdmp_magic", b"MDMP" + b"\xff" * 28),
    ("il2cpp_magic", b"\xaf\x1b\xb1\xfa\x1d\x00\x00\x00" + b"\xff" * 40),
    ("dart_magic", b"\xf5\xf5\xdc\xdc" + b"\xff" * 64),
    ("regf_magic", b"regf" + b"\xff" * 64),
    ("evtx_magic", b"ElfFile\x00" + b"\xff" * 64),
    ("prefetch_mam_magic", b"MAM\x04\x80\x00\x00\x00" + b"\xff" * 64),
]


def _eth_ipv4(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(l4),
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return eth + ip + l4


def _wrap_pcap(frames: list[bytes], *, magic: int = 0xA1B2C3D4, endian: str = "<", linktype: int = 1) -> bytes:
    out = bytearray(struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, 65535, linktype))
    for i, frame in enumerate(frames):
        out += struct.pack(f"{endian}IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    return bytes(out)


def _wrap_pcapng(blocks: list[bytes]) -> bytes:
    return b"".join(blocks)


def _ng_block(btype: int, body: bytes, endian: str = "<") -> bytes:
    pad = (-len(body)) % 4
    padded = body + (b"\x00" * pad)
    total = 12 + len(padded)
    return struct.pack(f"{endian}II", btype, total) + padded + struct.pack(f"{endian}I", total)


@pytest.mark.parametrize(("label", "payload"), _HOSTILE_STUBS)
def test_universal_crash_freedom_matrix(tmp_path: Path, label: str, payload: bytes) -> None:
    target = tmp_path / f"hostile_{label}.bin"
    target.write_bytes(payload)

    # Soft adapters must always return a dict; strict format inspectors (elf/apk/macho)
    # may raise ValueError on invalid magic/truncated headers, but NEVER struct/Index/Overflow/Recursion errors.
    for fn in (
        inspect_pe,
        inspect_rust_binary,
        inspect_firmware_image,
        inspect_python_bundle,
        inspect_go_binary,
        inspect_wasm,
        inspect_pcap,
        inspect_minidump,
        inspect_shellcode,
    ):
        res = fn(target)
        assert isinstance(res, dict), f"{fn.__name__} failed on {label}"

    carved = carve_payloads_bytes(payload, decode_xor=True, decompress_zlib=True)
    assert isinstance(carved, dict) and carved["candidate_count"] == 0
    yara_res = evaluate_yara_bytes(
        'rule HostileProbe { strings: $a = "bench" condition: $a or filesize > 999999 }',
        payload,
        filename=target.name,
    )
    assert isinstance(yara_res, dict) and yara_res["matched"] is False

    for strict_fn in (
        inspect_elf,
        inspect_apk,
        inspect_macho,
        inspect_java_archive,
        inspect_delivery_artifact,
        inspect_script_artifact,
        inspect_il2cpp_metadata,
        inspect_windows_dfir,
    ):
        try:
            res = strict_fn(target)
            assert isinstance(res, dict), f"{strict_fn.__name__} returned non-dict on {label}"
        except ValueError:
            pass

    el_res = inspect_electron_app(str(target))
    assert isinstance(el_res, dict)

    # detect_adapter_for_file and re_loop must also survive hostile stubs without crashing
    builtins = {p.name: p for p in get_builtin_adapters()}
    _ = detect_adapter_for_file(target, builtins)
    loop_res = run_autonomous_re_loop(target, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert isinstance(loop_res, dict)


def test_wasm_adversarial_inputs() -> None:
    hdr = b"\x00asm\x01\x00\x00\x00"
    cases = [
        hdr + b"\x01" + (b"\xff" * 12),                              # LEB128 overflow
        hdr + b"\x01\x80",                                           # truncated LEB128
        hdr + b"\x01\xff\xff\xff\xff\x0f\x01\x60",                   # section claims 0xFFFFFFFF bytes
        hdr + (b"\x08\x01\x00" * 300),                               # >256 sections cap
        hdr + b"\x00\x05\xff\x01\x02\x03",                           # truncated custom name + invalid UTF-8
        hdr + b"\x63\x02\xaa\xbb",                                   # unknown section id 99
        hdr + b"\x02\x06\x01\x01a\x01b\x07\x00",                     # unknown import kind 7
        hdr + b"\x05\x02\x01\x01",                                   # truncated memory limits
        hdr + b"\x02\x05\x01\x01a\x01b\x01",                         # truncated table import
        hdr + b"\x0a\x06\x01\xff\xff\xff\x07\x0b",                   # huge code body_size
        hdr + b"\x07\x06\x01\x03\xfe\xff\x80\x00",                   # non-UTF8 export name
    ]
    for raw in cases:
        res = inspect_wasm_bytes(raw)
        assert res["is_wasm"] is True
        assert isinstance(res["sections"], list)
        assert res["section_count"] <= 256


def test_pcap_and_pcapng_adversarial_and_l2_coverage() -> None:
    # 1. Classic PCAP malformed records + BE nanosecond magic
    assert inspect_pcap_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00")["is_pcap"] is True
    huge_pkt = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, 0xFFFFFFFF, 0xFFFFFFFF)
    res_huge = inspect_pcap_bytes(huge_pkt)
    assert res_huge["truncated"] is True and res_huge["packet_count"] == 0

    zero_pkt = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, 0, 0)
    assert inspect_pcap_bytes(zero_pkt)["packet_count"] == 1

    # BE nanosecond magic (\xa1\xb2\x3c\x4d)
    be_ns = _wrap_pcap([_eth_ipv4("198.51.100.1", "203.0.113.1", 1, b"\x08\x00" + b"\x00" * 6)], magic=0xA1B23C4D, endian=">")
    res_be_ns = inspect_pcap_bytes(be_ns)
    assert res_be_ns["endianness"] == "big" and res_be_ns["precision"] == "ns"
    assert res_be_ns["protocols"]["icmp"] == 1

    # 2. PCAPNG hostile block lengths & invalid BOM
    shb_bad_bom = struct.pack("<II", 0x0A0D0D0A, 28) + b"\xde\xad\xbe\xef" + b"\x00" * 16 + struct.pack("<I", 28)
    assert inspect_pcap_bytes(shb_bad_bom)["is_pcap"] is True

    valid_shb = _ng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    valid_idb = _ng_block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    for bad_len in (0, 4, 13, 0xFFFFFFFF):
        bad_blk = struct.pack("<II", 0x00000006, bad_len) + b"\x00" * 16
        r = inspect_pcap_bytes(valid_shb + valid_idb + bad_blk)
        assert r["truncated"] is True

    # EPB with cap_len > block_len and out-of-range interface_id = 99
    huge_epb = _ng_block(0x00000006, struct.pack("<IIIII", 99, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF) + b"\x00" * 20)
    assert inspect_pcap_bytes(valid_shb + valid_idb + huge_epb)["packet_count"] == 1

    # Simple Packet Block (0x3)
    spb_frame = _eth_ipv4("198.51.100.2", "203.0.113.2", 1, b"\x08\x00" + b"\x00" * 6)
    spb = _ng_block(0x00000003, struct.pack("<I", len(spb_frame)) + spb_frame)
    r_spb = inspect_pcap_bytes(valid_shb + valid_idb + spb)
    assert r_spb["packet_count"] == 1 and r_spb["protocols"]["icmp"] == 1

    # 3. L2 coverage: 20 stacked VLAN tags, BSD Loopback (v4+v6), Raw IP (v4+v6), Linux SLL & SLL2
    ip4 = _eth_ipv4("198.51.100.3", "203.0.113.3", 1, b"\x08\x00" + b"\x00" * 6)[14:]
    ip6 = struct.pack("!IHBB16s16s", 0x60000000, 8, 58, 64, socket.inet_pton(socket.AF_INET6, "2001:db8::1"), socket.inet_pton(socket.AF_INET6, "2001:db8::2")) + b"\x80\x00" + b"\x00" * 6
    vlan_frame = b"\x00" * 12 + (b"\x81\x00\x00\x01" * 20) + b"\x08\x00" + ip4
    assert inspect_pcap_bytes(_wrap_pcap([vlan_frame], linktype=1))["protocols"]["ipv4"] == 1
    assert inspect_pcap_bytes(_wrap_pcap([struct.pack("<I", 2) + ip4, struct.pack("<I", 24) + ip6], linktype=0))["protocols"]["ipv6"] == 1
    assert inspect_pcap_bytes(_wrap_pcap([ip4, ip6], linktype=101))["protocols"]["icmpv6"] == 1
    assert inspect_pcap_bytes(_wrap_pcap([b"\x00" * 14 + b"\x08\x00" + ip4], linktype=113))["protocols"]["ipv4"] == 1
    assert inspect_pcap_bytes(_wrap_pcap([b"\x08\x00" + b"\x00" * 18 + ip4], linktype=276))["protocols"]["ipv4"] == 1

    # 4. Malformed IPv4 ihl (0 & 60), TCP data_offset (0 & 60)
    bad_ip4_0 = b"\x00" * 12 + b"\x08\x00" + b"\x40" + b"\x00" * 25
    bad_ip4_60 = b"\x00" * 12 + b"\x08\x00" + b"\x4f" + b"\x00" * 25
    bad_tcp_0 = _eth_ipv4("198.51.100.4", "203.0.113.4", 6, struct.pack("!HHIIBBHHH", 1234, 80, 0, 0, 0x00, 0x18, 0, 0, 0))
    bad_tcp_60 = _eth_ipv4("198.51.100.4", "203.0.113.4", 6, struct.pack("!HHIIBBHHH", 1234, 80, 0, 0, 0xF0, 0x18, 0, 0, 0))
    r_bad_l34 = inspect_pcap_bytes(_wrap_pcap([bad_ip4_0, bad_ip4_60, bad_tcp_0, bad_tcp_60]))
    assert r_bad_l34["packet_count"] == 4

    # 5. DNS self-referential pointer loop & 2-hop mutual cycle
    dns_self = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    dns_cycle = struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0) + b"\xc0\x0e\xc0\x0c" + struct.pack("!HH", 1, 1)
    p_dns1 = _eth_ipv4("198.51.100.5", "198.51.100.53", 17, struct.pack("!HHHH", 50000, 53, 8 + len(dns_self), 0) + dns_self)
    p_dns2 = _eth_ipv4("198.51.100.5", "198.51.100.53", 17, struct.pack("!HHHH", 50001, 53, 8 + len(dns_cycle), 0) + dns_cycle)
    assert inspect_pcap_bytes(_wrap_pcap([p_dns1, p_dns2]))["dns_queries"] == []

    # 6. Truncated TLS ClientHello with huge extension length + Bearer token redaction
    bad_tls = b"\x16\x03\x01\x01\x00\x01\x00\x00\xf0\x03\x03" + (b"\x00" * 32) + b"\x00\x00\x02\x13\x01\x01\x00\xff\xff"
    p_tls = _eth_ipv4("198.51.100.6", "203.0.113.44", 6, struct.pack("!HHIIBBHHH", 54000, 443, 1, 1, 5 << 4, 0x18, 0, 0, 0) + bad_tls)
    req_bearer = b"GET /secret HTTP/1.1\r\nHost: x.invalid\r\nAuthorization: Bearer super_secret_token_999\r\n\r\n"
    p_bearer = _eth_ipv4("198.51.100.6", "203.0.113.80", 6, struct.pack("!HHIIBBHHH", 54001, 80, 1, 1, 5 << 4, 0x18, 0, 0, 0) + req_bearer)
    r_l7 = inspect_pcap_bytes(_wrap_pcap([p_tls, p_bearer]))
    assert r_l7["tls_sni"] == []
    assert any("Authorization (Bearer)" in ind for ind in r_l7["suspicious_indicators"])
    assert all("super_secret_token_999" not in ind for ind in r_l7["suspicious_indicators"])


def test_pe_and_dotnet_adversarial_inputs() -> None:
    def _mz_with(pe_off: int, tail: bytes = b"") -> bytes:
        buf = bytearray(max(0x100, (pe_off + len(tail)) if pe_off < 0x10000 else 0x100))
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, pe_off)
        if tail and pe_off < 0x10000:
            buf[pe_off : pe_off + len(tail)] = tail
        return bytes(buf)

    bad_pes = [
        _mz_with(0xFFFFFFFF),
        _mz_with(0),
        _mz_with(0x80, b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 65535, 0, 0, 0, 0xF0, 0)),  # huge num_sections
        _mz_with(0x80, b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0)),        # opt_size=0
        _mz_with(0x80, b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0) + struct.pack("<H", 0x9999)),  # bad magic
        _mz_with(0x80, b"Rich\x78\x56\x34\x12"),                                                  # Rich without DanS
    ]
    for raw in bad_pes:
        res = inspect_pe_bytes(raw)
        assert isinstance(res, dict)
        with pytest.raises((ValueError, LookupError)):
            inspect_dotnet_metadata_bytes(raw)

    # Header gap & virtual tail must be rejected by rva_to_file_offset
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders = 0x200
    struct.pack_into("<I", buf, opt + 108, 0xFFFFFFFF)  # huge directory_count
    sec = opt + 0xF0
    buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x2000, 0x1000, 0x200, 0x200)  # virtual tail [0x1200, 0x3000)
    info = pe_info_bytes(bytes(buf))
    with pytest.raises(ValueError):
        rva_to_file_offset(info, 0x500)   # inside header gap [0x200, 0x1000)
    with pytest.raises(ValueError):
        rva_to_file_offset(info, 0x1500)  # inside virtual tail

    # Hostile CLR metadata: huge ver_len & num_streams & non-NUL stream names
    clr_buf = bytearray(0x800)
    clr_buf[0:2] = b"MZ"
    struct.pack_into("<I", clr_buf, 0x3C, 0x80)
    clr_buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", clr_buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", clr_buf, opt, 0x20B)
    struct.pack_into("<Q", clr_buf, opt + 24, 0x140000000)
    struct.pack_into("<I", clr_buf, opt + 60, 0x200)
    struct.pack_into("<I", clr_buf, opt + 108, 16)
    struct.pack_into("<II", clr_buf, opt + 112 + 14 * 8, 0x1000, 72)
    clr_buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIII", clr_buf, sec + 8, 0x600, 0x1000, 0x600, 0x200)
    struct.pack_into("<IHHII", clr_buf, 0x200, 72, 2, 5, 0x1100, 0x100)
    clr_buf[0x300:0x304] = b"BSJB"
    struct.pack_into("<HHII", clr_buf, 0x304, 1, 1, 0, 0xFFFFFFFF)
    assert isinstance(inspect_pe_bytes(bytes(clr_buf)), dict)
    assert inspect_dotnet_metadata_bytes(bytes(clr_buf))["is_managed"] is True

    struct.pack_into("<I", clr_buf, 0x30C, 4)
    clr_buf[0x310:0x314] = b"v4\x00\x00"
    struct.pack_into("<HH", clr_buf, 0x314, 0, 65535)
    clr_buf[0x318:] = b"\x41" * (len(clr_buf) - 0x318)  # non-NUL stream names
    assert isinstance(inspect_pe_bytes(bytes(clr_buf)), dict)
    assert inspect_dotnet_metadata_bytes(bytes(clr_buf))["is_managed"] is True


def test_elf_macho_apk_python_electron_adversarial_inputs(tmp_path: Path) -> None:
    # 1. ELF with huge e_shnum / e_phnum / e_shoff
    elf_buf = bytearray(64)
    elf_buf[0:4] = b"\x7fELF"
    elf_buf[4] = 2  # ELF64
    elf_buf[5] = 1  # LE
    struct.pack_into("<Q", elf_buf, 40, 0xFFFFFFFF)
    struct.pack_into("<HHH", elf_buf, 56, 65535, 64, 65535)
    elf_p = tmp_path / "bad.elf"
    elf_p.write_bytes(bytes(elf_buf))
    try:
        assert isinstance(inspect_elf(elf_p), dict)
    except ValueError:
        pass

    # 2. Mach-O Fat huge nfat_arch & Mach-O ncmds=10000 with cmdsize=0 (infinite-loop guard!)
    fat_p = tmp_path / "bad_fat.macho"
    fat_p.write_bytes(struct.pack(">II", 0xCAFEBABE, 10000) + b"\x00" * 32)
    try:
        assert isinstance(inspect_macho(fat_p), dict)
    except ValueError:
        pass

    macho_buf = bytearray(32 + 8 * 4)
    struct.pack_into("<IIIIIIII", macho_buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 10000, 32, 0, 0)
    macho_p = tmp_path / "bad_ncmds.macho"
    macho_p.write_bytes(bytes(macho_buf))
    try:
        assert isinstance(inspect_macho(macho_p), dict)
    except ValueError:
        pass

    # 3. APK with corrupt zip & APK with AXML chunk_size=0 + truncated DEX
    bad_zip = tmp_path / "bad.apk"
    bad_zip.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    try:
        assert isinstance(inspect_apk(bad_zip), dict)
    except ValueError:
        pass

    loop_apk = tmp_path / "axml_loop.apk"
    with zipfile.ZipFile(loop_apk, "w") as zf:
        axml_bad = struct.pack("<HHI", 0x0003, 8, 24) + struct.pack("<HHI", 0x0001, 8, 0) + b"\x00" * 8
        zf.writestr("AndroidManifest.xml", axml_bad)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 16)
    assert isinstance(inspect_apk(loop_apk), dict)

    # 4. Deeply nested .pyc marshal (depth > 100 must NOT raise RecursionError!)
    nested_pyc = b"\xCB\x0D\x0D\x0A" + (b"\x00" * 12) + (b"\x29\x01" * 200) + b"N"  # 200 nested 1-tuples
    pyc_p = tmp_path / "deep.pyc"
    pyc_p.write_bytes(nested_pyc)
    res_pyc = inspect_python_bundle(pyc_p)
    assert isinstance(res_pyc, dict)

    # Truncated PyInstaller cookie
    pyi_p = tmp_path / "bad_pyi.exe"
    pyi_p.write_bytes(b"MZ" + b"\x00" * 64 + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\xff" * 40)
    assert isinstance(inspect_python_bundle(pyi_p), dict)

    # Hostile .pyc dict with unhashable list key (must not raise TypeError)
    unhashable_pyc = tmp_path / "unhashable_dict.pyc"
    unhashable_pyc.write_bytes(b"\xCB\x0D\x0D\x0A" + (b"\x00" * 12) + b"{[\x00\x00\x00\x00N0")
    res_unhash = inspect_python_bundle(unhashable_pyc)
    assert isinstance(res_unhash, dict)
    assert any(u["scope"] == "pyc_marshal" for u in res_unhash["unknowns"])

    # Hostile .pyc code object with non-sequence co_consts / co_names (must not raise TypeError)
    bad_code_pyc = tmp_path / "bad_code_seq.pyc"
    bad_code_pyc.write_bytes(
        b"\xCB\x0D\x0D\x0A"
        + (b"\x00" * 12)
        + b"c"
        + (b"\x00" * 20)
        + b"s\x01\x00\x00\x00\x00"
        + (b"i\x01\x00\x00\x00" * 4)
        + (b"z\x01a" * 3)
        + (b"\x00" * 4)
        + b"NN"
    )
    res_bad_code = inspect_python_bundle(bad_code_pyc)
    assert isinstance(res_bad_code, dict)

    # 5. Electron ASAR huge/zero pickle length, invalid JSON, & non-object JSON root
    for label, blob in (
        ("huge", struct.pack("<IIII", 4, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)),
        ("zero", struct.pack("<IIII", 4, 0, 0, 0)),
        ("bad_json", struct.pack("<IIII", 4, 16, 12, 8) + b"{notjson"),
        ("array_json", struct.pack("<IIII", 4, 10, 6, 2) + b"[]"),
    ):
        asar_p = tmp_path / f"bad_{label}.asar"
        asar_p.write_bytes(blob)
        with pytest.raises(ValueError):
            AsarArchive(str(asar_p)).load()
        res_el = inspect_electron_app(str(asar_p))
        assert isinstance(res_el, dict)

    # 6. Go binary with bogus buildinfo & huge pclntab nfunc
    go_buf = bytearray(b"\xff Go buildinf:\x08\x02" + b"\x00" * 32 + b"\xf1\xff\xff\xff\x00\x00\x01\x08" + struct.pack("<QQ", 0xFFFFFFFF, 0xFFFFFFFF))
    go_p = tmp_path / "bad_go.bin"
    go_p.write_bytes(bytes(go_buf))
    assert isinstance(inspect_go_binary(str(go_p)), dict)

    # 7. Malformed DEX header offsets and truncated standalone DEX
    bad_dex_hdr = bytearray(b"dex\n035\x00" + b"\x00" * 104)
    struct.pack_into("<II", bad_dex_hdr, 56, 100, 0xFFFFFFFF)
    struct.pack_into("<II", bad_dex_hdr, 96, 50, 0xFFFFFFFF)
    bad_dex_res = inspect_dex_bytes(bytes(bad_dex_hdr))
    assert bad_dex_res["valid_dex"] is True
    assert bad_dex_res["sample_classes"] == []
    assert bad_dex_res["interesting_strings"] == []

    trunc_dex = tmp_path / "trunc.dex"
    trunc_dex.write_bytes(b"dex\n035\x00")
    with pytest.raises(ValueError):
        inspect_dex(trunc_dex)

    # 8. Crafted ELF64 with SHT_DYNAMIC sh_entsize=1 (must not raise struct.error)
    elf_hdr = bytearray(64)
    elf_hdr[0:4] = b"\x7fELF"
    elf_hdr[4] = 2  # ELFCLASS64
    elf_hdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HHIQQQIHHHHHH", elf_hdr, 16, 2, 62, 1, 0, 0, 64, 0, 64, 0, 0, 64, 1, 0)
    shdr = struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, 128, 8, 0, 0, 0, 1)  # SHT_DYNAMIC, sh_entsize=1
    dyn_elf = tmp_path / "bad_dynamic_entsize.elf"
    dyn_elf.write_bytes(bytes(elf_hdr) + shdr + b"\x00" * 8)
    elf_res = inspect_elf(dyn_elf)
    assert elf_res["is_elf"] is True


def test_batch15_dex_macho_ipa_and_zip_bounds(tmp_path: Path) -> None:
    from reverselab_core.adapters import apk as apk_mod
    from reverselab_core.adapters import macho as macho_mod

    # 1. Strict DEX magic rejects non-digit version / non-NUL byte 7
    fake_dex = b"dex\nxyzX" + b"\x00" * 120
    assert inspect_dex_bytes(fake_dex)["valid_dex"] is False

    # 2. IPA with non-dict Info.plist (<array/>) raises ValueError (not AttributeError)
    bad_ipa = tmp_path / "array_plist.ipa"
    with zipfile.ZipFile(bad_ipa, "w") as zf:
        zf.writestr(
            "Payload/Demo.app/Info.plist",
            b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array/></plist>',
        )
    with pytest.raises(ValueError, match="not a dictionary"):
        inspect_macho(bad_ipa)

    # 3. Mach-O with corrupt LC_LOAD_DYLIB str_off < 24 ignores out-of-bounds offset
    dylib_cmd = struct.pack("<IIIIII", 0xC, 32, 8, 0, 0, 0) + b"BAD!\x00\x00\x00\x00"
    macho_bad_lc = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(dylib_cmd), 0, 0) + dylib_cmd
    bad_lc_path = tmp_path / "bad_lc_str.macho"
    bad_lc_path.write_bytes(macho_bad_lc)
    lc_res = inspect_macho(bad_lc_path)
    assert lc_res["primary"]["dylibs"] == []

    # 4. 2-slice Fat binary recovers valid slice 0 and records skipped slice 1 unknown
    valid_slice = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    corrupt_slice = b"\x00" * 32
    fat_header = struct.pack(">II", 0xCAFEBABE, 2)
    entry0 = struct.pack(">IIIII", 0x0100000C, 0, 64, len(valid_slice), 0)
    entry1 = struct.pack(">IIIII", 0x01000007, 0, 64 + len(valid_slice), len(corrupt_slice), 0)
    fat_blob = fat_header + entry0 + entry1 + (b"\x00" * (64 - 8 - 40)) + valid_slice + corrupt_slice
    fat_path = tmp_path / "partial_fat.macho"
    fat_path.write_bytes(fat_blob)
    fat_res = inspect_macho(fat_path)
    assert fat_res["slice_count"] == 1
    assert any(u.get("scope") == "macho_fat_slices" for u in fat_res["unknowns"])

    # 5. Bounded ZIP readers reject decompressed streams exceeding max_bytes
    big_zip = tmp_path / "bounded.zip"
    with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.bin", b"A" * 2048)
    with zipfile.ZipFile(big_zip, "r") as zf:
        info = zf.getinfo("entry.bin")
        data, exceeded, err = apk_mod._read_zip_bounded(zf, info, 128)
        assert exceeded is True
        assert err == ""
        assert data is not None and len(data) == 128
        with pytest.raises(ValueError, match="exceeds 128 byte cap"):
            macho_mod._read_zip_member_bounded(zf, "entry.bin", 128, "test")


def test_pyinstaller_zlib_bomb_guard_and_signed_v20_cookie_fallback(tmp_path: Path) -> None:
    import zlib

    # 1. Crafted PYZ zlib bomb decompressing to 34 MiB zeros from ~35 KiB compressed payload
    bomb_compressed = zlib.compress(b"\x00" * (34 * 1024 * 1024), level=9)
    entry_name = b"PYZ-00.pyz\x00"
    toc_entry = struct.pack("!IIIIBB", 18 + len(entry_name), 0, len(bomb_compressed), 34 * 1024 * 1024, 1, ord("z")) + entry_name
    pkg_len = len(bomb_compressed) + len(toc_entry) + 88
    cookie_88 = (
        b"MEI\x0c\x0b\x0a\x0b\x0e"
        + struct.pack("!IIII", pkg_len, len(bomb_compressed), len(toc_entry), 313)
        + b"python313.dll".ljust(64, b"\x00")
    )
    bomb_path = tmp_path / "pyz_bomb.exe"
    bomb_path.write_bytes(b"MZ" + b"\x00" * 62 + bomb_compressed + toc_entry + cookie_88)
    bomb_res = inspect_python_bundle(bomb_path)
    assert bomb_res["bundle_type"] == "pyinstaller"
    assert any(u["scope"] == "pyz" and "zlib bomb" in u["detail"] for u in bomb_res["unknowns"])

    # 2. Signed PyInstaller v2.0 (24-byte cookie) followed by 512 bytes of trailing Authenticode data
    entry_script = b"app_main\x00"
    payload = b"print('hi')\n"
    toc_v20 = struct.pack("!IIIIBB", 18 + len(entry_script), 0, len(payload), len(payload), 0, ord("s")) + entry_script
    pkg_len_v20 = len(payload) + len(toc_v20) + 24
    cookie_24 = b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack("!IIII", pkg_len_v20, len(payload), len(toc_v20), 27)
    trailing_sig = b"\xde\xad\xbe\xef" * 128  # 512 bytes >= 64 bytes
    signed_v20 = tmp_path / "signed_v20.exe"
    signed_v20.write_bytes(b"MZ" + b"\x00" * 62 + payload + toc_v20 + cookie_24 + trailing_sig)
    v20_res = inspect_python_bundle(signed_v20)
    assert v20_res["bundle_type"] == "pyinstaller"
    assert v20_res["pyinstaller"]["entry_scripts"] == ["app_main"]
    assert v20_res["pyinstaller"]["toc_count"] == 1


def test_script_stager_and_dotnet_ecma335_adversarial_bounds() -> None:
    import base64
    import gzip

    from reverselab_core.adapters.pe.dotnet import parse_ecma335_metadata

    # 1. Script stager gzip bomb inside FromBase64String is capped safely and flags truncation
    bomb_gz = gzip.compress(b"A" * (6 * 1024 * 1024), compresslevel=9)
    bomb_b64 = base64.b64encode(bomb_gz).decode("ascii")
    ps_bomb = f'$x = [Convert]::FromBase64String("{bomb_b64}")\n'.encode()
    res_bomb = inspect_script_artifact_bytes(ps_bomb, name="bomb.ps1")
    assert res_bomb["is_script_artifact"] is True
    assert any(u["scope"] == "bounded_static_truncation" for u in res_bomb["unknowns"])

    # 2. Cyclic batch variable self-expansion terminates cleanly without memory blowup
    cyc_bat = (
        b"@echo off\r\n"
        b"set a=AAAAAAAAAA\r\n"
        b"set b=%a%%a%%a%%a%%a%\r\n"
        b"set c=%b%%b%%b%%b%%b%\r\n"
        b"echo %c:~-999999,999999% %missing:~0,5%\r\n"
    )
    res_cyc = inspect_script_artifact_bytes(cyc_bat, name="cycle.bat")
    assert res_cyc["is_script_artifact"] is True

    # 3. Malformed ECMA-335 #~ table claiming 0xFFFFFFFF rows & truncated #US compressed uint
    ver = b"v4.0.30319\x00\x00"
    bad_tbl = struct.pack("<IBBBBQQI", 0, 2, 0, 0, 1, 1, 0, 0xFFFFFFFF)
    bad_us = b"\x00\xc0\x7f"  # truncated 4-byte compressed uint
    hdr_len = 16 + len(ver) + 4 + (8 + 4) + (8 + 4)
    meta = bytearray(b"BSJB")
    meta.extend(struct.pack("<HHII", 1, 1, 0, len(ver)))
    meta.extend(ver)
    meta.extend(struct.pack("<HH", 0, 2))
    meta.extend(struct.pack("<II", hdr_len, len(bad_tbl)) + b"#~\x00\x00")
    meta.extend(struct.pack("<II", hdr_len + len(bad_tbl), len(bad_us)) + b"#US\x00")
    meta.extend(bad_tbl + bad_us)
    ecma = parse_ecma335_metadata(bytes(meta), 0, len(ver))
    assert ecma["has_tables"] is False
    assert ecma["user_strings"] == []
