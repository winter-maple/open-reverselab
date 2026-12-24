"""Unit tests for zero-dependency `reverselab_core.pe_inspect` and MCP `triage_pe` fallback."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core.bench.fixtures import build_pe_dotnet_fixture  # noqa: E402
from reverselab_core.pe_inspect import inspect_pe, inspect_pe_bytes  # noqa: E402
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters  # noqa: E402


def _build_rich_pe64_fixture() -> bytes:
    """Build a synthetic PE32+ image exercising Rich, IAT, EAT, TLS, RSDS PDB, Authenticode, and overlay."""
    pe_off = 0xD0
    opt_size = 0xF0
    sec_table_off = pe_off + 4 + 20 + opt_size
    raw_text_off = 0x400
    text_rva = 0x1000
    text_size = 0x800
    raw_upx_off = raw_text_off + text_size
    upx_rva = 0x2000
    upx_size = 0x600
    image_base = 0x140000000

    overlay_blob = b"RLAB_OVERLAY_DATA" * 16
    cert_off = raw_upx_off + upx_size
    cert_blob = struct.pack("<IHH", 0x20, 0x0200, 0x0002) + (b"\xAA" * 0x18)
    total_size = cert_off + len(cert_blob) + len(overlay_blob)
    buf = bytearray(total_size)

    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)

    # Rich header at [0x80, 0xA8)
    xor_key = 0x12345678
    clear_rich = b"DanS" + (b"\x00" * 12) + struct.pack("<IIII", (0x0104 << 16) | 30000, 5, (0x0093 << 16) | 29000, 1)
    for i in range(0, len(clear_rich), 4):
        word = struct.unpack_from("<I", clear_rich, i)[0] ^ xor_key
        struct.pack_into("<I", buf, 0x80 + i, word)
    buf[0x80 + len(clear_rich) : 0x80 + len(clear_rich) + 4] = b"Rich"
    struct.pack_into("<I", buf, 0x80 + len(clear_rich) + 4, xor_key)

    # NT + COFF headers (DLL + x86_64)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 2, 1700000000, 0, 0, opt_size, 0x2022)

    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 16, upx_rva + 0x10)  # EP inside UPX0 (unusual)
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, 0x3000)
    struct.pack_into("<I", buf, opt + 60, raw_text_off)
    struct.pack_into("<H", buf, opt + 68, 3)  # WINDOWS_CUI
    struct.pack_into("<H", buf, opt + 70, 0x4160)  # ASLR | HighEntropyVA | DEP | CFG
    struct.pack_into("<I", buf, opt + 108, 16)

    # Relative layout inside .text
    exp_rva = text_rva + 0x000
    exp_off = raw_text_off + 0x000
    imp_rva = text_rva + 0x100
    imp_off = raw_text_off + 0x100
    dbg_rva = text_rva + 0x300
    dbg_off = raw_text_off + 0x300
    tls_rva = text_rva + 0x400
    tls_off = raw_text_off + 0x400

    dd_base = opt + 112
    struct.pack_into("<II", buf, dd_base + 0 * 8, exp_rva, 0x80)  # Export
    struct.pack_into("<II", buf, dd_base + 1 * 8, imp_rva, 0x40)  # Import
    struct.pack_into("<II", buf, dd_base + 4 * 8, cert_off, len(cert_blob))  # Security (file offset!)
    struct.pack_into("<II", buf, dd_base + 6 * 8, dbg_rva, 28)  # Debug
    struct.pack_into("<II", buf, dd_base + 9 * 8, tls_rva, 40)  # TLS

    # Section 0: .text (RX)
    buf[sec_table_off : sec_table_off + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec_table_off + 8, text_size, text_rva, text_size, raw_text_off, 0, 0, 0, 0, 0x60000020)
    # Section 1: UPX0 (RWX + high entropy)
    s1 = sec_table_off + 40
    buf[s1 : s1 + 4] = b"UPX0"
    struct.pack_into("<IIIIIIHHI", buf, s1 + 8, upx_size, upx_rva, upx_size, raw_upx_off, 0, 0, 0, 0, 0xE0000020)

    # Export directory
    exp_dll_rva = exp_rva + 0x40
    exp_name_rva = exp_rva + 0x58
    exp_funcs_rva = exp_rva + 0x28
    exp_names_rva = exp_rva + 0x2C
    exp_ords_rva = exp_rva + 0x30
    struct.pack_into(
        "<IIHHIIIIIII",
        buf,
        exp_off,
        0,
        0,
        0,
        0,
        exp_dll_rva,
        1,
        1,
        1,
        exp_funcs_rva,
        exp_names_rva,
        exp_ords_rva,
    )
    struct.pack_into("<I", buf, exp_off + 0x28, text_rva + 0x500)
    struct.pack_into("<I", buf, exp_off + 0x2C, exp_name_rva)
    struct.pack_into("<H", buf, exp_off + 0x30, 0)
    buf[exp_off + 0x40 : exp_off + 0x40 + 13] = b"bench_dll.dll"
    buf[exp_off + 0x58 : exp_off + 0x58 + 11] = b"RunCheckFn\x00"

    # Import directory (KERNEL32.dll -> IsDebuggerPresent, VirtualAlloc)
    dll_name_rva = imp_rva + 0x40
    ilt_rva = imp_rva + 0x60
    hn1_rva = imp_rva + 0x80
    hn2_rva = imp_rva + 0xA0
    struct.pack_into("<IIIII", buf, imp_off, ilt_rva, 0, 0, dll_name_rva, ilt_rva)
    buf[imp_off + 0x40 : imp_off + 0x40 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<QQQ", buf, imp_off + 0x60, hn1_rva, hn2_rva, 0)
    buf[imp_off + 0x80 : imp_off + 0x80 + 20] = b"\x00\x00IsDebuggerPresent\x00"
    buf[imp_off + 0xA0 : imp_off + 0xA0 + 15] = b"\x00\x00VirtualAlloc\x00"

    # Debug directory (CodeView RSDS)
    rsds_off = dbg_off + 0x40
    rsds_rva = dbg_rva + 0x40
    rsds_blob = b"RSDS" + (b"\x11" * 16) + struct.pack("<I", 1) + b"C:\\build\\bench_dll.pdb\x00"
    buf[rsds_off : rsds_off + len(rsds_blob)] = rsds_blob
    struct.pack_into("<IIHHIIII", buf, dbg_off, 0, 0, 0, 0, 2, len(rsds_blob), rsds_rva, rsds_off)

    # TLS directory (64-bit) with 1 callback
    cb_table_rva = tls_rva + 0x40
    cb_table_off = tls_off + 0x40
    cb_va = image_base + text_rva + 0x520
    struct.pack_into("<QQQQII", buf, tls_off, 0, 0, 0, image_base + cb_table_rva, 0, 0)
    struct.pack_into("<QQ", buf, cb_table_off, cb_va, 0)

    # High-entropy deterministic UPX0 section
    enc_blob = b"".join(hashlib.sha256(f"pe-upx-{i}".encode("ascii")).digest() for i in range(upx_size // 32))
    buf[raw_upx_off : raw_upx_off + len(enc_blob)] = enc_blob

    # Authenticode + overlay
    buf[cert_off : cert_off + len(cert_blob)] = cert_blob
    buf[cert_off + len(cert_blob) :] = overlay_blob
    return bytes(buf)


def test_inspect_pe_dotnet_fixture_and_plugin_detection(tmp_path: Path):
    raw = build_pe_dotnet_fixture()
    res = inspect_pe_bytes(raw, name="managed.exe")
    assert res["is_pe"] is True
    assert res["arch"] == "x86_64"
    assert res["bits"] == 64
    assert res["is_managed"] is True
    assert res["clr_version"] == "v4.0.30319"
    assert "#~" in res["clr_streams"]
    assert res["has_syscall_stub"] is True
    assert "IsDebuggerPresent" in res["anti_debug_markers"]

    exe = tmp_path / "no_ext_pe"
    exe.write_bytes(raw)
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(exe, builtins) == builtins["pe"]


def test_inspect_pe_rich_iat_eat_tls_pdb_authenticode_overlay(tmp_path: Path):
    raw = _build_rich_pe64_fixture()
    pe_path = tmp_path / "bench_dll.dll"
    pe_path.write_bytes(raw)
    res = inspect_pe(pe_path)

    assert res["is_pe"] is True
    assert res["is_dll"] is True
    assert res["subsystem"] == "WINDOWS_CUI"
    assert res["mitigations"]["aslr"] is True
    assert res["mitigations"]["dep_nx"] is True
    assert res["mitigations"]["cfg"] is True
    assert res["rich_header"]["present"] is True
    assert res["rich_header"]["xor_key"] == "0x12345678"
    assert len(res["rich_header"]["entries"]) == 2
    assert res["import_count"] == 2
    expected_imphash = hashlib.md5(b"kernel32.isdebuggerpresent,kernel32.virtualalloc", usedforsecurity=False).hexdigest()
    assert res["imphash"] == expected_imphash
    assert "IsDebuggerPresent" in res["suspicious_imports"]["anti_debug"]
    assert "VirtualAlloc" in res["suspicious_imports"]["memory"]
    assert res["export_dll_name"] == "bench_dll.dll"
    assert res["exports"][0]["name"] == "RunCheckFn"
    assert res["tls_callbacks"] == ["0x140001520"]
    assert res["pdb_path"] == "C:\\build\\bench_dll.pdb"
    assert res["authenticode"]["present"] is True
    assert res["overlay"]["present"] is True
    assert res["overlay"]["size"] > 0
    assert "UPX0" in res["high_entropy_sections"]
    assert any("packer section" in msg for msg in res["packed_indicators"])
    scopes = {u["scope"] for u in res["unknowns"]}
    assert {"pe_packing", "pe_tls_callback", "pe_decompilation"} <= scopes


def test_inspect_pe_rejects_missing_and_non_pe(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        inspect_pe(tmp_path / "missing.exe")
    res = inspect_pe_bytes(b"not a pe file at all", name="plain.bin")
    assert res["is_pe"] is False


def test_pe_exports_parse_forwarder_and_ordinal_only():
    from reverselab_core.adapters.pe.tables import _parse_exports

    buf = bytearray(0x200)
    dd_rva = 0x1000
    dd_size = 0x100
    sections = [{"virtual_address": 0x1000, "virtual_size": 0x200, "raw_offset": 0, "raw_size": 0x200}]

    # Export directory at offset 0 (RVA 0x1000): 2 functions, 1 named
    dll_rva = dd_rva + 0x40
    funcs_rva = dd_rva + 0x28
    names_rva = dd_rva + 0x30
    ords_rva = dd_rva + 0x34
    fwd_rva = dd_rva + 0x58
    name_rva = dd_rva + 0x78
    code_rva = 0x2500

    struct.pack_into(
        "<IIHHIIIIIII",
        buf,
        0,
        0,
        0,
        0,
        0,
        dll_rva,
        1,  # ordinal_base
        2,  # num_funcs
        1,  # num_names
        funcs_rva,
        names_rva,
        ords_rva,
    )
    struct.pack_into("<II", buf, 0x28, fwd_rva, code_rva)  # EAT: [0]=forwarder, [1]=ordinal-only
    struct.pack_into("<I", buf, 0x30, name_rva)  # ENT: [0]=MyAlloc
    struct.pack_into("<H", buf, 0x34, 0)  # EOT: [0]->ord_idx 0
    buf[0x40 : 0x40 + 9] = b"test.dll\x00"
    fwd_str = b"NTDLL.RtlAllocateHeap\x00"
    buf[0x58 : 0x58 + len(fwd_str)] = fwd_str
    buf[0x78 : 0x78 + 8] = b"MyAlloc\x00"

    dll_name, exports, total = _parse_exports(bytes(buf), dd_rva, dd_size, sections, 0x200)
    assert dll_name == "test.dll"
    assert total == 2
    assert len(exports) == 2
    assert exports[0]["name"] == "MyAlloc"
    assert exports[0]["ordinal"] == 1
    assert exports[0]["forwarder"] == "NTDLL.RtlAllocateHeap"
    assert exports[1]["name"] == "ord2"
    assert exports[1]["ordinal"] == 2
    assert exports[1]["rva_hex"] == hex(code_rva)
    assert "forwarder" not in exports[1]


def test_mcp_triage_pe_falls_back_cleanly_when_external_tools_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import triage

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(triage, "EXPORTS_DIR", tmp_path / "exports" / "windows" / "triage")

    def _missing(*_args, **_kwargs):
        raise FileNotFoundError("tool not installed")

    monkeypatch.setattr(triage, "die_json", _missing)
    monkeypatch.setattr(triage, "rz_bin_json", _missing)
    monkeypatch.setattr(triage, "rizin_imports", _missing)
    monkeypatch.setattr(triage, "rizin_strings", _missing)

    sample = tmp_path / "samples" / "fallback_demo.dll"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_bytes(_build_rich_pe64_fixture())

    out = triage.triage_pe(str(sample), write_markdown=True)
    assert out["fallback_used"] is True
    assert out["missing_external_tools"] == ["diec", "rz-bin"]
    assert out["pe_inspect"]["is_pe"] is True
    assert out["pe_inspect"]["tls_callbacks"] == ["0x140001520"]
    assert out["rizin_info"]["stdout"]["info"]["bintype"] == "pe"
    assert len(out["sections"]["stdout"]["sections"]) == 2
    assert len(out["imports"]["stdout"]["imports"]) == 2
    assert Path(str(out["markdown_path"])).is_file()

    fastmcp_mod = pytest.importorskip(
        "mcp.server.fastmcp.utilities.func_metadata",
        reason="mcp SDK not installed in this interpreter",
    )
    meta = fastmcp_mod.func_metadata(triage.triage_pe, structured_output=True)
    _content, structured = meta.convert_result(out)
    assert isinstance(structured, dict)
    assert structured["fallback_used"] is True
    assert structured["missing_external_tools"] == ["diec", "rz-bin"]


def test_mcp_triage_pe_falls_back_when_check_tool_raises_tool_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import triage

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(triage, "EXPORTS_DIR", tmp_path / "exports" / "windows" / "triage")
    monkeypatch.setattr(triage, "DIEC_EXE", tmp_path / "missing-diec.exe")
    monkeypatch.setattr(triage, "RZ_BIN_EXE", tmp_path / "missing-rz-bin.exe")

    sample = tmp_path / "samples" / "fallback_check_tool.dll"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_bytes(_build_rich_pe64_fixture())

    out = triage.triage_pe(str(sample), write_markdown=False)
    assert out["fallback_used"] is True
    assert out["missing_external_tools"] == ["diec", "rz-bin"]
    assert out["pe_inspect"]["is_pe"] is True
    assert len(out["imports"]["stdout"]["imports"]) == 2


def test_rva_to_file_offset_accepts_inspect_pe_dict(tmp_path: Path):
    from reverselab_core.adapters.pe import pe_info, rva_to_file_offset

    pe_path = tmp_path / "demo.dll"
    pe_path.write_bytes(_build_rich_pe64_fixture())
    inspected = inspect_pe(pe_path)
    info = pe_info(pe_path)

    rva = inspected["sections"][0]["virtual_address"]
    assert rva_to_file_offset(inspected, rva) == rva_to_file_offset(info, rva)


def test_pe_resolves_coff_long_section_names_and_ignores_dwarf_packer_flag():
    import random

    from reverselab_core.adapters.pe import pe_info_bytes

    rng = random.Random(7)
    high_ent = rng.randbytes(2048)

    # COFF string table: u32 total size + ".debug_info\0" (offset 4) + ".eh_frame\0" (offset 16)
    strtab_body = b".debug_info\x00.eh_frame\x00"
    strtab = struct.pack("<I", 4 + len(strtab_body)) + strtab_body

    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    raw_dbg_off = 0x400
    raw_eh_off = raw_dbg_off + len(high_ent)
    raw_enc_off = raw_eh_off + 512
    sym_ptr = raw_enc_off + len(high_ent)

    buf = bytearray(sym_ptr + len(strtab))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 3, 0, sym_ptr, 0, opt_size, 0x0022)
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<I", buf, opt + 56, 0x5000)
    struct.pack_into("<I", buf, opt + 60, 0x400)
    struct.pack_into("<I", buf, opt + 108, 16)

    def _put_sec(idx: int, name: bytes, vsize: int, vaddr: int, rsize: int, rptr: int, chars: int) -> None:
        off = sec_off + idx * 40
        buf[off : off + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIIIIIHHI", buf, off + 8, vsize, vaddr, rsize, rptr, 0, 0, 0, 0, chars)

    _put_sec(0, b"/4", len(high_ent), 0x1000, len(high_ent), raw_dbg_off, 0x40000040)
    _put_sec(1, b"/16", 512, 0x2000, 512, raw_eh_off, 0x40000040)
    _put_sec(2, b".enc", len(high_ent), 0x3000, len(high_ent), raw_enc_off, 0x60000020)

    buf[raw_dbg_off : raw_dbg_off + len(high_ent)] = high_ent
    buf[raw_enc_off : raw_enc_off + len(high_ent)] = high_ent
    buf[sym_ptr : sym_ptr + len(strtab)] = strtab

    raw = bytes(buf)
    info = pe_info_bytes(raw)
    assert [s["name"] for s in info["sections"]] == [".debug_info", ".eh_frame", ".enc"]

    res = inspect_pe_bytes(raw, name="mingw_dbg.exe")
    assert [s["name"] for s in res["sections"]] == [".debug_info", ".eh_frame", ".enc"]
    dbg_sec = next(s for s in res["sections"] if s["name"] == ".debug_info")
    assert dbg_sec["entropy"] >= 7.0
    assert dbg_sec["is_high_entropy"] is False
    assert ".debug_info" not in res["high_entropy_sections"]
    assert ".enc" in res["high_entropy_sections"]


def test_pe_delay_load_imports_and_nb10_pdb() -> None:
    buf = bytearray(0x800)
    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<I", buf, opt + 56, 0x2000)
    struct.pack_into("<I", buf, opt + 60, 0x400)
    struct.pack_into("<I", buf, opt + 108, 16)

    # DataDirectory[6] Debug (NB10 CodeView) & DataDirectory[13] Delay Import
    dbg_rva = 0x1000
    delay_rva = 0x1060
    struct.pack_into("<II", buf, opt + 112 + 6 * 8, dbg_rva, 28)
    struct.pack_into("<II", buf, opt + 112 + 13 * 8, delay_rva, 64)

    # .rdata section mapping RVA 0x1000 -> raw 0x400 (size 0x400)
    buf[sec_off : sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, 0x400, 0x1000, 0x400, 0x400, 0, 0, 0, 0, 0x40000040)

    # Debug directory at raw 0x400 pointing to NB10 record at raw 0x420
    nb10_raw = 0x420
    nb10_data = b"NB10" + struct.pack("<III", 0, 0x12345678, 1) + b"C:\\old\\legacy.pdb\x00"
    struct.pack_into("<IIHHIIII", buf, 0x400, 0, 0, 0, 0, 2, len(nb10_data), 0x1020, nb10_raw)
    buf[nb10_raw : nb10_raw + len(nb10_data)] = nb10_data

    # Delay-load descriptor at raw 0x460 (RVA 0x1060), grAttrs=1 (RVA-based)
    dll_rva = 0x10A0
    int_rva = 0x10C0
    hint_rva = 0x10E0
    struct.pack_into("<IIIIIIII", buf, 0x460, 1, dll_rva, 0, 0, int_rva, 0, 0, 0)
    buf[0x4A0 : 0x4A0 + 12] = b"winhttp.dll\x00"
    struct.pack_into("<QQ", buf, 0x4C0, hint_rva, 0)
    buf[0x4E0 : 0x4E0 + 20] = b"\x00\x00WinHttpSendRequest\x00"

    res = inspect_pe_bytes(bytes(buf), name="delay_nb10.exe")
    assert res["pdb_path"] == "C:\\old\\legacy.pdb"
    assert res["import_count"] == 0
    assert res["imphash"] == ""
    assert res["delay_import_count"] == 1
    assert res["delay_imports"] == {"winhttp.dll": ["WinHttpSendRequest"]}
    assert "WinHttpSendRequest" in res["suspicious_imports"].get("network", [])
