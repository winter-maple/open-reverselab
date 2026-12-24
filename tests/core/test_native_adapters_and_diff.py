"""Tests for zero-dependency APK/ELF/Python-bundle adapters and cross-version summary diff."""

from __future__ import annotations

import json
import marshal
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp import config as mcp_config, paths as mcp_paths, static_config  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import case_ledger, native_formats, rea_bridge  # noqa: E402


def _isolate_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", tmp_path / "exports" / "windows" / "ghidra")
    monkeypatch.setattr(static_config, "IDA_EXPORTS_DIR", tmp_path / "exports" / "windows" / "ida")


# ── Synthetic Binary Builders (benign, deterministic, zero external deps) ──────


def _build_minimal_axml(package: str, permission: str, exported_activity: str) -> bytes:
    """Build a valid Android binary XML (AXML) manifest with UTF-8 string pool."""
    strings = [
        "manifest",
        "package",
        package,
        "uses-permission",
        "name",
        permission,
        "application",
        "debuggable",
        "activity",
        exported_activity,
        "exported",
    ]
    idx = {s: i for i, s in enumerate(strings)}

    encoded_entries: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for s in strings:
        raw = s.encode("utf-8")
        entry = bytes([len(s), len(raw)]) + raw + b"\x00"
        offsets.append(cursor)
        encoded_entries.append(entry)
        cursor += len(entry)
    blob = b"".join(encoded_entries)
    if len(blob) % 4:
        blob += b"\x00" * (4 - (len(blob) % 4))

    header_size = 28
    strings_start = header_size + 4 * len(strings)
    sp_size = strings_start + len(blob)
    string_pool = (
        struct.pack(
            "<HHIIIIII",
            0x0001,  # RES_STRING_POOL_TYPE
            header_size,
            sp_size,
            len(strings),
            0,  # style_count
            1 << 8,  # UTF8_FLAG
            strings_start,
            0,  # styles_start
        )
        + b"".join(struct.pack("<I", o) for o in offsets)
        + blob
    )

    def _start_elem(tag: str, attrs: list[tuple[str, int, int, int]]) -> bytes:
        # attrs: (attr_name, raw_val_idx, val_type, val_data)
        attr_bytes = b"".join(
            struct.pack("<iiiHBBi", -1, idx[aname], ridx, 8, 0, vtype, vdata)
            for aname, ridx, vtype, vdata in attrs
        )
        csize = 36 + len(attr_bytes)
        return (
            struct.pack(
                "<HHIIiiiHHHHHH",
                0x0102,  # START_ELEMENT
                16,
                csize,
                1,  # line
                -1,  # comment
                -1,  # ns
                idx[tag],
                20,  # attr_start (from body start = pos + 16, so 16 + 20 = 36)
                20,  # attr_size
                len(attrs),
                0,
                0,
                0,
            )
            + attr_bytes
        )

    def _end_elem(tag: str) -> bytes:
        return struct.pack("<HHIIiii", 0x0103, 16, 24, 1, -1, -1, idx[tag])

    body = b"".join(
        [
            string_pool,
            _start_elem("manifest", [("package", idx[package], 0x03, idx[package])]),
            _start_elem("uses-permission", [("name", idx[permission], 0x03, idx[permission])]),
            _end_elem("uses-permission"),
            _start_elem("application", [("debuggable", -1, 0x12, 1)]),
            _start_elem(
                "activity",
                [
                    ("name", idx[exported_activity], 0x03, idx[exported_activity]),
                    ("exported", -1, 0x12, 1),
                ],
            ),
            _end_elem("activity"),
            _end_elem("application"),
            _end_elem("manifest"),
        ]
    )
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_minimal_dex() -> bytes:
    """Build a minimal valid DEX 035 header with 2 strings, 1 type, and 1 class_def."""
    s0 = b"Lcom/example/demo/AuthManager;"
    s1 = b"https://api.example.invalid/v1/login"
    data_off = 112 + 8 + 4 + 32  # header + 2*str_id + 1*type_id + 1*class_def
    str0_off = data_off
    str0_raw = bytes([len(s0)]) + s0 + b"\x00"
    str1_off = str0_off + len(str0_raw)
    str1_raw = bytes([len(s1)]) + s1 + b"\x00"

    buf = bytearray(str1_off + len(str1_raw))
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, len(buf))
    struct.pack_into("<I", buf, 36, 112)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<II", buf, 56, 2, 112)  # string_ids
    struct.pack_into("<II", buf, 64, 1, 120)  # type_ids
    struct.pack_into("<II", buf, 88, 0, 0)  # method_ids
    struct.pack_into("<II", buf, 96, 1, 124)  # class_defs
    struct.pack_into("<II", buf, 112, str0_off, str1_off)
    struct.pack_into("<I", buf, 120, 0)  # type 0 -> string 0
    struct.pack_into("<I", buf, 124, 0)  # class_def 0 -> type 0
    buf[str0_off : str0_off + len(str0_raw)] = str0_raw
    buf[str1_off : str1_off + len(str1_raw)] = str1_raw
    return bytes(buf)


def _build_synthetic_elf64(*, full_relro: bool = True, nx: bool = True, canary: bool = True, stripped: bool = False) -> bytes:
    """Build a minimal valid x86_64 PIE ELF64 with phdrs, sections, .dynamic, and .dynsym."""
    phoff = 64
    phnum = 5  # LOAD, DYNAMIC, INTERP, GNU_STACK, GNU_RELRO
    phentsize = 56
    interp_off = phoff + phnum * phentsize
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"

    dynstr_off = interp_off + 64
    dynstr = b"\x00libc.so.6\x00__stack_chk_fail\x00system\x00__memcpy_chk\x00main\x00/opt/custom\x00"
    off_libc = dynstr.index(b"libc.so.6")
    off_canary = dynstr.index(b"__stack_chk_fail")
    off_system = dynstr.index(b"system")
    off_fortify = dynstr.index(b"__memcpy_chk")
    off_main = dynstr.index(b"main")

    # .dynamic entries
    dyn_entries = [
        (1, off_libc),  # DT_NEEDED
        (0x6FFFFFFB, (0x1 if full_relro else 0) | 0x08000000),  # DT_FLAGS_1: DF_1_NOW | DF_1_PIE
        (0, 0),
    ]
    dyn_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in dyn_entries)
    dyn_off = dynstr_off + 128

    # .dynsym entries (24 bytes each): null, canary, system, fortify, main(defined)
    syms = [
        (0, 0, 0, 0, 0, 0),
        (off_system, 0x12, 0, 0, 0, 0),
        (off_fortify, 0x12, 0, 0, 0, 0),
        (off_main, 0x12, 0, 1, 0x1000, 32),
    ]
    if canary:
        syms.insert(1, (off_canary, 0x12, 0, 0, 0, 0))
    dynsym_bytes = b"".join(struct.pack("<IBBHQQ", *row) for row in syms)
    dynsym_off = dyn_off + 128

    # .shstrtab
    shstr = b"\x00.text\x00.dynstr\x00.dynamic\x00.dynsym\x00.symtab\x00.shstrtab\x00"
    shstr_off = dynsym_off + 256
    text_off = shstr_off + 128
    text_bytes = b"\x90" * 64
    shoff = text_off + 128

    sec_specs = [
        # (name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize)
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (shstr.index(b".text"), 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0),
        (shstr.index(b".dynstr"), 3, 2, 0x2000, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (shstr.index(b".dynamic"), 6, 3, 0x3000, dyn_off, len(dyn_bytes), 2, 0, 8, 16),
        (shstr.index(b".dynsym"), 11, 2, 0x4000, dynsym_off, len(dynsym_bytes), 2, 1, 8, 24),
    ]
    if not stripped:
        sec_specs.append((shstr.index(b".symtab"), 2, 0, 0, dynsym_off, len(dynsym_bytes), 2, 1, 8, 24))
    shstr_idx = len(sec_specs)
    sec_specs.append((shstr.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))

    total_len = shoff + len(sec_specs) * 64
    buf = bytearray(total_len)
    # ELF64 ident + header
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,  # ET_DYN (PIE)
        62,  # EM_X86_64
        1,
        0x1000,
        phoff,
        shoff,
        0,
        64,
        phentsize,
        phnum,
        64,
        len(sec_specs),
        shstr_idx,
    )
    phdrs = [
        (1, 5, 0, 0, 0, total_len, total_len, 0x1000),  # PT_LOAD
        (2, 6, dyn_off, 0x3000, 0x3000, len(dyn_bytes), len(dyn_bytes), 8),  # PT_DYNAMIC
        (3, 4, interp_off, 0x200, 0x200, len(interp_bytes), len(interp_bytes), 1),  # PT_INTERP
        (0x6474E551, 6 if nx else 7, 0, 0, 0, 0, 0, 16),  # PT_GNU_STACK
        (0x6474E552, 4, dyn_off, 0x3000, 0x3000, len(dyn_bytes), len(dyn_bytes), 1),  # PT_GNU_RELRO
    ]
    for i, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", buf, phoff + i * phentsize, *ph)

    buf[interp_off : interp_off + len(interp_bytes)] = interp_bytes
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[dynsym_off : dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    buf[text_off : text_off + len(text_bytes)] = text_bytes
    for i, sec in enumerate(sec_specs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + i * 64, *sec)
    return bytes(buf)


def _build_synthetic_pyinstaller_exe() -> bytes:
    """Build a minimal benign executable blob carrying a valid PyInstaller CArchive + PYZ TOC."""
    prefix = b"MZ" + b"\x00" * 126
    pyz_toc = marshal.dumps({"secret_crypto": (0, 0, 16), "app_config": (0, 16, 16)}, 4)
    pyz_blob = b"PYZ\x00" + struct.pack("<H", 3531) + b"\r\n" + struct.pack("!I", 16) + b"\x00\x00\x00\x00" + pyz_toc
    pyz_comp = zlib.compress(pyz_blob)
    entry_script = zlib.compress(b"print('hello')")

    # Overlay payload = entry_script + pyz_comp + TOC + 88-byte cookie
    pos_script = 0
    pos_pyz = len(entry_script)
    toc_off = pos_pyz + len(pyz_comp)

    def _toc_entry(dpos: int, dlen: int, ulen: int, cflag: int, tcode: str, name: str) -> bytes:
        nbytes = name.encode("utf-8") + b"\x00"
        pad = (4 - ((18 + len(nbytes)) % 4)) % 4
        entry_len = 18 + len(nbytes) + pad
        return struct.pack("!IIIIBB", entry_len, dpos, dlen, ulen, cflag, ord(tcode)) + nbytes + (b"\x00" * pad)

    toc = (
        _toc_entry(pos_script, len(entry_script), 14, 1, "s", "main_app")
        + _toc_entry(pos_pyz, len(pyz_comp), len(pyz_blob), 1, "z", "PYZ-00.pyz")
        + _toc_entry(0, 0, 0, 0, "m", "pyimod00_crypto_key")
    )
    pkg_len = len(entry_script) + len(pyz_comp) + len(toc) + 88
    cookie = (
        b"MEI\x0c\x0b\x0a\x0b\x0e"
        + struct.pack("!IIII", pkg_len, toc_off, len(toc), 312)
        + b"python312.dll".ljust(64, b"\x00")
    )
    return prefix + entry_script + pyz_comp + toc + cookie


# ── Tests ──────────────────────────────────────────────────────────────────────


def test_triage_apk_parses_axml_dex_native_packers_and_records_evidence(tmp_path, monkeypatch):
    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()

    apk_path = tmp_path / "samples" / "demo_app.apk"
    so_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + struct.pack("<H", 183) + b"\x00" * 44 + b"JNI_OnLoad\x00Java_com_example_demo_AuthManager_sign\x00"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            _build_minimal_axml("com.example.demo", "android.permission.READ_SMS", ".ExportedLoginActivity"),
        )
        zf.writestr("classes.dex", _build_minimal_dex())
        zf.writestr("lib/arm64-v8a/libnative_auth.so", so_stub)
        zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF\x02\x01\x01" + b"\x00" * 57)
        zf.writestr("META-INF/CERT.RSA", b"dummy-cert")

    res = native_formats.triage_apk("samples/demo_app.apk")
    assert res["ok"] is True
    assert res["package"] == "com.example.demo"
    assert "arm64-v8a" in res["abis"]
    assert any(p["name"] == "Qihoo 360 Jiagu" for p in res["packers"])

    findings = res["findings"]
    assert findings["manifest"]["debuggable"] is True
    assert "android.permission.READ_SMS" in findings["manifest"]["high_risk_permissions"]
    assert any(c["name"] == ".ExportedLoginActivity" for c in findings["manifest"]["exported_components"])
    assert findings["dex_files"][0]["valid_dex"] is True
    assert "Lcom/example/demo/AuthManager;" in findings["dex_files"][0]["sample_classes"]
    assert any(
        "Java_com_example_demo_AuthManager_sign" in lib["java_jni_exports"]
        for lib in findings["native_libs"]
    )
    assert res["unknowns"]  # Packer indicator recorded as explicit unknown

    # Verify Evidence Ledger view slicing works via returned evidence_id
    view = rea_bridge.inspect_analysis_view(res["evidence_id"], facet="dex_files")
    assert view["total_available"] == 1


def test_triage_elf_checksec_and_gdb_script_generation(tmp_path, monkeypatch):
    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()
    (tmp_path / "exports").mkdir()

    elf_path = tmp_path / "samples" / "crackme_x64.elf"
    elf_path.write_bytes(_build_synthetic_elf64(full_relro=True, nx=True, canary=True, stripped=False))

    res = native_formats.triage_elf("samples/crackme_x64.elf", write_gdb_script=True)
    assert res["ok"] is True
    assert res["arch"] == "x86_64"
    checksec = res["checksec"]
    assert checksec["relro"] == "full"
    assert checksec["canary"] is True
    assert checksec["nx"] is True
    assert checksec["pie"] is True
    assert checksec["fortify"] is True
    assert checksec["stripped"] is False
    assert "system" in res["findings"]["dangerous_imports"]

    gdb_path = Path(res["gdb_script_path"])
    assert gdb_path.is_file()
    gdb_text = gdb_path.read_text(encoding="utf-8")
    assert "starti" in gdb_text
    assert "break main" in gdb_text
    assert "break system" in gdb_text


def test_inspect_python_bundle_handles_pyc_and_pyinstaller_safely(tmp_path, monkeypatch):
    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()

    # 1) Standalone .pyc compiled with current Python runtime
    code_obj = compile(
        "import hashlib\ndef verify_license(key):\n    return key == 'RLAB-DEMO-KEY-2026'\n",
        "license_check.py",
        "exec",
    )
    pyc_bytes = struct.pack("<H", 3571) + b"\r\n" + struct.pack("<III", 0, 0, 0) + marshal.dumps(code_obj, 4)
    pyc_path = tmp_path / "samples" / "license_check.pyc"
    pyc_path.write_bytes(pyc_bytes)

    pyc_res = native_formats.inspect_python_bundle("samples/license_check.pyc")
    assert pyc_res["ok"] is True
    assert pyc_res["is_python_bundle"] is True
    assert pyc_res["bundle_type"] == "pyc"
    assert "RLAB-DEMO-KEY-2026" in pyc_res["findings"]["pyc"]["const_strings"]
    assert "hashlib" in pyc_res["findings"]["pyc"]["names"]

    # 2) PyInstaller CArchive + compressed PYZ + crypto marker
    pyi_path = tmp_path / "samples" / "packed_tool.exe"
    pyi_path.write_bytes(_build_synthetic_pyinstaller_exe())

    pyi_res = native_formats.inspect_python_bundle("samples/packed_tool.exe")
    assert pyi_res["ok"] is True
    assert pyi_res["bundle_type"] == "pyinstaller"
    pyi = pyi_res["findings"]["pyinstaller"]
    assert pyi["python_version"] == "3.12"
    assert "main_app" in pyi["entry_scripts"]
    assert pyi["has_crypto_key"] is True
    assert "secret_crypto" in pyi["pyz_archives"][0]["module_names"]
    assert any(u["scope"] == "pyinstaller_crypto" for u in pyi_res["unknowns"])


def test_pyc_complex_none_dict_key_and_embedded_pyinstaller_cookie(tmp_path):
    import py_compile

    from reverselab_core.adapters._safe_marshal import _SafeMarshalReader
    from reverselab_core.adapters.python_bundle import inspect_python_bundle

    # Direct _SafeMarshalReader checks: binary complex ('y'), ascii complex ('x'), dict with None key + TYPE_NULL ('0')
    bin_complex = b"y" + struct.pack("<dd", 1.5, -2.25)
    assert _SafeMarshalReader(bin_complex).read_object() == complex(1.5, -2.25)
    ascii_complex = b"x\x031.0\x032.0"
    assert _SafeMarshalReader(ascii_complex).read_object() == "(1.0+2.0j)"
    dict_with_none = b"{Nz\x02okz\x01kz\x04kept0"
    assert _SafeMarshalReader(dict_with_none).read_object() == {None: "ok", "k": "kept"}

    # Real compiled .pyc containing complex literal, None dict key, and PyInstaller cookie literal
    src = tmp_path / "complex_sample.py"
    src.write_text(
        "Z = 1 + 2j\n"
        'MAP = {None: "ok", "after": "kept"}\n'
        'COOKIE = b"MEI\\x0c\\x0b\\x0a\\x0b\\x0e"\n'
        "class Holder:\n"
        "    def run(self):\n"
        '        return "RLAB-313-COMPLEX-OK"\n',
        encoding="utf-8",
    )
    pyc_file = Path(py_compile.compile(str(src), cfile=str(tmp_path / "complex_sample.pyc")))
    res = inspect_python_bundle(pyc_file)
    assert res["bundle_type"] == "pyc"
    assert res["pyinstaller"] is None
    assert res["unknowns"] == []
    assert "RLAB-313-COMPLEX-OK" in res["pyc"]["const_strings"]
    assert len(res["pyc"]["code_objects"]) >= 2


def test_elf_ignores_high_entropy_dwarf_debug_sections_for_packer_flag(tmp_path):
    from reverselab_core.adapters.elf import inspect_elf

    import random

    rng = random.Random(42)
    high_ent = rng.randbytes(2048)

    shstrtab = b"\x00.shstrtab\x00.debug_info\x00.enc\x00"
    off_shstr = 64
    off_dbg = off_shstr + len(shstrtab)
    off_enc = off_dbg + len(high_ent)
    shoff = (off_enc + len(high_ent) + 7) & ~7

    # 1. ELF with ONLY high-entropy .debug_info -> NOT flagged as packed
    def _make_elf(include_enc: bool) -> bytes:
        secs = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),  # NULL
            (1, 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0),  # .shstrtab
            (11, 1, 0, 0, off_dbg, len(high_ent), 0, 0, 1, 0),  # .debug_info
        ]
        if include_enc:
            secs.append((23, 1, 6, 0, off_enc, len(high_ent), 0, 0, 1, 0))  # .enc
        buf = bytearray(shoff + len(secs) * 64)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2  # 64-bit
        buf[5] = 1  # LE
        buf[6] = 1
        struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(secs), 1)
        buf[off_shstr : off_shstr + len(shstrtab)] = shstrtab
        buf[off_dbg : off_dbg + len(high_ent)] = high_ent
        if include_enc:
            buf[off_enc : off_enc + len(high_ent)] = high_ent
        for i, sec in enumerate(secs):
            struct.pack_into("<IIQQQQIIQQ", buf, shoff + i * 64, *sec)
        return bytes(buf)

    dbg_only = tmp_path / "dwarf_only.elf"
    dbg_only.write_bytes(_make_elf(include_enc=False))
    r_dbg = inspect_elf(dbg_only)
    assert r_dbg["high_entropy_sections"] == []
    assert all(u["scope"] != "packer" for u in r_dbg["unknowns"])
    dbg_sec = next(s for s in r_dbg["sections"] if s["name"] == ".debug_info")
    assert dbg_sec["entropy"] >= 7.2

    with_enc = tmp_path / "with_enc.elf"
    with_enc.write_bytes(_make_elf(include_enc=True))
    r_enc = inspect_elf(with_enc)
    assert ".enc" in r_enc["high_entropy_sections"]
    assert ".debug_info" not in r_enc["high_entropy_sections"]
    assert any(u["scope"] == "packer" for u in r_enc["unknowns"])


def test_diff_static_summaries_scores_security_patch_and_integrates_with_case_ledger(tmp_path, monkeypatch):
    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "exports" / "windows" / "ida").mkdir(parents=True)
    (tmp_path / "cases").mkdir()
    (tmp_path / "reports").mkdir()

    before = {
        "export_schema": "reverselab-ida-summary-v1",
        "program_name": "app_v1.exe",
        "imports": [{"library": "msvcrt.dll", "name": "strcpy"}],
        "strings": [{"value": "v1.0"}],
        "functions": [
            {
                "name": "parse_auth_header",
                "entry": "0x140001000",
                "size": 80,
                "callees": ["strcpy"],
                "strings": ["Authorization:"],
                "decompile_preview": "strcpy(buf, header); return 1;",
            },
            {
                "name": "helper_noop",
                "entry": "0x140002000",
                "size": 16,
                "callees": [],
                "strings": [],
            },
        ],
    }
    after = {
        "export_schema": "reverselab-ghidra-summary-v2",
        "program_name": "app_v2.exe",
        "imports": [{"library": "msvcrt.dll", "name": "strncpy"}],
        "strings": [{"value": "v2.0"}, {"value": "invalid token length"}],
        "functions": [
            {
                "name": "parse_auth_header",
                "entry": "0x140001040",
                "size": 128,
                "callees": ["strncpy", "verify_token_bounds"],
                "strings": ["Authorization:", "invalid token length"],
                "decompile_preview": "if (!verify_token_bounds(header)) return 0; strncpy(buf, header, 64); return 1;",
            },
            {
                "name": "verify_token_bounds",
                "entry": "0x140001500",
                "size": 48,
                "callees": ["strlen"],
                "strings": [],
            },
            {
                "name": "helper_noop",
                "entry": "0x140002000",
                "size": 16,
                "callees": [],
                "strings": [],
            },
        ],
    }

    p_before = tmp_path / "exports" / "windows" / "ida" / "app_v1_summary.json"
    p_after = tmp_path / "exports" / "windows" / "ida" / "app_v2_summary.json"
    p_before.write_text(json.dumps(before), encoding="utf-8")
    p_after.write_text(json.dumps(after), encoding="utf-8")

    diff_res = native_formats.diff_static_summaries(str(p_before), str(p_after))
    assert diff_res["ok"] is True
    assert diff_res["counts"]["added_functions"] == 1
    assert diff_res["counts"]["modified_functions"] == 1
    assert diff_res["counts"]["unchanged_functions"] == 1
    top_mod = diff_res["findings"]["modified_functions"][0]
    assert top_mod["name"] == "parse_auth_header"
    assert top_mod["decompile_changed"] is True
    assert "verify_token_bounds" in top_mod["added_calls"]
    assert "security_relevant_signal" in top_mod["reasons"]

    # End-to-end handoff into Case Investigation Ledger
    case_ledger.case_state("patch-diff-case", board="pe", target="app_v1_vs_v2", create=True)
    attach = case_ledger.case_attach_evidence(
        "patch-diff-case",
        evidence_id=diff_res["evidence_id"],
        summary="v2 patches buffer overflow in parse_auth_header by adding verify_token_bounds + strncpy",
    )
    assert attach["evidence_id"] == diff_res["evidence_id"]
    claim = case_ledger.case_record_claim(
        "patch-diff-case",
        kind="hypothesis",
        action="add",
        text="v1 parse_auth_header suffers from unbounded strcpy fixed in v2",
        status="confirmed",
        evidence_ids=[diff_res["evidence_id"]],
        confidence="high",
    )
    assert claim["status"] == "confirmed"
    report = case_ledger.case_export_report("patch-diff-case")
    assert diff_res["evidence_id"] in Path(report["report_path"]).read_text(encoding="utf-8")


def test_native_adapters_reject_invalid_inputs_cleanly(tmp_path, monkeypatch):
    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()
    junk = tmp_path / "samples" / "plain.txt"
    junk.write_text("not an elf or apk", encoding="utf-8")

    with pytest.raises(ToolError, match="not a valid ZIP/APK"):
        native_formats.triage_apk("samples/plain.txt")
    with pytest.raises(ToolError, match="not a valid ELF"):
        native_formats.triage_elf("samples/plain.txt")
    py_res = native_formats.inspect_python_bundle("samples/plain.txt")
    assert py_res["is_python_bundle"] is False
    assert py_res["bundle_type"] == "unknown"


def test_triage_macho_fat_and_ipa_and_rejects_java_class(tmp_path, monkeypatch):
    import plistlib
    from reverselab_core.bench.fixtures import build_macho_arm64_fixture

    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()

    # 1) Single arm64 Mach-O with FairPlay + entitlements
    macho_bytes = build_macho_arm64_fixture()
    (tmp_path / "samples" / "vault_arm64.macho").write_bytes(macho_bytes)
    res = native_formats.triage_macho("samples/vault_arm64.macho")
    assert res["ok"] is True
    assert res["format"] == "macho"
    assert res["archs"] == ["arm64"]
    assert res["hardening"]["pie"] is True
    assert "com.apple.security.get-task-allow" in res["dangerous_entitlements"]
    assert any(u["scope"] == "macho_fairplay" for u in res["unknowns"])

    # 2) Universal Fat binary wrapping the slice
    fat_header = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 28, len(macho_bytes), 14)
    (tmp_path / "samples" / "vault_fat.macho").write_bytes(fat_header + macho_bytes)
    fat_res = native_formats.triage_macho("samples/vault_fat.macho")
    assert fat_res["format"] == "macho_fat"
    assert fat_res["findings"]["slice_count"] == 1

    # 3) iOS .ipa archive wrapping Info.plist + main binary
    ipa_path = tmp_path / "samples" / "vault.ipa"
    plist_raw = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.vault",
            "CFBundleExecutable": "VaultApp",
            "CFBundleShortVersionString": "1.2.0",
            "MinimumOSVersion": "15.0",
        }
    )
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/VaultApp.app/Info.plist", plist_raw)
        zf.writestr("Payload/VaultApp.app/VaultApp", macho_bytes)
    ipa_res = native_formats.triage_macho("samples/vault.ipa")
    assert ipa_res["format"] == "ipa"
    assert ipa_res["findings"]["ipa"]["bundle_id"] == "com.example.vault"

    # 4) Java .class magic (0xCAFEBABE + major version 61) must NOT be misparsed as Mach-O Fat
    (tmp_path / "samples" / "Hello.class").write_bytes(struct.pack(">IHH", 0xCAFEBABE, 0, 61) + b"\x00" * 32)
    with pytest.raises(ToolError, match="Java class"):
        native_formats.triage_macho("samples/Hello.class")


def test_inspect_rust_and_firmware_adapters_and_evidence_slicing(tmp_path, monkeypatch):
    from reverselab_core.bench.fixtures import build_firmware_image_fixture, build_rust_binary_fixture

    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()

    # Rust binary recovery
    (tmp_path / "samples" / "agent_rust.elf").write_bytes(build_rust_binary_fixture())
    rust_res = native_formats.inspect_rust_binary("samples/agent_rust.elf")
    assert rust_res["ok"] is True
    assert rust_res["is_rust"] is True
    assert rust_res["rustc_version"] == "1.84.0"
    assert rust_res["crate_count"] >= 3
    assert "ring" in rust_res["crypto_crates"]
    crate_view = rea_bridge.inspect_analysis_view(rust_res["evidence_id"], facet="crates")
    assert crate_view["total_available"] >= 3

    # Firmware binwalk-lite + high-entropy unknown
    (tmp_path / "samples" / "router.fw").write_bytes(build_firmware_image_fixture())
    fw_res = native_formats.inspect_firmware_image("samples/router.fw")
    assert fw_res["ok"] is True
    assert "u-boot_uimage" in fw_res["bootloaders"]
    assert "squashfs_le" in fw_res["filesystems"]
    assert fw_res["signature_count"] >= 3
    assert any(u["scope"] == "firmware_high_entropy" for u in fw_res["unknowns"])
    sig_view = rea_bridge.inspect_analysis_view(fw_res["evidence_id"], facet="signatures")
    assert sig_view["total_available"] >= 3


def _build_synthetic_dex(strings: list[str]) -> bytes:
    """Build a minimal valid DEX v035 binary with string_ids, 1 type_id, and 1 class_def."""
    str_ids_off = 112
    type_ids_off = str_ids_off + len(strings) * 4
    class_defs_off = type_ids_off + 4
    data_off = class_defs_off + 32

    str_offsets: list[int] = []
    data_buf = bytearray()
    for text in strings:
        raw = text.encode("utf-8")
        str_offsets.append(data_off + len(data_buf))
        data_buf.append(len(text))  # single-byte ULEB128 (< 128 chars)
        data_buf.extend(raw)
        data_buf.append(0)

    total_size = data_off + len(data_buf)
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, total_size)
    struct.pack_into("<I", header, 36, 112)  # header_size
    struct.pack_into("<I", header, 40, 0x12345678)  # endian_tag
    struct.pack_into("<II", header, 56, len(strings), str_ids_off)
    struct.pack_into("<II", header, 64, 1, type_ids_off)
    struct.pack_into("<II", header, 96, 1, class_defs_off)

    out = bytearray(header)
    for off in str_offsets:
        out.extend(struct.pack("<I", off))
    out.extend(struct.pack("<I", 0))  # type_ids[0] -> string 0
    class_def = bytearray(32)
    struct.pack_into("<I", class_def, 0, 0)  # class_idx -> type 0
    out.extend(class_def)
    out.extend(data_buf)
    return bytes(out)


def test_standalone_dex_inspection_triage_and_re_loop(tmp_path, monkeypatch):
    from reverselab_core.adapters import inspect_apk, inspect_dex
    from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
    from reverselab_core.re_loop import run_autonomous_re_loop

    _isolate_workspace(tmp_path, monkeypatch)
    (tmp_path / "samples").mkdir()
    dex_bin = tmp_path / "samples" / "carved_001.bin"
    dex_bin.write_bytes(
        _build_synthetic_dex(
            [
                "Lcom/example/Vault;",
                "AES/CBC/PKCS5Padding",
                "https://api.example.invalid/check",
            ]
        )
    )

    builtins = {p.name: p for p in get_builtin_adapters()}
    detected = detect_adapter_for_file(dex_bin, builtins)
    assert detected is not None and detected.name == "apk"

    for fn in (inspect_dex, inspect_apk):
        res = fn(dex_bin)
        assert res["is_dex"] is True
        assert res["is_apk"] is False
        assert res["format"] == "dex"
        dex0 = res["dex_files"][0]
        assert dex0["valid_dex"] is True
        assert dex0["version"] == "035"
        assert "Lcom/example/Vault;" in dex0["sample_classes"]
        assert "AES/CBC/PKCS5Padding" in dex0["interesting_strings"]
        assert "https://api.example.invalid/check" in dex0["interesting_strings"]

    triage_res = native_formats.triage_apk("samples/carved_001.bin")
    assert triage_res["ok"] is True
    assert triage_res["target"]["format"] == "dex"
    assert triage_res["evidence_id"]

    loop_res = run_autonomous_re_loop(dex_bin, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert loop_res["planned_adapters"] == ["apk"]
    assert loop_res["board"] == "android"
    sig_cats = {s["category"] for s in loop_res["signals"]}
    assert {"dex_bytecode", "crypto"} <= sig_cats
    hit_ids = {h["id"] for h in loop_res["kb_hits"]}
    assert {"dex-java", "crypto"} <= hit_ids


def test_diff_static_summaries_real_ida_v1_vs_ghidra_v2_schema_fields():
    from reverselab_core.summary_diff import diff_static_summaries

    before = {
        "export_schema": "reverselab-ida-summary-v1",
        "program": {"name": "svc_v1.exe"},
        "imports": [{"namespace": "msvcrt.dll", "name": "strcpy"}],
        "strings": [],
        "functions": [
            {
                "name": "unchanged_helper",
                "entry": "0x140001000",
                "body_size": 40,
                "callees": [],
                "import_refs": [],
                "decompile": {"status": "ok", "preview": "int f() { return 0x1000; }", "truncated": False},
            },
            {
                "name": "skipped_thunk",
                "entry": "0x140001040",
                "body_size": 8,
                "callees": [],
                "import_refs": [],
                "decompile": {"status": "skipped", "preview": "", "reason": "external_or_thunk"},
            },
            {
                "name": "handle_packet",
                "entry": "0x140001100",
                "body_size": 96,
                "callees": [],
                "import_refs": [{"name": "strcpy", "namespace": "msvcrt.dll"}],
                "decompile": {"status": "ok", "preview": "strcpy(a, b);"},
            },
        ],
    }
    after = {
        "export_schema": "reverselab-ghidra-summary-v2",
        "program": {"name": "svc_v2.exe"},
        "imports": [{"namespace": "msvcrt.dll", "name": "strncpy"}],
        "strings": [],
        "functions": [
            {
                "name": "unchanged_helper",
                "entry": "0x140002000",
                "body_size": 40,
                "callees": [],
                "import_refs": [],
                "decompile": {
                    "completed": True,
                    "status": "ok",
                    "error": "",
                    "chars_total": 26,
                    "preview": "int f() { return 0x2000; }",
                },
            },
            {
                "name": "skipped_thunk",
                "entry": "0x140002040",
                "body_size": 8,
                "callees": [],
                "import_refs": [],
                "decompile": {"status": "error", "preview": "", "error": "timeout"},
            },
            {
                "name": "handle_packet",
                "entry": "0x140002100",
                "body_size": 144,
                "callees": [],
                "import_refs": [{"name": "strncpy", "namespace": "msvcrt.dll"}],
                "decompile": {"completed": True, "status": "ok", "preview": "strncpy(a, b, 32);"},
            },
        ],
    }

    diff = diff_static_summaries(before, after)
    assert diff["counts"]["unchanged_functions"] == 2
    assert diff["counts"]["modified_functions"] == 1
    mod = diff["modified_functions"][0]
    assert mod["name"] == "handle_packet"
    assert mod["size_before"] == 96
    assert mod["size_after"] == 144
    assert mod["size_delta"] == 48
    assert mod["decompile_changed"] is True
    assert "strncpy" in mod["added_calls"]
    assert "strcpy" in mod["removed_calls"]
    assert "security_relevant_signal" in mod["reasons"]
    assert diff["added_imports"] == ["msvcrt.dll!strncpy"]
    assert diff["removed_imports"] == ["msvcrt.dll!strcpy"]


def test_firmware_entropy_scans_past_4mib_and_rust_dot_cargo_and_java_class(tmp_path) -> None:
    import random

    from reverselab_core.adapters.firmware import inspect_firmware_image
    from reverselab_core.adapters.rust import inspect_rust_binary

    # Firmware > 4 MiB with unexplained high-entropy partition starting at 0x400000
    rng = random.Random(2026)
    fw_path = tmp_path / "large_router.fw"
    blob = (b"\x00" * (4 * 1024 * 1024)) + bytes(rng.getrandbits(8) for _ in range(512 * 1024))
    fw_path.write_bytes(blob)
    fw = inspect_firmware_image(fw_path)
    assert len(fw["entropy_blocks"]) <= 64
    assert fw["unexplained_high_entropy_count"] >= 1
    assert any(reg["offset"] >= 4 * 1024 * 1024 for reg in fw["high_entropy_regions"])

    # Rust binary with standard .cargo POSIX + Windows paths and Windows rustc library path
    rust_path = tmp_path / "dot_cargo.elf"
    rust_path.write_bytes(
        b"\x7fELF"
        + b"\x00" * 60
        + b"RUST_BACKTRACE\x00"
        + b"/opt/build/.cargo/registry/src/index.crates.io-123/tokio-1.40.0/src/lib.rs\x00"
        + b"C:\\build\\.cargo\\registry\\src\\index.crates.io-123\\ring-0.17.8\\src\\lib.rs\x00"
        + b"C:\\rustc\\0123456789abcdef0123456789abcdef01234567\\library\\core\\src\\panicking.rs\x00"
    )
    rust = inspect_rust_binary(rust_path)
    assert rust["is_rust"] is True
    assert rust["container"] == "elf"
    crate_names = {c["name"] for c in rust["crates"]}
    assert {"tokio", "ring"} <= crate_names
    assert "core" in rust["stdlib_components"]

    # Java .class magic (0xCAFEBABE, version 61) must not be classified as Mach-O Fat
    class_path = tmp_path / "Hello.class"
    class_path.write_bytes(struct.pack(">IHH", 0xCAFEBABE, 0, 61) + b"\x00" * 32)
    assert inspect_rust_binary(class_path)["container"] == "unknown"


def test_rust_custom_cargo_home_and_panic_unwind_posture(tmp_path) -> None:
    from reverselab_core.adapters.rust import inspect_rust_binary

    commit = b"0123456789abcdef0123456789abcdef01234567"
    unwind_pe = tmp_path / "unwind.exe"
    unwind_pe.write_bytes(
        b"MZ"
        + b"\x00" * 64
        + b"RUST_BACKTRACE\x00fatal runtime error:\x00"
        + b"D:\\dev-tools\\cargo-home\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\tokio-1.44.0\\src\\lib.rs\x00"
        + b"/build/deps/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.219/src/lib.rs\x00"
        + b"/opt/cargo-home/git/checkouts/mycrate-0123456789abcdef/src/main.rs\x00"
        + b"/rustc/" + commit + b"/library/panic_unwind/src/lib.rs\x00"
    )
    unwind = inspect_rust_binary(unwind_pe)
    assert unwind["is_rust"] is True
    assert unwind["container"] == "pe"
    crate_names = {c["name"] for c in unwind["crates"]}
    assert {"tokio", "serde", "mycrate"} <= crate_names
    assert "panic_unwind" in unwind["stdlib_components"]
    assert unwind["strip_posture"] == "panic_and_crate_paths_present"

    abort_pe = tmp_path / "abort.exe"
    abort_pe.write_bytes(
        b"MZ"
        + b"\x00" * 64
        + b"RUST_BACKTRACE\x00fatal runtime error:\x00"
        + b"D:\\dev-tools\\cargo-home\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\clap-4.5.0\\src\\lib.rs\x00"
        + b"/rustc/" + commit + b"/library/panic_abort/src/lib.rs\x00"
    )
    abort = inspect_rust_binary(abort_pe)
    assert abort["is_rust"] is True
    assert "panic_abort" in abort["stdlib_components"]
    assert abort["strip_posture"] == "paths_only_likely_panic_abort"


def test_firmware_squashfs_span_covers_high_entropy_body_only(tmp_path) -> None:
    import random

    from reverselab_core.adapters.firmware import inspect_firmware_image

    rng = random.Random(42)
    sq_size = 262_144
    sq_hdr = (
        b"hsqs"
        + struct.pack("<IIIHHHHHHH", 42, 0, 131_072, 0, 4, 17, 0, 0, 4, 0)
        + b"\x00" * 10
        + struct.pack("<Q", sq_size)
        + b"\x00" * 48
    )
    sq_body = rng.randbytes(sq_size - 96)
    enc_tail = rng.randbytes(131_072)

    covered_only = tmp_path / "covered.bin"
    covered_only.write_bytes(b"\x00" * 4096 + sq_hdr + sq_body)
    res_cov = inspect_firmware_image(covered_only)
    assert res_cov["unexplained_high_entropy_count"] == 0

    with_tail = tmp_path / "with_enc_tail.bin"
    with_tail.write_bytes(b"\x00" * 4096 + sq_hdr + sq_body + b"\x00" * 16_384 + enc_tail)
    res_tail = inspect_firmware_image(with_tail)
    assert res_tail["unexplained_high_entropy_count"] >= 1
    assert all(
        "first at 0x" in u["detail"] for u in res_tail["unknowns"] if u["scope"] == "firmware_high_entropy"
    )
    # Every unexplained block starts after the SquashFS declared span ends
    sq_end = 4096 + sq_size
    assert any(b["offset"] >= sq_end and b["entropy"] >= 7.2 for b in res_tail["entropy_blocks"])


def _append_fake_apk_sig_block_v2(apk_bytes: bytes) -> bytes:
    """Insert an APK Signing Block 42 magic immediately before ZIP Central Directory."""
    eocd_pos = apk_bytes.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    cd_offset = struct.unpack_from("<I", apk_bytes, eocd_pos + 16)[0]
    sig_block = b"\x00" * 16 + b"APK Sig Block 42"
    new_cd_offset = cd_offset + len(sig_block)
    new_eocd = apk_bytes[eocd_pos : eocd_pos + 16] + struct.pack("<I", new_cd_offset) + apk_bytes[eocd_pos + 20 :]
    return apk_bytes[:cd_offset] + sig_block + apk_bytes[cd_offset:eocd_pos] + new_eocd


def test_axml_resource_map_recovers_obfuscated_attributes() -> None:
    from reverselab_core.adapters._axml import _parse_axml_manifest

    # Attribute string names at indices 0..8 are intentionally wiped/obfuscated (AndResGuard style)
    strings = [
        "obf_0", "obf_1", "obf_2", "obf_3", "obf_4", "obf_5", "obf_6", "obf_7", "obf_8",
        "manifest", "uses-sdk", "application", "activity",
        "package", "com.example.obf", "1.2.3", "com.example.obf.MainActivity",
    ]
    res_ids = [
        0x01010003,  # name
        0x0101000F,  # debuggable
        0x01010010,  # exported
        0x0101020C,  # minSdkVersion
        0x0101021B,  # versionCode
        0x0101021C,  # versionName
        0x01010270,  # targetSdkVersion
        0x01010280,  # allowBackup
        0x010104EC,  # usesCleartextTraffic
    ]
    s_pkg = strings.index("package")
    s_pkg_val = strings.index("com.example.obf")
    s_ver_val = strings.index("1.2.3")
    s_act_val = strings.index("com.example.obf.MainActivity")

    events = [
        ("start", "manifest", [
            (s_pkg, s_pkg_val, 0x03, s_pkg_val),
            (4, -1, 0x10, 42),
            (5, s_ver_val, 0x03, s_ver_val),
        ]),
        ("start", "uses-sdk", [(3, -1, 0x10, 24), (6, -1, 0x10, 34)]),
        ("end", "uses-sdk", []),
        ("start", "application", [
            (1, -1, 0x12, 1),
            (7, -1, 0x12, 0),
            (8, -1, 0x12, 1),
        ]),
        ("start", "activity", [
            (0, s_act_val, 0x03, s_act_val),
            (2, -1, 0x12, 1),
        ]),
        ("end", "activity", []),
        ("end", "application", []),
        ("end", "manifest", []),
    ]
    # Note: patch start-element header packing explicitly (20-byte body after 16-byte ResXMLTree_node header)
    def _build_clean_axml() -> bytes:
        encoded, offsets, cur = [], [], 0
        for s in strings:
            offsets.append(cur)
            raw = s.encode("utf-16-le")
            entry = struct.pack("<H", len(s)) + raw + b"\x00\x00"
            encoded.append(entry)
            cur += len(entry)
        sblob = b"".join(encoded)
        sblob += b"\x00" * ((4 - len(sblob) % 4) % 4)
        str_start = 28 + len(offsets) * 4
        sp_size = str_start + len(sblob)
        chunks = [
            struct.pack("<HHIIIIII", 0x0001, 28, sp_size, len(strings), 0, 0, str_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets)
            + sblob,
            struct.pack("<HHI", 0x0180, 8, 8 + len(res_ids) * 4)
            + b"".join(struct.pack("<I", rid) for rid in res_ids),
        ]
        for kind, tag_name, attrs in events:
            t_idx = strings.index(tag_name)
            if kind == "start":
                ab = b"".join(
                    struct.pack("<iiiHBBi", -1, ni, ri, 8, 0, vt, vd)
                    for (ni, ri, vt, vd) in attrs
                )
                chunks.append(
                    struct.pack("<HHIIiiiHHHHHH", 0x0102, 16, 36 + len(ab), 1, -1, -1, t_idx, 20, 20, len(attrs), 0, 0, 0)
                    + ab
                )
            else:
                chunks.append(struct.pack("<HHIIi", 0x0103, 16, 24, 1, -1) + struct.pack("<ii", -1, t_idx))
        body = b"".join(chunks)
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

    parsed = _parse_axml_manifest(_build_clean_axml())
    assert parsed["parsed"] is True
    assert parsed["package"] == "com.example.obf"
    assert parsed["version_name"] == "1.2.3"
    assert parsed["version_code"] == 42
    assert parsed["min_sdk"] == 24
    assert parsed["target_sdk"] == 34
    assert parsed["debuggable"] is True
    assert parsed["allow_backup"] is False
    assert parsed["uses_cleartext_traffic"] is True
    assert len(parsed["exported_components"]) == 1
    assert parsed["exported_components"][0]["name"] == "com.example.obf.MainActivity"


def test_xapk_split_bundle_inspect_detect_re_loop_and_mcp_triage(
    tmp_path: Path, monkeypatch
) -> None:
    import io
    import zipfile

    from reverselab_core.adapters import inspect_apk
    from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
    from reverselab_core.re_loop import run_autonomous_re_loop
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import native_formats

    # Minimal valid DEX header
    dex_bytes = b"dex\n039\x00" + b"\x00" * 104
    # Minimal valid AArch64 ELF .so with JNI markers
    so_bytes = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HH", 3, 183)
        + b"\x00" * 44
        + b"JNI_OnLoad\x00Java_com_example_Native_sign\x00"
    )
    plain_manifest = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<manifest package="com.example.split" versionName="2.0.0" versionCode="20">'
        b'<uses-sdk minSdkVersion="24" targetSdkVersion="34" />'
        b'<application debuggable="false" allowBackup="false" usesCleartextTraffic="true" />'
        b'</manifest>'
    )

    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w") as bz:
        bz.writestr("AndroidManifest.xml", plain_manifest)
        bz.writestr("classes.dex", dex_bytes)
        bz.writestr("META-INF/CERT.RSA", b"fake-v1-cert")
    base_apk = _append_fake_apk_sig_block_v2(base_buf.getvalue())

    split_buf = io.BytesIO()
    with zipfile.ZipFile(split_buf, "w") as sz:
        sz.writestr("lib/arm64-v8a/libnative.so", so_bytes)
    split_apk = split_buf.getvalue()

    xapk_path = tmp_path / "demo_bundle.xapk"
    with zipfile.ZipFile(xapk_path, "w") as xz:
        xz.writestr(
            "manifest.json",
            json.dumps({"xapk_version": 2, "package_name": "com.example.split", "version_name": "2.0.0"}),
        )
        xz.writestr("config.arm64_v8a.apk", split_apk)
        xz.writestr("base.apk", base_apk)

    res = inspect_apk(xapk_path)
    assert res["is_apk"] is True
    assert res["format"] == "xapk"
    assert res["split_apks"] == ["base.apk", "config.arm64_v8a.apk"]
    assert res["manifest"]["package"] == "com.example.split"
    assert res["manifest"]["min_sdk"] == 24
    assert res["manifest"]["target_sdk"] == 34
    assert res["manifest"]["uses_cleartext_traffic"] is True
    assert res["abis"] == ["arm64-v8a"]
    assert len(res["dex_files"]) == 1
    assert res["dex_files"][0]["name"] == "base.apk:classes.dex"
    assert res["dex_files"][0]["valid_dex"] is True
    assert res["native_libs"][0]["has_jni_onload"] is True
    assert "Java_com_example_Native_sign" in res["native_libs"][0]["java_jni_exports"]
    assert res["signing"]["v1_cert_entries"] == ["base.apk:META-INF/CERT.RSA"]
    assert res["signing"]["v2_or_v3_sig_block"] is True

    # Extensionless auto-detection
    no_ext = tmp_path / "mystery_bundle"
    no_ext.write_bytes(xapk_path.read_bytes())
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["apk"]

    # Autonomous RE Loop routing
    loop_res = run_autonomous_re_loop(xapk_path, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert loop_res["planned_adapters"] == ["apk"]
    assert loop_res["board"] == "android"

    # MCP triage_apk envelope format
    samples_dir = tmp_path / "samples"
    samples_dir.mkdir(exist_ok=True)
    sample_xapk = samples_dir / "demo_bundle.xapk"
    sample_xapk.write_bytes(xapk_path.read_bytes())
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    mcp_res = native_formats.triage_apk(str(sample_xapk))
    assert mcp_res["ok"] is True
    assert mcp_res["target"]["format"] == "xapk"
    assert "xapk" in mcp_res["coverage"]["scope"]


def test_macho_codedirectory_and_upward_lazy_dylibs(tmp_path: Path) -> None:
    from reverselab_core.adapters.macho import inspect_macho

    def _dylib_cmd(cmd_id: int, path: str) -> bytes:
        pb = path.encode("ascii") + b"\x00"
        pad = (8 - ((24 + len(pb)) % 8)) % 8
        cmdsize = 24 + len(pb) + pad
        return struct.pack("<IIIIII", cmd_id, cmdsize, 24, 0, 0, 0) + pb + b"\x00" * pad

    upward = _dylib_cmd(0x80000023, "/usr/lib/libSystem.B.dylib")
    lazy = _dylib_cmd(0x20, "/usr/lib/liblazy.dylib")

    # Build CS SuperBlob with CodeDirectory (0xFADE0C02) + XML entitlements + DER entitlements slot
    ident = b"com.example.macapp\x00"
    cd_body = struct.pack(">IIII", 0x20400, 0x00010002, 0, 24) + ident  # CS_RUNTIME | CS_ADHOC
    cd_blob = struct.pack(">II", 0xFADE0C02, 8 + len(cd_body)) + cd_body
    xml_ent = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>'
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(xml_ent)) + xml_ent
    der_blob = struct.pack(">II", 0xFADE7172, 12) + b"\x30\x02\x05\x00"

    sb_hdr_size = 12 + 3 * 8
    off_cd = sb_hdr_size
    off_ent = off_cd + len(cd_blob)
    off_der = off_ent + len(ent_blob)
    total_sb = off_der + len(der_blob)
    superblob = (
        struct.pack(">III", 0xFADE0CC0, total_sb, 3)
        + struct.pack(">II", 0, off_cd)
        + struct.pack(">II", 5, off_ent)
        + struct.pack(">II", 7, off_der)
        + cd_blob
        + ent_blob
        + der_blob
    )

    cs_off = 32 + len(upward) + len(lazy) + 16
    lc_cs = struct.pack("<IIII", 0x1D, 16, cs_off, len(superblob))
    sizeofcmds = len(upward) + len(lazy) + len(lc_cs)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, sizeofcmds, 0x00200000, 0)

    macho_path = tmp_path / "signed_app.macho"
    macho_path.write_bytes(hdr + upward + lazy + lc_cs + superblob)
    res = inspect_macho(macho_path)
    prim = res["primary"]
    assert "/usr/lib/libSystem.B.dylib" in prim["dylibs"]
    assert "/usr/lib/liblazy.dylib" in prim["dylibs"]
    assert prim["hardening"]["adhoc_signed"] is True
    assert prim["hardening"]["hardened_runtime"] is True
    cs = prim["code_signature"]
    assert cs["signing_id"] == "com.example.macapp"
    assert cs["adhoc_signed"] is True
    assert cs["hardened_runtime"] is True
    assert cs["has_der_entitlements"] is True
    assert "com.apple.security.get-task-allow" in prim["dangerous_entitlements"]


def test_elf_sectionless_pt_dynamic_fallback(tmp_path: Path) -> None:
    from reverselab_core.adapters.elf import inspect_elf

    dynstr = b"\x00libc.so.6\x00$ORIGIN\x00"
    strtab_off = 0x400
    dyn_off = 0x300
    dyn_entries = [
        (5, strtab_off),       # DT_STRTAB (vaddr == fileoff in PT_LOAD)
        (10, len(dynstr)),     # DT_STRSZ
        (1, 1),                # DT_NEEDED -> libc.so.6
        (29, 11),              # DT_RUNPATH -> $ORIGIN
        (0x6FFFFFFB, 0x1 | 0x08000000),  # DT_FLAGS_1 -> DF_1_NOW | DF_1_PIE
        (0, 0),                # DT_NULL
    ]
    dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    buf = bytearray(0x600)
    # ELF64 LE ET_DYN x86_64 with e_shoff=0, e_shnum=0, e_phnum=3
    buf[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3, 62, 1, 0, 64, 0, 0, 64, 56, 3, 64, 0, 0,
    )
    # PT_LOAD covering [0, 0x600) -> vaddr == fileoff
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
    # PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", buf, 64 + 56, 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8)
    # PT_GNU_RELRO
    struct.pack_into("<IIQQQQQQ", buf, 64 + 112, 0x6474E552, 4, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 1)
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[strtab_off : strtab_off + len(dynstr)] = dynstr

    elf_path = tmp_path / "stripped_shdr.elf"
    elf_path.write_bytes(bytes(buf))
    res = inspect_elf(elf_path)
    assert res["needed_libs"] == ["libc.so.6"]
    assert res["checksec"]["relro"] == "full"
    assert res["checksec"]["pie"] is True
    assert res["checksec"]["runpath"] == "$ORIGIN"
    assert res["checksec"]["stripped"] is True


def test_diff_static_summaries_cross_backend_hex_addr_and_removed_strings():
    from reverselab_core.summary_diff import diff_static_summaries

    before = {
        "export_schema": "reverselab-ida-summary-v1",
        "program": {"name": "a.exe"},
        "functions": [
            {
                "name": "sub_401000",
                "address": "0x401000",
                "size": True,
                "string_refs": ["hardcoded_auth_token_debug"],
            }
        ],
        "imports": [],
        "strings": [],
    }
    after = {
        "export_schema": "reverselab-ghidra-summary-v2",
        "program": {"name": "b.exe"},
        "functions": [
            {
                "name": "FUN_00401000",
                "entry": "00401000",
                "body_size": 0,
                "string_refs": [],
            }
        ],
        "imports": [],
        "strings": [],
    }

    diff = diff_static_summaries(before, after)
    assert diff["counts"]["added_functions"] == 0
    assert diff["counts"]["removed_functions"] == 0
    assert diff["counts"]["modified_functions"] == 1
    mod = diff["modified_functions"][0]
    assert mod["size_before"] == 0
    assert mod["relevance_score"] >= 6
    assert "removed_strings:1" in mod["reasons"]
    assert "security_relevant_signal" in mod["reasons"]

    with pytest.raises(ValueError, match="max_items must be an integer"):
        diff_static_summaries(before, after, max_items=True)

