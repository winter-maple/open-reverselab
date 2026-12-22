"""Deterministic, benign synthetic artifact builders for ReverseLab-Bench v1.

Every fixture is generated purely in Python with zero real malware, zero private
identifiers (RFC 2606 `.invalid` domains and RFC 5737 TEST-NET-2 IPs only), and
bit-for-bit reproducible bytes across platforms.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import marshal
import struct
import zipfile
import zlib
from io import BytesIO
from typing import Any

# Deterministic synthetic .NET PE branch stub (RVA 0x2080, file offset 0x280):
#   test rax, rax ; jz +0x0a ; mov eax, 1 ; ret
PE_BRANCH_RVA = 0x2080
PE_BRANCH_FILE_OFFSET = 0x280
PE_BRANCH_BYTES = bytes.fromhex("48 85 C0 74 0A B8 01 00 00 00 C3 90 90 90 90 90")
PE_PATCH_NOP_JZ = bytes.fromhex("90 90")
PE_BRANCH_PATCH_OFFSET = PE_BRANCH_FILE_OFFSET + 3  # `74 0A` -> `90 90`

# Deterministic benign test markers (no real credentials)
PYC_EXPECTED_MARKER = "RLAB-BENCH-LICENSE-2026"
HMAC_DEMO_SEED = b"reverselab-bench-hmac-seed-2026"
HMAC_DEMO_PAYLOAD = b"uid=42&role=analyst&ts=1766400000"


def build_pe_dotnet_fixture() -> bytes:
    """Build a valid 64-bit .NET PE with CLR header, BSJB metadata, branch stub, and syscall stub."""
    pe_off = 0x80
    opt_size = 0xF0
    sec_table_off = pe_off + 4 + 20 + opt_size
    raw_text_off = 0x200
    text_rva = 0x2000
    text_size = 0x600
    image_base = 0x140000000

    buf = bytearray(raw_text_off + text_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)

    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, 0x3000)
    struct.pack_into("<I", buf, opt + 60, raw_text_off)
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 14 * 8, text_rva, 72)  # COM Descriptor

    buf[sec_table_off : sec_table_off + 5] = b".text"
    struct.pack_into(
        "<IIIIIIHHI",
        buf,
        sec_table_off + 8,
        text_size,
        text_rva,
        text_size,
        raw_text_off,
        0,
        0,
        0,
        0,
        0x60000020,
    )

    meta_rva = text_rva + 0x100
    meta_off = raw_text_off + 0x100
    struct.pack_into("<IHHIIIII", buf, raw_text_off, 72, 2, 5, meta_rva, 0xC0, 0x00000001, 0x06000001, 0)

    branch_off = raw_text_off + (PE_BRANCH_RVA - text_rva)
    buf[branch_off : branch_off + len(PE_BRANCH_BYTES)] = PE_BRANCH_BYTES

    ver = b"v4.0.30319\x00\x00"
    buf[meta_off : meta_off + 4] = b"BSJB"
    struct.pack_into("<HHII", buf, meta_off + 4, 1, 1, 0, len(ver))
    buf[meta_off + 16 : meta_off + 16 + len(ver)] = ver
    pos = meta_off + 16 + len(ver)
    struct.pack_into("<HH", buf, pos, 0, 2)
    pos += 4
    for stream_off, stream_size, stream_name in (
        (0x60, 0x20, b"#~\x00\x00"),
        (0x80, 0x20, b"#Strings\x00\x00\x00\x00"),
    ):
        struct.pack_into("<II", buf, pos, stream_off, stream_size)
        pos += 8
        buf[pos : pos + len(stream_name)] = stream_name
        pos += len(stream_name)

    marker_blob = (
        b"ReverseLabBenchManagedApp\x00"
        b"IsDebuggerPresent\x00GetTickCount64\x00VirtualProtect\x00"
        b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\x0f\x05\xc3"  # mov r10, rcx; mov eax, 0x18; syscall; ret
    )
    buf[raw_text_off + 0x280 : raw_text_off + 0x280 + len(marker_blob)] = marker_blob
    return bytes(buf)


def build_elf64_fixture(
    *,
    pie: bool = True,
    full_relro: bool = True,
    relro: bool = True,
    nx: bool = True,
    canary: bool = True,
    fortify: bool = True,
    stripped: bool = False,
    high_entropy_section: bool = False,
) -> bytes:
    """Build a minimal valid x86_64 ELF64 binary with configurable hardening & entropy."""
    phoff = 64
    phentsize = 56
    phnum = 5 if relro else 4
    interp_off = phoff + phnum * phentsize
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"

    dynstr_off = interp_off + 64
    dynstr = b"\x00libc.so.6\x00__stack_chk_fail\x00system\x00__memcpy_chk\x00main\x00"
    off_libc = dynstr.index(b"libc.so.6")
    off_canary = dynstr.index(b"__stack_chk_fail")
    off_system = dynstr.index(b"system")
    off_fortify = dynstr.index(b"__memcpy_chk")
    off_main = dynstr.index(b"main")

    flags_1 = (0x1 if full_relro else 0) | (0x08000000 if pie else 0)
    dyn_entries = [
        (1, off_libc),  # DT_NEEDED
        (0x6FFFFFFB, flags_1),  # DT_FLAGS_1
        (0, 0),
    ]
    dyn_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in dyn_entries)
    dyn_off = dynstr_off + 128

    syms = [
        (0, 0, 0, 0, 0, 0),
        (off_system, 0x12, 0, 0, 0, 0),
        (off_main, 0x12, 0, 1, 0x1000, 32),
    ]
    if canary:
        syms.insert(1, (off_canary, 0x12, 0, 0, 0, 0))
    if fortify:
        syms.insert(1, (off_fortify, 0x12, 0, 0, 0, 0))
    dynsym_bytes = b"".join(struct.pack("<IBBHQQ", *row) for row in syms)
    dynsym_off = dyn_off + 128

    shstr = b"\x00.text\x00.dynstr\x00.dynamic\x00.dynsym\x00.symtab\x00.enc\x00.shstrtab\x00"
    shstr_off = dynsym_off + 256
    text_off = shstr_off + 128
    text_bytes = b"\x90" * 64
    enc_off = text_off + 128
    # Deterministic high-entropy payload (~7.9 bits/byte across 2048 bytes, >= 1024B detector threshold)
    enc_bytes = b"".join(hashlib.sha256(f"bench-enc-{i}".encode("ascii")).digest() for i in range(64))
    shoff = enc_off + (len(enc_bytes) + 64 if high_entropy_section else 0)

    sec_specs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (shstr.index(b".text"), 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0),
        (shstr.index(b".dynstr"), 3, 2, 0x2000, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (shstr.index(b".dynamic"), 6, 3, 0x3000, dyn_off, len(dyn_bytes), 2, 0, 8, 16),
        (shstr.index(b".dynsym"), 11, 2, 0x4000, dynsym_off, len(dynsym_bytes), 2, 1, 8, 24),
    ]
    if not stripped:
        sec_specs.append((shstr.index(b".symtab"), 2, 0, 0, dynsym_off, len(dynsym_bytes), 2, 1, 8, 24))
    if high_entropy_section:
        sec_specs.append((shstr.index(b".enc"), 1, 2, 0x5000, enc_off, len(enc_bytes), 0, 0, 16, 0))
    shstr_idx = len(sec_specs)
    sec_specs.append((shstr.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))

    total_len = shoff + len(sec_specs) * 64
    buf = bytearray(total_len)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3 if pie else 2,  # ET_DYN or ET_EXEC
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
    ]
    if relro:
        phdrs.append((0x6474E552, 4, dyn_off, 0x3000, 0x3000, len(dyn_bytes), len(dyn_bytes), 1))
    for i, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", buf, phoff + i * phentsize, *ph)

    buf[interp_off : interp_off + len(interp_bytes)] = interp_bytes
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[dynsym_off : dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    buf[text_off : text_off + len(text_bytes)] = text_bytes
    if high_entropy_section:
        buf[enc_off : enc_off + len(enc_bytes)] = enc_bytes
    for i, sec in enumerate(sec_specs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + i * 64, *sec)
    return bytes(buf)


def _build_minimal_axml(package: str, permission: str, exported_activity: str) -> bytes:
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
            0x0001,
            header_size,
            sp_size,
            len(strings),
            0,
            1 << 8,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", o) for o in offsets)
        + blob
    )

    def _start_elem(tag: str, attrs: list[tuple[str, int, int, int]]) -> bytes:
        attr_bytes = b"".join(
            struct.pack("<iiiHBBi", -1, idx[aname], ridx, 8, 0, vtype, vdata)
            for aname, ridx, vtype, vdata in attrs
        )
        csize = 36 + len(attr_bytes)
        return (
            struct.pack(
                "<HHIIiiiHHHHHH",
                0x0102,
                16,
                csize,
                1,
                -1,
                -1,
                idx[tag],
                20,
                20,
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
    s0 = b"Lcom/example/bench/AuthSigner;"
    s1 = b"https://bench.example.invalid/v1/auth"
    data_off = 112 + 8 + 4 + 32
    str0_off = data_off
    str0_raw = bytes([len(s0)]) + s0 + b"\x00"
    str1_off = str0_off + len(str0_raw)
    str1_raw = bytes([len(s1)]) + s1 + b"\x00"

    buf = bytearray(str1_off + len(str1_raw))
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, len(buf))
    struct.pack_into("<I", buf, 36, 112)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<II", buf, 56, 2, 112)
    struct.pack_into("<II", buf, 64, 1, 120)
    struct.pack_into("<II", buf, 88, 0, 0)
    struct.pack_into("<II", buf, 96, 1, 124)
    struct.pack_into("<II", buf, 112, str0_off, str1_off)
    struct.pack_into("<I", buf, 120, 0)
    struct.pack_into("<I", buf, 124, 0)
    buf[str0_off : str0_off + len(str0_raw)] = str0_raw
    buf[str1_off : str1_off + len(str1_raw)] = str1_raw
    return bytes(buf)


def build_apk_fixture() -> bytes:
    """Build a minimal benign APK with binary AXML, DEX 035, arm64 JNI .so, and Jiagu marker."""
    so_stub = (
        b"\x7fELF\x02\x01\x01"
        + b"\x00" * 11
        + struct.pack("<H", 183)
        + b"\x00" * 44
        + b"JNI_OnLoad\x00Java_com_example_bench_AuthSigner_signToken\x00"
    )
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(
            "AndroidManifest.xml",
            _build_minimal_axml("com.example.bench", "android.permission.READ_SMS", ".DebugBridgeActivity"),
        )
        zf.writestr("classes.dex", _build_minimal_dex())
        zf.writestr("lib/arm64-v8a/libbench_signer.so", so_stub)
        zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF\x02\x01\x01" + b"\x00" * 57)
        zf.writestr("META-INF/CERT.RSA", b"reverselab-bench-dummy-cert")
    return buf.getvalue()


def build_pyc_fixture() -> bytes:
    """Build a valid CPython .pyc carrying a deterministic marker string and stdlib imports."""
    source = (
        "import hashlib\n"
        "import hmac\n"
        "def verify_license(candidate):\n"
        f"    return hmac.compare_digest(candidate, '{PYC_EXPECTED_MARKER}')\n"
    )
    code_obj = compile(source, "bench_license.py", "exec")
    return struct.pack("<H", 3571) + b"\r\n" + struct.pack("<III", 0, 0, 0) + marshal.dumps(code_obj, 4)


def build_pyinstaller_fixture() -> bytes:
    """Build a synthetic PE overlay containing a PyInstaller v2.1 CArchive + PYZ TOC."""
    prefix = b"MZ" + b"\x00" * 126
    pyz_toc = marshal.dumps({"bench_crypto": (0, 0, 16), "bench_net": (0, 16, 16)}, 4)
    pyz_blob = b"PYZ\x00" + struct.pack("<H", 3531) + b"\r\n" + struct.pack("!I", 16) + b"\x00\x00\x00\x00" + pyz_toc
    pyz_comp = zlib.compress(pyz_blob)
    entry_script = zlib.compress(b"print('bench-entry')")

    pos_script = 0
    pos_pyz = len(entry_script)
    toc_off = pos_pyz + len(pyz_comp)

    def _toc_entry(dpos: int, dlen: int, ulen: int, cflag: int, tcode: str, name: str) -> bytes:
        nbytes = name.encode("utf-8") + b"\x00"
        pad = (4 - ((18 + len(nbytes)) % 4)) % 4
        entry_len = 18 + len(nbytes) + pad
        return struct.pack("!IIIIBB", entry_len, dpos, dlen, ulen, cflag, ord(tcode)) + nbytes + (b"\x00" * pad)

    toc = (
        _toc_entry(pos_script, len(entry_script), 20, 1, "s", "bench_entry")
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


def build_electron_asar_fixture() -> bytes:
    """Build a synthetic Electron app.asar with insecure BrowserWindow posture and IPC handlers."""
    files_content: dict[str, bytes] = {
        "package.json": json.dumps(
            {
                "name": "reverselab-bench-electron",
                "version": "1.0.0",
                "main": "main.js",
                "devDependencies": {"electron": "31.0.0"},
            },
            indent=2,
        ).encode("utf-8"),
        "main.js": (
            b"const { app, BrowserWindow, ipcMain } = require('electron');\n"
            b"function createWindow() {\n"
            b"  return new BrowserWindow({\n"
            b"    webPreferences: {\n"
            b"      nodeIntegration: true,\n"
            b"      contextIsolation: false,\n"
            b"      webSecurity: false,\n"
            b"      preload: __dirname + '/preload.js'\n"
            b"    }\n"
            b"  });\n"
            b"}\n"
            b"ipcMain.handle('vault:unlock', async (_evt, pin) => pin === 'BENCH');\n"
            b"ipcMain.on('telemetry:push', (_evt, payload) => payload);\n"
        ),
        "preload.js": (
            b"const { contextBridge, ipcRenderer } = require('electron');\n"
            b"contextBridge.exposeInMainWorld('benchBridge', {\n"
            b"  unlockVault: (pin) => ipcRenderer.invoke('vault:unlock', pin),\n"
            b"  pushTelemetry: (msg) => ipcRenderer.send('telemetry:push', msg),\n"
            b"});\n"
        ),
    }

    offset = 0
    tree: dict[str, Any] = {}
    chunks: list[bytes] = []
    for name, content in files_content.items():
        tree[name] = {"size": len(content), "offset": str(offset)}
        chunks.append(content)
        offset += len(content)

    header_json = json.dumps({"files": tree}, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    padded_json = header_json + (b"\x00" * pad)
    pickle_payload = struct.pack("<I", len(header_json)) + padded_json
    prefix = struct.pack("<III", 4, len(pickle_payload) + 4, len(pickle_payload))
    return prefix + pickle_payload + b"".join(chunks)


def build_patch_diff_summaries() -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a pair of isomorphic IDA/Ghidra summaries modeling a buffer-overflow security patch."""
    before = {
        "export_schema": "reverselab-ida-summary-v1",
        "program_name": "bench_auth_v1.exe",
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
        "program_name": "bench_auth_v2.exe",
        "imports": [{"library": "msvcrt.dll", "name": "strncpy"}],
        "strings": [{"value": "v2.0"}, {"value": "invalid header length"}],
        "functions": [
            {
                "name": "parse_auth_header",
                "entry": "0x140001040",
                "size": 132,
                "callees": ["strncpy", "verify_header_bounds"],
                "strings": ["Authorization:", "invalid header length"],
                "decompile_preview": (
                    "if (!verify_header_bounds(header)) return 0; "
                    "strncpy(buf, header, 64); return 1;"
                ),
            },
            {
                "name": "verify_header_bounds",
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
    return before, after


def build_ioc_summary_fixture() -> dict[str, Any]:
    """Build a static summary with RFC 2606/5737 synthetic network/registry/API indicators."""
    return {
        "export_schema": "reverselab-ghidra-summary-v2",
        "generated_at": "2026-12-22T00:00:00Z",
        "analysis_complete": True,
        "program": {
            "name": "bench_beacon.exe",
            "sha256": hashlib.sha256(b"reverselab-bench-beacon").hexdigest(),
            "executable_format": "Portable Executable (PE)",
            "language": "x86:LE:64:default",
            "image_base": "0x140000000",
        },
        "functions": [
            {
                "name": "beacon_sync",
                "entry": "0x140002200",
                "body_size": 180,
                "callees": ["WinHttpOpen", "VirtualAllocEx", "WriteProcessMemory", "RegSetValueExW"],
                "string_refs": [
                    "https://bench.example.invalid/v1/sync",
                    "198.51.100.77",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\BenchSync",
                ],
            }
        ],
        "imports": [
            {"library": "WINHTTP.DLL", "name": "WinHttpOpen", "address": "0x140004000"},
            {"library": "KERNEL32.DLL", "name": "VirtualAllocEx", "address": "0x140004008"},
            {"library": "KERNEL32.DLL", "name": "WriteProcessMemory", "address": "0x140004010"},
            {"library": "ADVAPI32.DLL", "name": "RegSetValueExW", "address": "0x140004018"},
        ],
        "strings": [
            {"address": "0x140003000", "value": "https://bench.example.invalid/v1/sync"},
            {"address": "0x140003040", "value": "198.51.100.77"},
            {"address": "0x140003080", "value": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\BenchSync"},
            {"address": "0x1400030C0", "value": "ReverseLabBenchAgent/1.0"},
        ],
    }


def build_frida_hmac_trace_fixture() -> str:
    """Build a deterministic JSONL Frida crypto-unpack trace with exact HMAC-SHA256 evidence."""
    digest_hex = hmac.new(HMAC_DEMO_SEED, HMAC_DEMO_PAYLOAD, hashlib.sha256).hexdigest()
    events = [
        {
            "ts": 1766400000,
            "stage": "mac_init",
            "api": "javax.crypto.Mac.init",
            "algorithm_hint": "HmacSHA256",
            "key_utf8": HMAC_DEMO_SEED.decode("ascii"),
            "key_hex": HMAC_DEMO_SEED.hex(),
        },
        {
            "ts": 1766400001,
            "stage": "mac_doFinal",
            "api": "javax.crypto.Mac.doFinal",
            "input_utf8": HMAC_DEMO_PAYLOAD.decode("ascii"),
            "input_hex": HMAC_DEMO_PAYLOAD.hex(),
            "output_hex": digest_hex,
        },
        {
            "ts": 1766400002,
            "stage": "noise",
            "api": "java.security.MessageDigest.digest",
            "input_hex": b"ignored-heartbeat".hex(),
            "output_hex": hashlib.md5(b"ignored-heartbeat").hexdigest(),
        },
    ]
    return "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"


def build_macho_arm64_fixture() -> bytes:
    """Build a valid 64-bit arm64 Mach-O with PIE, ObjC/Swift sections, FairPlay cryptid=1 & XML entitlements."""
    # Load command 1: LC_SEGMENT_64 (__TEXT with __objc_classname and __swift5_types)
    def _sect64(sectname: bytes, segname: bytes) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.ljust(16, b"\x00")[:16],
            segname.ljust(16, b"\x00")[:16],
            0x100000000,
            0x100,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )

    lc_seg = (
        struct.pack(
            "<II16sQQQQIIII",
            0x19,  # LC_SEGMENT_64
            72 + 2 * 80,
            b"__TEXT".ljust(16, b"\x00"),
            0x100000000,
            0x4000,
            0,
            0x1000,
            5,
            5,
            2,
            0,
        )
        + _sect64(b"__objc_classname", b"__TEXT")
        + _sect64(b"__swift5_types", b"__TEXT")
    )

    def _lc_dylib(path: bytes) -> bytes:
        raw = path + b"\x00"
        pad = (8 - ((24 + len(raw)) % 8)) % 8
        cmdsize = 24 + len(raw) + pad
        return struct.pack("<IIIIII", 0xC, cmdsize, 24, 0, 0x00010000, 0x00010000) + raw + (b"\x00" * pad)

    lc_sys = _lc_dylib(b"/usr/lib/libSystem.B.dylib")
    lc_crypto = _lc_dylib(b"@rpath/libbench_crypto.dylib")
    lc_enc = struct.pack("<IIIIII", 0x2C, 24, 0x1000, 0x2000, 1, 0)  # LC_ENCRYPTION_INFO_64 cryptid=1

    ent_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<plist version="1.0"><dict>'
        b"<key>com.apple.security.get-task-allow</key><true/>"
        b"<key>application-identifier</key><string>BENCH.com.example.vault</string>"
        b"</dict></plist>\n"
    )
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml
    super_len = 12 + 8 + len(ent_blob)
    codesig_blob = struct.pack(">IIIII", 0xFADE0CC0, super_len, 1, 5, 20) + ent_blob

    lc_codesig_placeholder_len = 16
    cmds_size = len(lc_seg) + len(lc_sys) + len(lc_crypto) + len(lc_enc) + lc_codesig_placeholder_len
    cs_offset = 32 + cmds_size
    lc_codesig = struct.pack("<IIII", 0x1D, 16, cs_offset, len(codesig_blob))

    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,  # MH_EXECUTE
        5,  # ncmds
        cmds_size,
        0x00200000 | 0x01000000,  # MH_PIE | MH_NO_HEAP_EXECUTION
        0,
    )
    return header + lc_seg + lc_sys + lc_crypto + lc_enc + lc_codesig + codesig_blob


def build_rust_binary_fixture() -> bytes:
    """Build a synthetic ELF64 binary embedding deterministic rustc, Cargo crate & panic metadata."""
    base = build_elf64_fixture(pie=True, full_relro=True, relro=True, nx=True, canary=True, fortify=True, stripped=False)
    rust_blob = (
        b"\x00rustc 1.84.0 (9fc6b4312 2025-01-07)\x00"
        b"RUST_BACKTRACE\x00core::panicking::\x00rust_begin_unwind\x00"
        b"/rustc/9fc6b4312a871b235d9f48e5f9c6b4312a871b23/library/core/src/panicking.rs\x00"
        b"/cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.41.0/src/runtime/mod.rs\x00"
        b"/cargo/registry/src/index.crates.io-6f17d22bba15001f/ring-0.17.8/src/aead/aes_gcm.rs\x00"
        b"/cargo/registry/src/index.crates.io-6f17d22bba15001f/reqwest-0.12.9/src/client.rs\x00"
        b"src/vault_decrypt.rs\x00"
    )
    return base + rust_blob


def build_firmware_image_fixture() -> bytes:
    """Build a synthetic firmware image with U-Boot uImage, SquashFS, DTB, PEM, and encrypted partition."""
    buf = bytearray(0x5000)

    # 0x0000: U-Boot Legacy uImage (64-byte header)
    name = b"BenchRouterOS".ljust(32, b"\x00")
    struct.pack_into(
        ">IIIIIIIBBBB",
        buf,
        0x0000,
        0x27051956,  # magic
        0x11223344,  # hcrc
        1766400000,  # timestamp
        256,  # data size
        0x80008000,  # load addr
        0x80008000,  # entry addr
        0x55667788,  # dcrc
        5,  # Linux
        5,  # MIPS
        2,  # kernel
        0,  # none
    )
    buf[0x0020:0x0040] = name
    hint = b"BusyBox v1.36.1\x00console=ttyS0,115200\x00"
    buf[0x0040 : 0x0040 + len(hint)] = hint

    # 0x0200: SquashFS 4.0 LE superblock (compression=4 -> xz, block_size=131072)
    buf[0x0200:0x0204] = b"hsqs"
    struct.pack_into("<IIIHHHHHHH", buf, 0x0204, 42, 1766400000, 131072, 0, 4, 17, 0, 1, 4, 0)
    struct.pack_into("<Q", buf, 0x0228, 512)

    # 0x0400: Flattened Device Tree (DTB)
    struct.pack_into(">IIII", buf, 0x0400, 0xD00DFEED, 64, 40, 56)

    # 0x0500: PEM certificate header marker
    pem = b"-----BEGIN CERTIFICATE-----\nREVERSELAPBENCHCERT\n-----END CERTIFICATE-----\n"
    buf[0x0500 : 0x0500 + len(pem)] = pem

    # 0x3000: 8192 bytes of unexplained deterministic high-entropy encrypted partition (>4 KiB after SquashFS)
    enc_blob = b"".join(hashlib.sha256(f"fw-enc-block-{i}".encode("ascii")).digest() for i in range(256))
    buf[0x3000 : 0x3000 + len(enc_blob)] = enc_blob
    return bytes(buf)
