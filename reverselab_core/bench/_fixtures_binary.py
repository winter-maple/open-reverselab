"""Deterministic synthetic binary fixtures (PE, ELF, Mach-O, Rust, firmware)."""

from __future__ import annotations

import hashlib
import struct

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
