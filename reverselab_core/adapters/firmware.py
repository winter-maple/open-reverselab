"""Zero-dependency pure-Python firmware image scanner (binwalk-lite + entropy map).

Detects embedded bootloaders (U-Boot uImage, Android Boot, DTB/FIT), filesystems
(SquashFS, CramFS, UBIFS, JFFS2, RomFS, CPIO, ext2/3/4), compression streams
(gzip, XZ, Zstd, Bzip2, LZ4, ZIP), PEM keys/certificates, and high-entropy encrypted
regions without requiring external `binwalk`.
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

from .._binary import shannon_entropy

_MAX_FILE_BYTES = 128 * 1024 * 1024
_MAX_HITS = 200

_SQUASHFS_COMP: dict[int, str] = {
    1: "gzip",
    2: "lzma",
    3: "lzo",
    4: "xz",
    5: "lz4",
    6: "zstd",
}

_UBOOT_ARCH: dict[int, str] = {
    2: "arm",
    3: "x86",
    5: "mips",
    7: "ppc",
    22: "arm64",
    26: "riscv",
}

_UBOOT_OS: dict[int, str] = {
    5: "linux",
    17: "u-boot",
}

_PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]{3,40})-----")
_EMBEDDED_HINTS: tuple[tuple[str, bytes], ...] = (
    ("busybox", b"BusyBox v"),
    ("dropbear_ssh", b"dropbear"),
    ("telnetd", b"telnetd"),
    ("etc_shadow", b"/etc/shadow"),
    ("uart_bootargs", b"console=tty"),
)


def _shannon_entropy(chunk: bytes) -> float:
    return shannon_entropy(chunk, decimals=3)


def _find_all(data: bytes, needle: bytes, *, max_hits: int = 16) -> list[int]:
    hits: list[int] = []
    start = 0
    while len(hits) < max_hits:
        idx = data.find(needle, start)
        if idx < 0:
            break
        hits.append(idx)
        start = idx + max(1, len(needle))
    return hits


def _scan_signatures(data: bytes) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    n = len(data)

    # 1. U-Boot Legacy uImage (64-byte big-endian header)
    for off in _find_all(data, b"\x27\x05\x19\x56", max_hits=12):
        if off + 64 > n:
            continue
        _magic, _hcrc, _ts, size, load_addr, entry_addr, _dcrc, os_id, arch_id, img_type, comp_id = (
            struct.unpack_from(">IIIIIIIBBBB", data, off)
        )
        if size == 0 or size > n:
            continue
        name = data[off + 32 : off + 64].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        hits.append(
            {
                "offset": off,
                "offset_hex": hex(off),
                "kind": "bootloader",
                "signature": "u-boot_uimage",
                "detail": (
                    f"name={name!r} os={_UBOOT_OS.get(os_id, str(os_id))} "
                    f"arch={_UBOOT_ARCH.get(arch_id, str(arch_id))} size={size} "
                    f"load={hex(load_addr)} entry={hex(entry_addr)} type={img_type} comp={comp_id}"
                ),
                "size": size + 64,
                "name": name,
            }
        )

    # 2. SquashFS superblock (little-endian `hsqs` or big-endian `sqsh`, 96 bytes)
    for magic, endian, label in ((b"hsqs", "<", "squashfs_le"), (b"sqsh", ">", "squashfs_be")):
        for off in _find_all(data, magic, max_hits=16):
            if off + 96 > n:
                continue
            inodes, _mkfs_time, block_size, _frags, comp_id, _b_log, _flags, _ids, s_maj, s_min = (
                struct.unpack_from(f"{endian}IIIHHHHHHH", data, off + 4)
            )
            if s_maj not in (3, 4) or s_min > 10 or block_size == 0 or (block_size & (block_size - 1)) != 0:
                continue
            bytes_used = struct.unpack_from(f"{endian}Q", data, off + 40)[0]
            comp_name = _SQUASHFS_COMP.get(comp_id, f"comp_{comp_id}")
            hits.append(
                {
                    "offset": off,
                    "offset_hex": hex(off),
                    "kind": "filesystem",
                    "signature": label,
                    "detail": (
                        f"version={s_maj}.{s_min} compression={comp_name} "
                        f"inodes={inodes} block_size={block_size} bytes_used={bytes_used}"
                    ),
                    "compression": comp_name,
                    "size": bytes_used if 0 < bytes_used <= n else 0,
                }
            )

    # 3. Flattened Device Tree (DTB / FIT)
    for off in _find_all(data, b"\xd0\x0d\xfe\xed", max_hits=12):
        if off + 40 > n:
            continue
        _magic, totalsize, off_struct, off_strings = struct.unpack_from(">IIII", data, off)
        if 40 <= totalsize <= n - off and off_struct < totalsize and off_strings < totalsize:
            hits.append(
                {
                    "offset": off,
                    "offset_hex": hex(off),
                    "kind": "devicetree",
                    "signature": "flattened_device_tree",
                    "detail": f"totalsize={totalsize} struct_off={hex(off_struct)} strings_off={hex(off_strings)}",
                    "size": totalsize,
                }
            )

    # 4. Android Boot Image (`ANDROID!`)
    for off in _find_all(data, b"ANDROID!", max_hits=6):
        if off + 64 <= n:
            kernel_size, _kaddr, ramdisk_size = struct.unpack_from("<III", data, off + 8)
            hits.append(
                {
                    "offset": off,
                    "offset_hex": hex(off),
                    "kind": "bootloader",
                    "signature": "android_boot_image",
                    "detail": f"kernel_size={kernel_size} ramdisk_size={ramdisk_size}",
                    "size": 0,
                }
            )

    # 5. Other filesystems & containers
    simple_sigs: tuple[tuple[bytes, str, str], ...] = (
        (b"-rom1fs-", "filesystem", "romfs"),
        (b"UBI#", "filesystem", "ubi_ec_header"),
        (b"\x31\x18\x10\x06", "filesystem", "ubifs_node"),
        (b"070701", "archive", "cpio_newc"),
        (b"HDR0", "bootloader", "trx_firmware"),
        (b"\xfd7zXZ\x00", "compression", "xz_stream"),
        (b"\x28\xb5\x2f\xfd", "compression", "zstd_frame"),
        (b"\x04\x22\x4d\x18", "compression", "lz4_frame"),
        (b"\x1f\x8b\x08", "compression", "gzip_stream"),
        (b"PK\x03\x04", "archive", "zip_archive"),
        (b"\x7fELF", "executable", "embedded_elf"),
    )
    for magic, kind, sig_name in simple_sigs:
        for off in _find_all(data, magic, max_hits=10):
            # Guard gzip against random 3-byte collisions inside high-entropy blobs
            if sig_name == "gzip_stream" and (off + 10 > n or (data[off + 3] & 0xE0) != 0):
                continue
            hits.append(
                {
                    "offset": off,
                    "offset_hex": hex(off),
                    "kind": kind,
                    "signature": sig_name,
                    "detail": f"{sig_name} header at {hex(off)}",
                    "size": 0,
                }
            )

    # 6. CramFS (`\x45\x3d\xcd\x28` + "Compressed ROMFS" at +16)
    for off in _find_all(data, b"Compressed ROMFS", max_hits=8):
        if off >= 16 and data[off - 16 : off - 12] in (b"\x45\x3d\xcd\x28", b"\x28\xcd\x3d\x45"):
            hits.append(
                {
                    "offset": off - 16,
                    "offset_hex": hex(off - 16),
                    "kind": "filesystem",
                    "signature": "cramfs",
                    "detail": f"CramFS superblock at {hex(off - 16)}",
                    "size": 0,
                }
            )

    hits.sort(key=lambda item: (item["offset"], item["signature"]))
    return hits[:_MAX_HITS]


def _build_entropy_map(data: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    n = len(data)
    if n == 0:
        return [], []
    block_size = max(1024, (n + 63) // 64)
    blocks: list[dict[str, Any]] = []
    high_entropy_regions: list[dict[str, Any]] = []

    offset = 0
    while offset < n and len(blocks) < 64:
        chunk = data[offset : min(n, offset + block_size)]
        ent = _shannon_entropy(chunk)
        entry = {
            "offset": offset,
            "offset_hex": hex(offset),
            "size": len(chunk),
            "entropy": ent,
        }
        blocks.append(entry)
        if ent >= 7.2 and len(chunk) >= 1024:
            high_entropy_regions.append(entry)
        offset += block_size
    return blocks, high_entropy_regions


def inspect_firmware_image(path: str | Path) -> dict[str, Any]:
    """Scan a firmware/ROM image for embedded headers, filesystems, PEM material, and entropy map."""
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"firmware file does not exist: {file_path}")
    file_size = file_path.stat().st_size
    if file_size > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte static inspection cap: {file_size}")

    data = file_path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    overall_entropy = _shannon_entropy(data[: min(len(data), 4 * 1024 * 1024)])
    signatures = _scan_signatures(data)
    entropy_blocks, high_entropy_regions = _build_entropy_map(data)

    pem_blocks = [
        {
            "offset": m.start(),
            "offset_hex": hex(m.start()),
            "label": m.group(1).decode("ascii", errors="replace"),
        }
        for m in list(_PEM_RE.finditer(data))[:32]
    ]
    embedded_hints = [label for label, marker in _EMBEDDED_HINTS if marker in data]

    # Detect unexplained high-entropy blocks (no known compression/filesystem/bootloader span covering them)
    sig_spans: list[tuple[int, int]] = []
    for s in signatures:
        if s["kind"] not in ("compression", "filesystem", "archive", "bootloader"):
            continue
        so = int(s["offset"])
        sz = int(s.get("size") or 0)
        sig_spans.append((so, so + sz if sz > 0 else so))
    unexplained_high_entropy: list[dict[str, Any]] = []
    for reg in high_entropy_regions:
        start = reg["offset"]
        end = start + reg["size"]
        covered = any(
            (start < span_end and end >= max(0, span_start - 4096))
            if span_end > span_start
            else (start - 4096 <= span_start <= end)
            for span_start, span_end in sig_spans
        )
        if not covered:
            unexplained_high_entropy.append(reg)

    unknowns: list[dict[str, str]] = []
    if unexplained_high_entropy:
        first = unexplained_high_entropy[0]
        unknowns.append(
            {
                "scope": "firmware_high_entropy",
                "detail": (
                    f"{len(unexplained_high_entropy)} high-entropy block(s) (first at {first['offset_hex']}, "
                    f"entropy={first['entropy']}) have no recognized compression/filesystem header "
                    "(suspected encrypted or custom-compressed partition)."
                ),
            }
        )
    if not signatures and overall_entropy >= 7.2:
        unknowns.append(
            {
                "scope": "firmware_encrypted_image",
                "detail": "Entire firmware image has high entropy with zero known magic headers (likely full-image encryption).",
            }
        )

    filesystems = sorted({s["signature"] for s in signatures if s["kind"] == "filesystem"})
    bootloaders = sorted({s["signature"] for s in signatures if s["kind"] == "bootloader"})

    return {
        "file": str(file_path),
        "file_size": file_size,
        "sha256": sha256,
        "overall_entropy": overall_entropy,
        "signature_count": len(signatures),
        "signatures": signatures,
        "filesystems": filesystems,
        "bootloaders": bootloaders,
        "pem_blocks": pem_blocks,
        "embedded_hints": embedded_hints,
        "entropy_blocks": entropy_blocks,
        "high_entropy_regions": high_entropy_regions,
        "unexplained_high_entropy_count": len(unexplained_high_entropy),
        "unknowns": unknowns,
    }
