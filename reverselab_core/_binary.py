"""Shared zero-dependency binary parsing primitives and format magic constants."""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from pathlib import Path

PYINSTALLER_COOKIE_MAGIC: bytes = b"MEI\x0c\x0b\x0a\x0b\x0e"
GO_BUILDINFO_MAGIC: bytes = b"\xff Go buildinf:"

MACHO_MAGICS: tuple[bytes, ...] = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbf",
)

FIRMWARE_HEAD_MAGICS: tuple[bytes, ...] = (
    b"\x27\x05\x19\x56",  # U-Boot uImage
    b"hsqs",              # SquashFS LE
    b"sqsh",              # SquashFS BE
    b"\xd0\x0d\xfe\xed",  # Flattened Device Tree
    b"ANDROID!",          # Android Boot Image
    b"-rom1fs-",          # RomFS
    b"UBI#",              # UBI EC header
)

RUST_QUICK_MARKERS: tuple[bytes, ...] = (
    b"RUST_BACKTRACE",
    b"core::panicking::",
    b"std::panicking::",
    b"rust_begin_unwind",
    b"rust_eh_personality",
    b"__rust_alloc",
    b"fatal runtime error:",
    b"/rustc/",
    b"\\rustc\\",
    b"/cargo/registry/src/",
    b"/.cargo/registry/src/",
    b"\\.cargo\\registry\\src\\",
    b"rustc ",
)

GO_QUICK_MARKERS: tuple[bytes, ...] = (
    b"\xff Go buildinf:",
    b"go.buildid",
    b"runtime.main",
)

WASM_MAGIC: bytes = b"\x00asm"

PCAP_MAGICS: tuple[bytes, ...] = (
    b"\xd4\xc3\xb2\xa1",  # PCAP LE (microseconds)
    b"\xa1\xb2\xc3\xd4",  # PCAP BE (microseconds)
    b"\x4d\x3c\xb2\xa1",  # PCAP LE (nanoseconds)
    b"\xa1\xb2\x3c\x4d",  # PCAP BE (nanoseconds)
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
)


def u16_le(data: bytes, offset: int) -> int:
    """Read an unsigned 16-bit little-endian integer."""
    return int(struct.unpack_from("<H", data, offset)[0])


def u32_le(data: bytes, offset: int) -> int:
    """Read an unsigned 32-bit little-endian integer."""
    return int(struct.unpack_from("<I", data, offset)[0])


def u64_le(data: bytes, offset: int) -> int:
    """Read an unsigned 64-bit little-endian integer."""
    return int(struct.unpack_from("<Q", data, offset)[0])


def u16_be(data: bytes, offset: int) -> int:
    """Read an unsigned 16-bit big-endian integer."""
    return int(struct.unpack_from(">H", data, offset)[0])


def u32_be(data: bytes, offset: int) -> int:
    """Read an unsigned 32-bit big-endian integer."""
    return int(struct.unpack_from(">I", data, offset)[0])


def shannon_entropy(blob: bytes, *, decimals: int = 4) -> float:
    """Compute Shannon entropy in bits/byte, rounded to `decimals` digits."""
    if not blob:
        return 0.0
    total = len(blob)
    counts = Counter(blob)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, decimals)


def read_cstr(
    data: bytes,
    offset: int,
    *,
    max_len: int = 256,
    end_limit: int | None = None,
    require_nul: bool = False,
    strip: bool = False,
) -> str:
    """Decode a bounded UTF-8 C string from `data[offset:]`."""
    limit = min(len(data), end_limit) if end_limit is not None else min(len(data), offset + max_len)
    if offset < 0 or offset >= limit:
        return ""
    end = data.find(b"\x00", offset, limit)
    if end < 0 and require_nul:
        return ""
    raw = data[offset : limit if end < 0 else end]
    text = raw.decode("utf-8", errors="replace")
    return text.strip() if strip else text


def sha256_bytes(data: bytes) -> str:
    """Return hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, *, chunk_size: int = 1024 * 1024) -> str:
    """Return hex SHA-256 digest of a file streamed in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def read_head_and_tail(
    path: Path,
    *,
    head_size: int = 4096,
    tail_size: int = 65536,
) -> tuple[bytes, bytes, int]:
    """Read `(head, tail, file_size)` safely; returns `(b'', b'', 0)` on OSError."""
    if not path.is_file():
        return b"", b"", 0
    try:
        with path.open("rb") as fh:
            head = fh.read(head_size)
            fh.seek(0, 2)
            size = fh.tell()
            tail_len = min(size, tail_size)
            fh.seek(max(0, size - tail_len))
            tail = fh.read(tail_len)
        return head, tail, size
    except OSError:
        return b"", b"", 0
