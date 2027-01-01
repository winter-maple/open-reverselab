"""Shared zero-dependency binary parsing primitives and format magic constants."""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from pathlib import Path

_SHARED_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{1,15}://)([^/\s?#\"'<>`]+@)")
_SHARED_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|api_?key|sig|secret|password|passwd|auth)=)[^&\s#\"'<>`]+"
)
_SHARED_BEARER_RE = re.compile(r"(?i)(\bBearer[ \t]+)[A-Za-z0-9._~+/=-]{8,}")


def redact_url_and_token_secrets(text: str) -> str:
    """Redact URL authority userinfo, sensitive query-string secrets, and Bearer tokens."""
    if not text:
        return ""
    out = _SHARED_URL_CRED_RE.sub(r"\1[REDACTED]@", text)
    out = _SHARED_QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _SHARED_BEARER_RE.sub(r"\1[REDACTED]", out)
    return out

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
JAVA_CLASS_MAGIC: bytes = b"\xca\xfe\xba\xbe"
OLE2_MAGIC: bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
LNK_HEADER_PREFIX: bytes = (
    b"\x4c\x00\x00\x00"
    b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)
PDF_MAGIC: bytes = b"%PDF-"
MDMP_MAGIC: bytes = b"MDMP"
IL2CPP_METADATA_MAGIC: bytes = b"\xaf\x1b\xb1\xfa"  # 0xFAB11BAF little-endian
DART_SNAPSHOT_MAGIC: bytes = b"\xf5\xf5\xdc\xdc"
REGF_MAGIC: bytes = b"regf"
EVTX_MAGIC: bytes = b"ElfFile\x00"
PREFETCH_MAM_MAGIC: bytes = b"MAM\x04"
PREFETCH_SCCA_MAGIC: bytes = b"SCCA"


def is_il2cpp_metadata_magic(data: bytes) -> bool:
    """Return True if `data` starts with Unity IL2CPP `global-metadata.dat` magic (0xFAB11BAF)."""
    if len(data) < 32 or data[:4] != IL2CPP_METADATA_MAGIC:
        return False
    version = int.from_bytes(data[4:8], "little")
    return 16 <= version <= 40


def is_windows_dfir_magic(data: bytes) -> bool:
    """Return True if `data` starts with Windows Registry (`regf`), EVTX (`ElfFile`), or Prefetch (`MAM\\x04` / `SCCA`) magic."""
    if len(data) >= 8 and data[:8] == EVTX_MAGIC:
        return True
    if len(data) >= 32 and data[:4] == REGF_MAGIC:
        return True
    if len(data) >= 12 and data[:3] == b"MAM" and data[3] in (0x04, 0x84):
        return True
    if len(data) >= 84 and data[4:8] == PREFETCH_SCCA_MAGIC:
        ver = int.from_bytes(data[:4], "little")
        return ver in (17, 23, 26, 30, 31)
    return False


def is_minidump_magic(data: bytes) -> bool:
    """Return True if `data` starts with the Windows Minidump (`MDMP`) header magic."""
    return len(data) >= 32 and data[:4] == MDMP_MAGIC


def is_lnk_magic(data: bytes) -> bool:
    """Return True if `data` starts with the 20-byte MS-SHLLINK header + CLSID."""
    return len(data) >= 76 and data[:20] == LNK_HEADER_PREFIX


def is_java_class_magic(data: bytes) -> bool:
    """Return True if `data` starts with a Java `.class` magic/version header (disjoint from Mach-O Fat)."""
    if len(data) < 10 or data[:4] != JAVA_CLASS_MAGIC:
        return False
    major = int.from_bytes(data[6:8], "big")
    # JVMS: JDK 1.1 = major 45, modern JDKs up to ~100; Mach-O universal fat nfat_arch is 1..32.
    return 45 <= major <= 100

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
    cap = offset + max_len
    limit = min(len(data), cap, end_limit) if end_limit is not None else min(len(data), cap)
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


def probe_toolchain_markers(
    path: Path,
    *,
    head: bytes,
    tail: bytes,
    file_size: int,
    check_rust: bool = True,
    check_go: bool = True,
    check_pyinstaller: bool = True,
    max_scan_bytes: int = 64 * 1024 * 1024,
    chunk_size: int = 4 * 1024 * 1024,
) -> tuple[bool, bool, bool]:
    """Stream-scan a binary with bounded reads to detect Rust, Go, and PyInstaller markers.

    Checks `head` and `tail` first (zero extra I/O when satisfied or when the file fits
    inside `head + tail`), then streams the unread middle region in `chunk_size` chunks
    with a 256-byte sliding overlap up to `max_scan_bytes`.
    """
    rust_hits: set[bytes] = set()
    has_go = False
    has_pyi = False

    def _scan_buf(buf: bytes) -> None:
        nonlocal has_go, has_pyi
        if check_rust and len(rust_hits) < 2:
            for m in RUST_QUICK_MARKERS:
                if m not in rust_hits and m in buf:
                    rust_hits.add(m)
                    if len(rust_hits) >= 2:
                        break
        if check_go and not has_go:
            for m in GO_QUICK_MARKERS:
                if m in buf:
                    has_go = True
                    break
        if check_pyinstaller and not has_pyi and PYINSTALLER_COOKIE_MAGIC in buf:
            has_pyi = True

    def _done() -> bool:
        rust_done = (not check_rust) or len(rust_hits) >= 2
        go_done = (not check_go) or has_go
        pyi_done = (not check_pyinstaller) or has_pyi
        return rust_done and go_done and pyi_done

    if head:
        _scan_buf(head)
    if tail and not _done():
        _scan_buf(tail)

    middle_start = len(head)
    middle_end = min(file_size - len(tail), max_scan_bytes)
    if not _done() and head and tail and middle_end <= middle_start and file_size > max(len(head), len(tail)):
        overlap_bytes = max(0, len(head) + len(tail) - file_size)
        _scan_buf(head[-256:] + tail[overlap_bytes : overlap_bytes + 256])
    if not _done() and middle_end > middle_start and path.is_file():
        overlap = 256
        prev_tail = head[-overlap:] if head else b""
        contiguous_tail = middle_end == file_size - len(tail) and bool(tail)
        try:
            with path.open("rb") as fh:
                fh.seek(middle_start)
                pos = middle_start
                while pos < middle_end and not _done():
                    to_read = min(chunk_size, middle_end - pos)
                    chunk = fh.read(to_read)
                    if not chunk:
                        break
                    pos += len(chunk)
                    buf = prev_tail + chunk
                    if contiguous_tail and pos >= middle_end:
                        buf += tail[:overlap]
                    _scan_buf(buf)
                    prev_tail = chunk[-overlap:]
        except OSError:
            pass

    return (
        check_rust and len(rust_hits) >= 2,
        check_go and has_go,
        check_pyinstaller and has_pyi,
    )
