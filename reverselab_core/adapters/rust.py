"""Zero-dependency pure-Python Rust binary crate, toolchain & panic metadata inspector.

Works across PE, ELF, and Mach-O Rust binaries without external decompilers:
  - Recovers `rustc` version and commit hash strings
  - Extracts third-party crate dependencies and versions from Cargo registry / git paths
  - Identifies async runtimes and cryptography crates
  - Samples recovered `.rs` panic source paths and flags stripped / `panic=abort` gaps
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

_MAX_FILE_BYTES = 128 * 1024 * 1024

_RUSTC_VER_RE = re.compile(rb"rustc\s+([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?)(?:\s+\(([0-9a-f]{7,40}))?")
_RUSTC_PATH_RE = re.compile(rb"[/\\]rustc[/\\]([0-9a-f]{40})[/\\]library[/\\]([A-Za-z0-9_-]+)")
_CARGO_REGISTRY_RE = re.compile(
    rb"(?:[/\\][^/\\\x00\r\n]{0,64}[Cc]argo[^/\\\x00\r\n]{0,64}[/\\]registry[/\\]src[/\\][^/\\\x00\r\n]+[/\\]"
    rb"|[/\\]registry[/\\]src[/\\](?:index\.crates\.io|github\.com)-[0-9a-f]{8,24}[/\\])"
    rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63})-([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.+]+)?)"
    rb"[/\\]"
)
_CARGO_GIT_RE = re.compile(
    rb"(?:[/\\][^/\\\x00\r\n]{0,64}[Cc]argo[^/\\\x00\r\n]{0,64}[/\\]git[/\\]checkouts[/\\]"
    rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63})-[0-9a-f]{8,16}[/\\]"
    rb"|[/\\]git[/\\]checkouts[/\\]([A-Za-z0-9_][A-Za-z0-9_-]{0,63})-[0-9a-f]{16}[/\\])"
)
_LOCAL_RS_PATH_RE = re.compile(rb"\b(?:src|crates[/\\][A-Za-z0-9_-]+[/\\]src)[/\\][A-Za-z0-9_./\\-]{1,120}\.rs\b")
_NON_LOCAL_RS_PREFIX_MARKERS: tuple[str, ...] = (
    "/registry/src/",
    "/git/checkouts/",
    "/rustc/",
    "/library/core/",
    "/library/std/",
    "/library/alloc/",
    "/library/panic_",
    "/.cargo/",
    "/cargo-home/",
    "index.crates.io-",
)


def _is_non_local_rs_match(data: bytes, match: re.Match[bytes], normalized: str) -> bool:
    lower_norm = normalized.lower()
    if "index.crates.io-" in lower_norm or "/registry/src/" in lower_norm:
        return True
    ctx_start = max(0, match.start() - 192)
    preceding = data[ctx_start : match.start()]
    # Trim preceding context to the current string boundary (NUL / control byte / whitespace / quote)
    for idx in range(len(preceding) - 1, -1, -1):
        b = preceding[idx]
        if b < 0x20 or b in (0x22, 0x27, 0x7F):
            preceding = preceding[idx + 1 :]
            break
    full_prefix = (preceding.decode("utf-8", errors="replace") + normalized).replace("\\", "/").lower()
    return any(marker in full_prefix for marker in _NON_LOCAL_RS_PREFIX_MARKERS)

_RUST_CORE_MARKERS: tuple[bytes, ...] = (
    b"RUST_BACKTRACE",
    b"core::panicking::",
    b"std::panicking::",
    b"rust_begin_unwind",
    b"rust_eh_personality",
    b"__rust_alloc",
    b"fatal runtime error:",
    b"called `Option::unwrap()` on a `None` value",
    b"called `Result::unwrap()` on an `Err` value",
)

_ASYNC_RUNTIMES = frozenset({"tokio", "async-std", "smol", "actix-rt", "actix-web", "hyper", "reqwest", "tonic"})
_CRYPTO_CRATES = frozenset(
    {
        "ring",
        "rustls",
        "aes",
        "aes-gcm",
        "chacha20poly1305",
        "chacha20",
        "sha2",
        "sha3",
        "hmac",
        "ed25519-dalek",
        "x25519-dalek",
        "rsa",
        "argon2",
        "pbkdf2",
        "openssl",
        "secp256k1",
    }
)


def _detect_container(head: bytes) -> str:
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head[:4] == b"\xca\xfe\xba\xbe":
        # Distinguish Java .class (version >= 45) from Mach-O Fat (small nfat_arch)
        if len(head) >= 8 and struct.unpack_from(">I", head, 4)[0] >= 45:
            return "unknown"
        return "macho"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbf",
        b"\xbe\xba\xfe\xca",
        b"\xbf\xba\xfe\xca",
    ):
        return "macho"
    return "unknown"


def inspect_rust_binary(path: str | Path) -> dict[str, Any]:
    """Statically recover Rust toolchain version, crate dependencies, and panic sites."""
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"Rust target file does not exist: {file_path}")
    file_size = file_path.stat().st_size
    if file_size > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte static inspection cap: {file_size}")

    data = file_path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    container = _detect_container(data[:16])

    markers_hit = [m.decode("ascii") for m in _RUST_CORE_MARKERS if m in data]

    rustc_version = ""
    rustc_commit = ""
    ver_match = _RUSTC_VER_RE.search(data)
    if ver_match:
        rustc_version = ver_match.group(1).decode("ascii", errors="replace")
        if ver_match.group(2):
            rustc_commit = ver_match.group(2).decode("ascii", errors="replace")

    stdlib_libs: set[str] = set()
    for m in _RUSTC_PATH_RE.finditer(data):
        if not rustc_commit:
            rustc_commit = m.group(1).decode("ascii", errors="replace")[:12]
        stdlib_libs.add(m.group(2).decode("ascii", errors="replace"))
        if len(stdlib_libs) >= 32:
            break

    crates_map: dict[tuple[str, str], str] = {}
    for m in _CARGO_REGISTRY_RE.finditer(data):
        cname = m.group(1).decode("utf-8", errors="replace")
        cver = m.group(2).decode("utf-8", errors="replace")
        crates_map[(cname, cver)] = "cargo_registry"
        if len(crates_map) >= 300:
            break
    for m in _CARGO_GIT_RE.finditer(data):
        raw_name = m.group(1) or m.group(2)
        if not raw_name:
            continue
        cname = raw_name.decode("utf-8", errors="replace")
        crates_map.setdefault((cname, "git"), "cargo_git")
        if len(crates_map) >= 320:
            break

    crates = [
        {"name": name, "version": version, "source": src}
        for (name, version), src in sorted(crates_map.items())
    ]
    crate_names = {c["name"] for c in crates}

    local_sources_set: set[str] = set()
    for m in _LOCAL_RS_PATH_RE.finditer(data):
        norm = m.group(0).decode("utf-8", errors="replace").replace("\\", "/")
        if not _is_non_local_rs_match(data, m, norm):
            local_sources_set.add(norm)
    local_sources = sorted(local_sources_set)[:100]

    async_crates = sorted(c for c in crate_names if c in _ASYNC_RUNTIMES)
    crypto_crates = sorted(c for c in crate_names if c in _CRYPTO_CRATES)

    evidence_signals = (
        len(markers_hit)
        + (2 if rustc_version else 0)
        + (2 if rustc_commit else 0)
        + (2 if crates else 0)
        + (1 if local_sources else 0)
    )
    is_rust = evidence_signals >= 2
    confidence = "high" if evidence_signals >= 4 else ("medium" if is_rust else "low")

    has_unwind = (
        "rust_begin_unwind" in markers_hit
        or "rust_eh_personality" in markers_hit
        or "panic_unwind" in stdlib_libs
    )
    if not is_rust:
        strip_posture = "not_rust"
    elif has_unwind and (crates or local_sources):
        strip_posture = "panic_and_crate_paths_present"
    elif crates or local_sources:
        strip_posture = "paths_only_likely_panic_abort"
    else:
        strip_posture = "heavily_stripped_or_remapped"

    unknowns: list[dict[str, str]] = []
    if is_rust and not crates:
        unknowns.append(
            {
                "scope": "rust_crate_recovery",
                "detail": "Rust runtime markers found, but no Cargo registry crate paths remain (likely --remap-path-prefix or panic=abort + strip).",
            }
        )
    if is_rust and not rustc_version:
        unknowns.append(
            {
                "scope": "rust_toolchain_version",
                "detail": "Exact rustc version string not embedded; correlate stdlib ABI / commit hash if needed.",
            }
        )

    return {
        "file": str(file_path),
        "file_size": file_size,
        "sha256": sha256,
        "container": container,
        "is_rust": is_rust,
        "confidence": confidence,
        "rustc_version": rustc_version,
        "rustc_commit": rustc_commit,
        "strip_posture": strip_posture,
        "markers": markers_hit,
        "stdlib_components": sorted(stdlib_libs),
        "crate_count": len(crates),
        "crates": crates,
        "async_crates": async_crates,
        "crypto_crates": crypto_crates,
        "local_sources": local_sources,
        "unknowns": unknowns,
    }
