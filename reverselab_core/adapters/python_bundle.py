"""Zero-dependency safe Python bundle (.pyc / PyInstaller / Nuitka / Cython) analyzer.

Never executes untrusted bytecode and never invokes CPython's unsafe `marshal.loads()`
on untrusted inputs. Uses a bounded pure-Python marshal stream reader to extract
code-object metadata (`co_name`, `co_filename`, `co_names`, string constants) cleanly.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from typing import Any

from ._safe_marshal import _SafeMarshalReader as _SafeMarshalReader

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_PYZ_DECOMPRESSED_BYTES = 32 * 1024 * 1024
_PYINSTALLER_COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_PYZ_MAGIC = b"PYZ\x00"

# Known CPython .pyc magic numbers (uint16 little-endian) -> Python version
_PYC_MAGIC_VERSIONS: dict[int, str] = {
    3394: "3.7",
    3413: "3.8",
    3425: "3.9",
    3439: "3.10",
    3495: "3.11",
    3531: "3.12",
    3571: "3.13",
    3627: "3.14",
}

_TOC_TYPECODES: dict[str, str] = {
    "s": "entry_script",
    "m": "module",
    "M": "package",
    "z": "pyz_archive",
    "b": "binary",
    "x": "data",
    "o": "runtime_option",
    "d": "dependency",
    "n": "splash",
}



def _inspect_pyc_bytes(data: bytes) -> dict[str, Any]:
    if len(data) < 16 or data[2:4] != b"\r\n":
        return {"is_pyc": False}
    magic_num = struct.unpack_from("<H", data, 0)[0]
    py_ver = _PYC_MAGIC_VERSIONS.get(magic_num, f"unknown_magic_{magic_num}")
    bitfield = struct.unpack_from("<I", data, 4)[0]
    header_size = 16  # Python 3.7+ PEP 552 16-byte header
    is_hash_based = bool(bitfield & 0x1)

    reader = _SafeMarshalReader(data[header_size:])
    unknowns: list[dict[str, str]] = []
    try:
        reader.read_object()
    except ValueError as exc:
        unknowns.append({"scope": "pyc_marshal", "detail": f"Partial bytecode metadata read: {exc}"})

    all_names = sorted({n for co in reader.code_objects for n in co.get("names", [])})[:150]
    all_consts = sorted({s for co in reader.code_objects for s in co.get("const_strings", [])})[:150]
    return {
        "is_pyc": True,
        "magic_number": magic_num,
        "python_version": py_ver,
        "hash_based": is_hash_based,
        "code_objects": reader.code_objects,
        "names": all_names,
        "const_strings": all_consts,
        "truncated": reader.truncated,
        "unknowns": unknowns,
    }


def _parse_pyz_header(pyz_blob: bytes) -> dict[str, Any]:
    if len(pyz_blob) < 16 or not pyz_blob.startswith(_PYZ_MAGIC):
        return {"valid_pyz": False}
    py_magic = struct.unpack_from("<H", pyz_blob, 4)[0]
    toc_pos = struct.unpack_from("!I", pyz_blob, 8)[0]
    info: dict[str, Any] = {
        "valid_pyz": True,
        "pyc_magic": py_magic,
        "python_version": _PYC_MAGIC_VERSIONS.get(py_magic, f"unknown_magic_{py_magic}"),
        "toc_offset": toc_pos,
        "module_names": [],
        "module_count": 0,
    }
    if 16 <= toc_pos < len(pyz_blob):
        reader = _SafeMarshalReader(pyz_blob[toc_pos:])
        try:
            toc_obj = reader.read_object()
            names: list[str] = []
            if isinstance(toc_obj, dict):
                names = [k for k in toc_obj.keys() if isinstance(k, str)]
            elif isinstance(toc_obj, (list, tuple)):
                for item in toc_obj:
                    if isinstance(item, (list, tuple)) and item and isinstance(item[0], str):
                        names.append(item[0])
            info["module_count"] = len(names)
            info["module_names"] = sorted(names)[:120]
        except ValueError:
            pass
    return info


def _inspect_pyinstaller(data: bytes) -> dict[str, Any]:
    cookie_pos = data.rfind(_PYINSTALLER_COOKIE_MAGIC)
    if cookie_pos < 0:
        return {"is_pyinstaller": False}

    # PyInstaller cookie is either 24 bytes (v2.0) or 88 bytes (v2.1+ with 64-byte pylibname).
    # Signed v2.0 executables may carry >=64 trailing Authenticode bytes, so validate TOC bounds
    # for the 88-byte cookie before accepting it, and fall back to the 24-byte layout if needed.
    remaining = len(data) - cookie_pos

    def _validate_cookie(csize: int) -> tuple[int, int, int, int, str, int] | None:
        if remaining < csize:
            return None
        c_pkg_len, c_toc_off, c_toc_len, c_pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
        c_overlay_end = cookie_pos + csize
        c_overlay_start = c_overlay_end - c_pkg_len
        if c_pkg_len == 0 or c_toc_len < 18 or c_overlay_start < 0 or c_overlay_start + c_toc_off + c_toc_len > len(data):
            return None
        c_toc_pos = c_overlay_start + c_toc_off
        if c_toc_pos + 4 > len(data):
            return None
        first_entry_len = struct.unpack_from("!I", data, c_toc_pos)[0]
        if first_entry_len < 18 or first_entry_len > c_toc_len:
            return None
        c_pylibname = ""
        if csize == 88:
            c_pylibname = data[cookie_pos + 24 : cookie_pos + 88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if c_pylibname and not all(32 <= ord(ch) < 127 for ch in c_pylibname):
                return None
        return c_pkg_len, c_toc_off, c_toc_len, c_pyver, c_pylibname, c_overlay_start

    validated = _validate_cookie(88) or _validate_cookie(24)
    if validated is None:
        if remaining < 24:
            return {"is_pyinstaller": False}
        _pkg_len, _toc_off, _toc_len, pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
        pylibname = (
            data[cookie_pos + 24 : cookie_pos + 88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if remaining >= 88
            else ""
        )
        return {
            "is_pyinstaller": True,
            "python_version_code": pyver,
            "pylibname": pylibname,
            "toc_entries": [],
            "unknowns": [{"scope": "pyinstaller", "detail": "PyInstaller CArchive cookie found but TOC bounds are out of range"}],
        }

    pkg_len, toc_off, toc_len, pyver, pylibname, overlay_start = validated

    toc_pos = overlay_start + toc_off
    toc_end = toc_pos + toc_len
    entries: list[dict[str, Any]] = []
    entry_scripts: list[str] = []
    pyz_archives: list[dict[str, Any]] = []
    has_crypto_key = False
    unknowns: list[dict[str, str]] = []

    p = toc_pos
    while p + 18 <= toc_end and len(entries) < 2000:
        entry_len, dpos, dlen, ulen, cflag, tcode_b = struct.unpack_from("!IIIIBB", data, p)
        if entry_len < 18 or p + entry_len > toc_end:
            break
        raw_name = data[p + 18 : p + entry_len].split(b"\x00", 1)[0]
        name = raw_name.decode("utf-8", errors="replace")
        tcode = chr(tcode_b) if 32 <= tcode_b < 127 else f"0x{tcode_b:02x}"
        p += entry_len

        entry = {
            "name": name,
            "typecode": tcode,
            "kind": _TOC_TYPECODES.get(tcode, "other"),
            "compressed": bool(cflag),
            "compressed_size": dlen,
            "uncompressed_size": ulen,
        }
        entries.append(entry)
        if tcode == "s":
            entry_scripts.append(name)
        if "pyimod00_crypto_key" in name:
            has_crypto_key = True
        if tcode == "z":
            blob_start = overlay_start + dpos
            blob_end = blob_start + dlen
            if 0 <= blob_start < blob_end <= len(data) and dlen <= 32 * 1024 * 1024:
                blob = data[blob_start:blob_end]
                if cflag:
                    try:
                        decomp = zlib.decompressobj()
                        blob = decomp.decompress(blob, _MAX_PYZ_DECOMPRESSED_BYTES + 1)
                        if len(blob) > _MAX_PYZ_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                            unknowns.append(
                                {
                                    "scope": "pyz",
                                    "detail": (
                                        f"PYZ {name} exceeded {_MAX_PYZ_DECOMPRESSED_BYTES} byte "
                                        "decompressed cap (possible zlib bomb)"
                                    ),
                                }
                            )
                            blob = b""
                    except zlib.error:
                        unknowns.append({"scope": "pyz", "detail": f"Failed to zlib-decompress PYZ {name}"})
                        blob = b""
                if blob:
                    pyz_info = _parse_pyz_header(blob)
                    pyz_info["name"] = name
                    pyz_archives.append(pyz_info)

    if has_crypto_key:
        unknowns.append(
            {"scope": "pyinstaller_crypto", "detail": "PyInstaller PYZ bytecode encryption (`pyimod00_crypto_key`) detected"}
        )

    py_ver_str = f"{pyver // 100}.{pyver % 100}" if pyver >= 100 else (f"{pyver // 10}.{pyver % 10}" if pyver >= 20 else str(pyver))
    return {
        "is_pyinstaller": True,
        "python_version": py_ver_str,
        "python_version_code": pyver,
        "pylibname": pylibname,
        "overlay_offset": hex(overlay_start),
        "package_size": pkg_len,
        "toc_count": len(entries),
        "entry_scripts": entry_scripts,
        "has_crypto_key": has_crypto_key,
        "pyz_archives": pyz_archives,
        "toc_entries": entries[:200],
        "unknowns": unknowns,
    }


def inspect_python_bundle(path: str | Path) -> dict[str, Any]:
    """Inspect a Python bytecode file (.pyc) or packaged executable (PyInstaller / Nuitka / Cython)."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"target file not found: {target}")

    file_size = target.stat().st_size
    sha256_hash = hashlib.sha256()
    with target.open("rb") as fh:
        data = fh.read(min(file_size, _MAX_FILE_BYTES))
        sha256_hash.update(data)
        while chunk := fh.read(1024 * 1024):
            sha256_hash.update(chunk)

    unknowns: list[dict[str, str]] = []
    if file_size > _MAX_FILE_BYTES:
        unknowns.append({"scope": "file", "detail": f"File exceeded {_MAX_FILE_BYTES} bytes cap"})

    pyc = _inspect_pyc_bytes(data)
    is_confirmed_pyc = bool(
        pyc.get("is_pyc")
        and (pyc.get("magic_number") in _PYC_MAGIC_VERSIONS or bool(pyc.get("code_objects")))
    )
    pyinstaller: dict[str, Any] = {"is_pyinstaller": False} if is_confirmed_pyc else _inspect_pyinstaller(data)
    nuitka_hits = [m.decode("ascii") for m in (b"__compiled__", b"nuitka_version", b"NUITKA_ONEFILE") if m in data]
    cython_hits = [m.decode("ascii") for m in (b"__pyx_", b"Cython", b"PyInit_") if m in data]

    bundle_type = "unknown"
    if pyinstaller.get("is_pyinstaller"):
        bundle_type = "pyinstaller"
        unknowns.extend(pyinstaller.pop("unknowns", []))
    elif pyc.get("is_pyc"):
        bundle_type = "pyc"
        unknowns.extend(pyc.pop("unknowns", []))
    elif nuitka_hits:
        bundle_type = "nuitka"
        unknowns.append({"scope": "nuitka", "detail": "Nuitka native compiled Python binary; use IDA/Ghidra static analysis"})
    elif cython_hits:
        bundle_type = "cython"
        unknowns.append({"scope": "cython", "detail": "Cython compiled extension detected; inspect PyInit_* exports statically"})

    return {
        "is_python_bundle": bundle_type != "unknown",
        "bundle_type": bundle_type,
        "path": str(target),
        "name": target.name,
        "size": file_size,
        "sha256": sha256_hash.hexdigest(),
        "pyc": pyc if pyc.get("is_pyc") else None,
        "pyinstaller": pyinstaller if pyinstaller.get("is_pyinstaller") else None,
        "nuitka_markers": nuitka_hits,
        "cython_markers": cython_hits,
        "unknowns": unknowns,
    }
