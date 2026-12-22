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

_MAX_FILE_BYTES = 64 * 1024 * 1024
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


class _SafeMarshalReader:
    """Bounded non-executing subset reader for CPython marshal v4 streams."""

    def __init__(self, data: bytes, *, max_depth: int = 16, max_objects: int = 8000) -> None:
        self.data = data
        self.pos = 0
        self.max_depth = max_depth
        self.max_objects = max_objects
        self.objects_read = 0
        self.refs: list[Any] = []
        self.code_objects: list[dict[str, Any]] = []
        self.strings: list[str] = []
        self.truncated = False

    def _read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("marshal EOF")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def _u8(self) -> int:
        return self._read(1)[0]

    def _u32(self) -> int:
        return struct.unpack("<I", self._read(4))[0]

    def _i32(self) -> int:
        return struct.unpack("<i", self._read(4))[0]

    def _i64(self) -> int:
        return struct.unpack("<q", self._read(8))[0]

    def _remember(self, flag: bool, obj: Any) -> Any:
        if flag:
            self.refs.append(obj)
        return obj

    def _reserve_ref(self, flag: bool) -> int | None:
        if not flag:
            return None
        idx = len(self.refs)
        self.refs.append(None)
        return idx

    def _finish_ref(self, idx: int | None, obj: Any) -> Any:
        if idx is not None and idx < len(self.refs):
            self.refs[idx] = obj
        return obj

    def read_object(self, depth: int = 0) -> Any:
        if depth > self.max_depth or self.objects_read >= self.max_objects:
            self.truncated = True
            raise ValueError("marshal safety limit reached")
        self.objects_read += 1

        raw_code = self._u8()
        flag_ref = bool(raw_code & 0x80)
        code = chr(raw_code & 0x7F)

        if code in ("0", "N"):
            return None
        if code == "F":
            return False
        if code == "T":
            return True
        if code in ("S", "."):
            return f"<{code}>"
        if code == "i":
            return self._remember(flag_ref, self._i32())
        if code == "I":
            return self._remember(flag_ref, self._i64())
        if code == "g":
            return self._remember(flag_ref, struct.unpack("<d", self._read(8))[0])
        if code == "f":
            ln = self._u8()
            return self._remember(flag_ref, self._read(ln).decode("ascii", errors="replace"))
        if code == "l":
            n = self._i32()
            count = abs(n)
            if count > 256:
                raise ValueError("marshal long too large")
            _ = self._read(count * 2)
            return self._remember(flag_ref, "<bigint>")
        if code == "s":
            ln = self._u32()
            if ln > 2 * 1024 * 1024:
                raise ValueError("marshal bytes too large")
            return self._remember(flag_ref, self._read(ln))
        if code in ("t", "u"):
            ln = self._u32()
            if ln > 2 * 1024 * 1024:
                raise ValueError("marshal string too large")
            text = self._read(ln).decode("utf-8", errors="replace")
            if len(self.strings) < 500:
                self.strings.append(text)
            return self._remember(flag_ref, text)
        if code in ("a", "A"):
            ln = self._u32()
            if ln > 2 * 1024 * 1024:
                raise ValueError("marshal ascii too large")
            text = self._read(ln).decode("latin-1", errors="replace")
            if len(self.strings) < 500:
                self.strings.append(text)
            return self._remember(flag_ref, text)
        if code in ("z", "Z"):
            ln = self._u8()
            text = self._read(ln).decode("latin-1", errors="replace")
            if len(self.strings) < 500:
                self.strings.append(text)
            return self._remember(flag_ref, text)
        if code == "r":
            idx = self._u32()
            return self.refs[idx] if 0 <= idx < len(self.refs) else None
        if code == ")":
            ln = self._u8()
            slot = self._reserve_ref(flag_ref)
            items = tuple(self.read_object(depth + 1) for _ in range(ln))
            return self._finish_ref(slot, items)
        if code in ("(", "[", "<", ">"):
            ln = self._u32()
            if ln > 4096:
                self.truncated = True
                raise ValueError("marshal container too large")
            slot = self._reserve_ref(flag_ref)
            items = [self.read_object(depth + 1) for _ in range(ln)]
            out: Any = tuple(items) if code == "(" else items
            return self._finish_ref(slot, out)
        if code == "{":
            slot = self._reserve_ref(flag_ref)
            mapping: dict[Any, Any] = {}
            while len(mapping) < 1024:
                k = self.read_object(depth + 1)
                if k is None:
                    break
                v = self.read_object(depth + 1)
                mapping[k] = v
            return self._finish_ref(slot, mapping)
        if code == ":":
            slot = self._reserve_ref(flag_ref)
            start = self.read_object(depth + 1)
            stop = self.read_object(depth + 1)
            step = self.read_object(depth + 1)
            return self._finish_ref(slot, (start, stop, step))
        if code == "c":
            slot = self._reserve_ref(flag_ref)
            # CPython 3.11+ code object layout: 5 x u32 (argcount, posonlyargcount, kwonlyargcount,
            # stacksize, flags), code, consts, names, localsplusnames, localspluskinds,
            # filename, name, qualname, firstlineno (u32), linetable, exceptiontable.
            # CPython 3.8-3.10 layout: 6 x u32 (includes nlocals), ..., lnotab.
            # CPython 3.7 layout: 5 x u32 (no posonlyargcount), ..., lnotab.
            saved = self.pos
            parsed_code = self._try_read_code_311(depth)
            if parsed_code is None:
                self.pos = saved
                parsed_code = self._try_read_code_legacy(depth, header_words=6)
            if parsed_code is None:
                self.pos = saved
                parsed_code = self._try_read_code_legacy(depth, header_words=5)
            if parsed_code is None:
                raise ValueError("unsupported marshal code object layout")
            if len(self.code_objects) < 200:
                self.code_objects.append(parsed_code)
            return self._finish_ref(slot, parsed_code)

        raise ValueError(f"unsupported marshal type tag: {code!r}")

    def _try_read_code_311(self, depth: int) -> dict[str, Any] | None:
        snap_refs = len(self.refs)
        snap_codes = len(self.code_objects)
        snap_strings = len(self.strings)
        try:
            _ = self._read(20)  # 5 x uint32 (3.11+ removed nlocals from marshal)
            co_code = self.read_object(depth + 1)
            co_consts = self.read_object(depth + 1)
            co_names = self.read_object(depth + 1)
            _localsplusnames = self.read_object(depth + 1)
            _localspluskinds = self.read_object(depth + 1)
            co_filename = self.read_object(depth + 1)
            co_name = self.read_object(depth + 1)
            co_qualname = self.read_object(depth + 1)
            firstlineno = self._u32()
            _linetable = self.read_object(depth + 1)
            _exceptiontable = self.read_object(depth + 1)
            if not isinstance(co_code, bytes) or not isinstance(co_name, str) or not isinstance(co_filename, str):
                raise ValueError("mismatch 3.11+ code layout")
            return {
                "name": co_name,
                "qualname": co_qualname if isinstance(co_qualname, str) else co_name,
                "filename": co_filename,
                "firstlineno": firstlineno,
                "bytecode_len": len(co_code),
                "names": [x for x in (co_names or ()) if isinstance(x, str)][:80],
                "const_strings": [x for x in (co_consts or ()) if isinstance(x, str) and x][:80],
            }
        except ValueError:
            del self.refs[snap_refs:]
            del self.code_objects[snap_codes:]
            del self.strings[snap_strings:]
            return None

    def _try_read_code_legacy(self, depth: int, *, header_words: int) -> dict[str, Any] | None:
        snap_refs = len(self.refs)
        snap_codes = len(self.code_objects)
        snap_strings = len(self.strings)
        try:
            _ = self._read(header_words * 4)
            co_code = self.read_object(depth + 1)
            co_consts = self.read_object(depth + 1)
            co_names = self.read_object(depth + 1)
            _varnames = self.read_object(depth + 1)
            _freevars = self.read_object(depth + 1)
            _cellvars = self.read_object(depth + 1)
            co_filename = self.read_object(depth + 1)
            co_name = self.read_object(depth + 1)
            firstlineno = self._u32()
            _lnotab = self.read_object(depth + 1)
            if not isinstance(co_code, bytes) or not isinstance(co_name, str) or not isinstance(co_filename, str):
                raise ValueError("mismatch legacy code layout")
            return {
                "name": co_name,
                "qualname": co_name,
                "filename": co_filename,
                "firstlineno": firstlineno,
                "bytecode_len": len(co_code),
                "names": [x for x in (co_names or ()) if isinstance(x, str)][:80],
                "const_strings": [x for x in (co_consts or ()) if isinstance(x, str) and x][:80],
            }
        except ValueError:
            del self.refs[snap_refs:]
            del self.code_objects[snap_codes:]
            del self.strings[snap_strings:]
            return None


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

    # PyInstaller cookie is either 24 bytes (v2.0) or 88 bytes (v2.1+ with 64-byte pylibname)
    remaining = len(data) - cookie_pos
    pylibname = ""
    if remaining >= 88:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
        pylibname = data[cookie_pos + 24 : cookie_pos + 88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        cookie_size = 88
    elif remaining >= 24:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
        cookie_size = 24
    else:
        return {"is_pyinstaller": False}

    overlay_end = cookie_pos + cookie_size
    overlay_start = overlay_end - pkg_len
    if overlay_start < 0 or overlay_start + toc_off + toc_len > len(data):
        return {
            "is_pyinstaller": True,
            "python_version_code": pyver,
            "pylibname": pylibname,
            "toc_entries": [],
            "unknowns": [{"scope": "pyinstaller", "detail": "PyInstaller CArchive cookie found but TOC bounds are out of range"}],
        }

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
                        blob = zlib.decompress(blob)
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
    pyinstaller = _inspect_pyinstaller(data)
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
