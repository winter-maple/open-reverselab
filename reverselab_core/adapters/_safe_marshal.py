"""Bounded non-executing subset reader for CPython marshal v4 streams."""

from __future__ import annotations

import struct
from typing import Any

_MARSHAL_NULL = object()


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

        if code == "0":
            return _MARSHAL_NULL
        if code == "N":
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
        if code == "y":
            real, imag = struct.unpack("<dd", self._read(16))
            return self._remember(flag_ref, complex(real, imag))
        if code == "x":
            r_len = self._u8()
            real_s = self._read(r_len).decode("ascii", errors="replace")
            i_len = self._u8()
            imag_s = self._read(i_len).decode("ascii", errors="replace")
            return self._remember(flag_ref, f"({real_s}+{imag_s}j)")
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
            while True:
                k = self.read_object(depth + 1)
                if k is _MARSHAL_NULL:
                    break
                if len(mapping) >= 1024:
                    self.truncated = True
                    raise ValueError("marshal dict too large")
                v = self.read_object(depth + 1)
                try:
                    mapping[k] = v
                except TypeError as exc:
                    raise ValueError("unhashable marshal dict key") from exc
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
            if (co_names is not None and not isinstance(co_names, (tuple, list))) or (
                co_consts is not None and not isinstance(co_consts, (tuple, list))
            ):
                raise ValueError("invalid code object sequence field")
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
            if (co_names is not None and not isinstance(co_names, (tuple, list))) or (
                co_consts is not None and not isinstance(co_consts, (tuple, list))
            ):
                raise ValueError("invalid code object sequence field")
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
