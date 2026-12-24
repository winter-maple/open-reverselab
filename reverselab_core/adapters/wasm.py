"""Zero-dependency pure-Python WebAssembly (.wasm) binary static analyzer."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .._binary import WASM_MAGIC, shannon_entropy, u32_le

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_SECTIONS = 256
_MAX_TYPES = 200
_MAX_IMPORTS = 300
_MAX_EXPORTS = 300
_MAX_STRINGS = 200
_MIN_STRING_LEN = 6

_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}

_VALTYPES: dict[int, str] = {
    0x7F: "i32",
    0x7E: "i64",
    0x7D: "f32",
    0x7C: "f64",
    0x7B: "v128",
    0x70: "funcref",
    0x6F: "externref",
}

_EXTERNS: dict[int, str] = {
    0: "func",
    1: "table",
    2: "memory",
    3: "global",
}

_INTERESTING_EXPORT_RE = re.compile(
    r"(?:^|_)(?:main|_start|encrypt|decrypt|verify|check|sign|auth|flag|key|hash|aes|rc4|tea)(?:$|_|[A-Z0-9])"
    r"|encrypt|decrypt|verify|check|sign|auth|flag|key|hash|aes|rc4|tea",
    re.IGNORECASE,
)
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{" + str(_MIN_STRING_LEN).encode("ascii") + rb",256}")


def _read_uleb128(data: bytes, offset: int, limit: int) -> tuple[int, int]:
    """Decode a bounded unsigned LEB128 integer from `data[offset:limit]`."""
    result = 0
    shift = 0
    pos = offset
    while pos < limit:
        byte = data[pos]
        pos += 1
        if shift > 63 or (shift == 63 and byte > 1):
            raise ValueError("LEB128 integer overflow")
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("truncated LEB128 integer")


def _read_name(data: bytes, offset: int, limit: int) -> tuple[str, int]:
    """Decode a length-prefixed UTF-8 WebAssembly name."""
    length, pos = _read_uleb128(data, offset, limit)
    end = pos + length
    if end > limit:
        raise ValueError("truncated WASM name")
    return data[pos:end].decode("utf-8", errors="replace"), end


def _skip_limits(data: bytes, pos: int, limit: int) -> tuple[dict[str, Any], int]:
    if pos >= limit:
        raise ValueError("truncated WASM limits")
    flags = data[pos]
    pos += 1
    min_val, pos = _read_uleb128(data, pos, limit)
    has_max = bool(flags & 0x01)
    is_shared = bool(flags & 0x02)
    is_memory64 = bool(flags & 0x04)
    max_val: int | None = None
    if has_max:
        max_val, pos = _read_uleb128(data, pos, limit)
    return {
        "min_pages": min_val,
        "max_pages": max_val,
        "is_shared": is_shared,
        "is_memory64": is_memory64,
    }, pos


def _valtype_name(byte: int) -> str:
    return _VALTYPES.get(byte, f"0x{byte:02x}")


def _extract_strings(blob: bytes, out: list[str], seen: set[str]) -> None:
    if len(out) >= _MAX_STRINGS:
        return
    for match in _ASCII_STR_RE.finditer(blob):
        text = match.group(0).decode("ascii", errors="ignore").strip()
        if len(text) < _MIN_STRING_LEN or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= _MAX_STRINGS:
            break


def _empty_result(name: str, data: bytes) -> dict[str, Any]:
    return {
        "is_wasm": False,
        "name": name,
        "file_size": len(data),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest().upper(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest().upper(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "unknowns": [],
    }


def _parse_type_section(payload: bytes) -> tuple[int, list[str]]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    types: list[str] = []
    for _ in range(min(count, _MAX_TYPES)):
        if pos >= limit:
            break
        form = payload[pos]
        pos += 1
        if form != 0x60:
            types.append(f"form:0x{form:02x}")
            break
        pcount, pos = _read_uleb128(payload, pos, limit)
        if pos + pcount > limit:
            break
        params = [_valtype_name(b) for b in payload[pos : pos + pcount]]
        pos += pcount
        rcount, pos = _read_uleb128(payload, pos, limit)
        if pos + rcount > limit:
            break
        results = [_valtype_name(b) for b in payload[pos : pos + rcount]]
        pos += rcount
        types.append(f"({', '.join(params)}) -> ({', '.join(results)})")
    return count, types


def _parse_import_section(payload: bytes) -> tuple[int, list[dict[str, Any]]]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    imports: list[dict[str, Any]] = []
    for _ in range(count):
        if pos >= limit:
            break
        try:
            mod, pos = _read_name(payload, pos, limit)
            field, pos = _read_name(payload, pos, limit)
            if pos >= limit:
                break
            kind_id = payload[pos]
            pos += 1
            kind = _EXTERNS.get(kind_id, f"unknown_{kind_id}")
            detail: dict[str, Any] = {}
            if kind_id == 0:
                type_idx, pos = _read_uleb128(payload, pos, limit)
                detail = {"type_index": type_idx}
            elif kind_id == 1:
                if pos >= limit:
                    break
                reftype = _valtype_name(payload[pos])
                pos += 1
                limits, pos = _skip_limits(payload, pos, limit)
                detail = {"reftype": reftype, **limits}
            elif kind_id == 2:
                detail, pos = _skip_limits(payload, pos, limit)
            elif kind_id == 3:
                if pos + 2 > limit:
                    break
                valtype = _valtype_name(payload[pos])
                mutable = bool(payload[pos + 1])
                pos += 2
                detail = {"valtype": valtype, "mutable": mutable}
            else:
                break
        except ValueError:
            break
        if len(imports) < _MAX_IMPORTS:
            imports.append({"module": mod, "field": field, "kind": kind, "detail": detail})
    return count, imports


def _parse_memory_section(payload: bytes) -> list[dict[str, Any]]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    memories: list[dict[str, Any]] = []
    for _ in range(min(count, 16)):
        try:
            mem, pos = _skip_limits(payload, pos, limit)
        except ValueError:
            break
        memories.append(mem)
    return memories


def _parse_export_section(payload: bytes) -> tuple[int, list[dict[str, Any]]]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    exports: list[dict[str, Any]] = []
    for _ in range(count):
        if pos >= limit:
            break
        try:
            exp_name, pos = _read_name(payload, pos, limit)
            if pos >= limit:
                break
            kind_id = payload[pos]
            pos += 1
            index, pos = _read_uleb128(payload, pos, limit)
        except ValueError:
            break
        if len(exports) < _MAX_EXPORTS:
            exports.append({"name": exp_name, "kind": _EXTERNS.get(kind_id, f"unknown_{kind_id}"), "index": index})
    return count, exports


def _parse_code_section(payload: bytes) -> tuple[int, int]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    max_body = 0
    for _ in range(count):
        if pos >= limit:
            break
        try:
            body_size, pos = _read_uleb128(payload, pos, limit)
        except ValueError:
            break
        if body_size > max_body:
            max_body = body_size
        pos += body_size
        if pos > limit:
            break
    return count, max_body


def _parse_data_section(payload: bytes) -> tuple[int, int]:
    limit = len(payload)
    count, pos = _read_uleb128(payload, 0, limit)
    return count, max(0, limit - pos)


def inspect_wasm_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Parse a WebAssembly binary module with zero external dependencies."""
    file_size = len(data)
    if file_size < 8 or data[:4] != WASM_MAGIC:
        return _empty_result(name, data)

    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    sha256 = hashlib.sha256(data).hexdigest()
    version = u32_le(data, 4)

    sections: list[dict[str, Any]] = []
    custom_sections: list[str] = []
    high_entropy_sections: list[str] = []
    type_count = 0
    types: list[str] = []
    import_count = 0
    imports: list[dict[str, Any]] = []
    defined_function_count = 0
    memories: list[dict[str, Any]] = []
    export_count = 0
    exports: list[dict[str, Any]] = []
    start_function_index: int | None = None
    code_body_count = 0
    max_code_body_size = 0
    data_segment_count = 0
    data_bytes_total = 0
    has_debug_info = False
    strings: list[str] = []
    seen_strings: set[str] = set()
    truncated = False

    pos = 8
    while pos < file_size and len(sections) < _MAX_SECTIONS:
        sec_offset = pos
        sec_id = data[pos]
        pos += 1
        try:
            sec_size, payload_start = _read_uleb128(data, pos, file_size)
        except ValueError:
            truncated = True
            break
        payload_end = payload_start + sec_size
        if payload_end > file_size:
            truncated = True
            payload_end = file_size
        payload = data[payload_start:payload_end]
        kind = _SECTION_NAMES.get(sec_id, f"unknown_{sec_id}")
        entropy = shannon_entropy(payload, decimals=4)
        entry: dict[str, Any] = {
            "id": sec_id,
            "kind": kind,
            "offset": sec_offset,
            "size": len(payload),
            "entropy": entropy,
        }

        custom_name = ""
        if sec_id == 0:
            try:
                custom_name, body_pos = _read_name(payload, 0, len(payload))
            except ValueError:
                body_pos = 0
            entry["custom_name"] = custom_name
            if custom_name:
                custom_sections.append(custom_name)
                if custom_name == "name" or custom_name.startswith((".debug_", ".zdebug_")):
                    has_debug_info = True
            _extract_strings(payload[body_pos:], strings, seen_strings)
            label = f"custom:{custom_name}" if custom_name else "custom"
        else:
            label = kind
            try:
                if sec_id == 1:
                    type_count, types = _parse_type_section(payload)
                elif sec_id == 2:
                    import_count, imports = _parse_import_section(payload)
                elif sec_id == 3:
                    defined_function_count, _ = _read_uleb128(payload, 0, len(payload))
                elif sec_id == 5:
                    memories = _parse_memory_section(payload)
                elif sec_id == 7:
                    export_count, exports = _parse_export_section(payload)
                elif sec_id == 8:
                    start_function_index, _ = _read_uleb128(payload, 0, len(payload))
                elif sec_id == 10:
                    code_body_count, max_code_body_size = _parse_code_section(payload)
                elif sec_id == 11:
                    data_segment_count, data_bytes_total = _parse_data_section(payload)
                    _extract_strings(payload, strings, seen_strings)
            except ValueError:
                pass

        is_dwarf_debug = sec_id == 0 and custom_name.startswith((".debug_", ".zdebug_"))
        if entropy >= 7.0 and len(payload) >= 256 and not is_dwarf_debug:
            high_entropy_sections.append(label)

        sections.append(entry)
        pos = payload_end
        if truncated:
            break

    interesting_exports = [
        exp["name"]
        for exp in exports
        if _INTERESTING_EXPORT_RE.search(str(exp.get("name") or ""))
    ]

    import_modules = {str(imp.get("module") or "") for imp in imports}
    joined_strings = "\n".join(strings).lower()
    joined_custom = "\n".join(custom_sections).lower()
    runtime_hints: list[str] = []
    if import_modules & {"wasi_snapshot_preview1", "wasi_unstable"}:
        runtime_hints.append("wasi")
    if "emscripten" in joined_strings or ("env" in import_modules and any(
        str(imp.get("field") or "").startswith(("_emscripten", "emscripten_", "__syscall"))
        for imp in imports
    )):
        runtime_hints.append("emscripten")
    if "rustc" in joined_strings or "rustc" in joined_custom or "core::panicking" in joined_strings:
        runtime_hints.append("rust")
    if "go.buildid" in joined_strings or "runtime.main" in joined_strings or "tinygo" in joined_strings:
        runtime_hints.append("go")
    if "assemblyscript" in joined_strings or "~lib/rt/" in joined_strings:
        runtime_hints.append("assemblyscript")

    overall_entropy = shannon_entropy(data[: min(file_size, 1024 * 1024)], decimals=4)
    unknowns: list[dict[str, str]] = []
    if not has_debug_info:
        unknowns.append({
            "scope": "wasm_symbols",
            "detail": "No 'name' or DWARF '.debug_*' custom section found; internal function names are stripped.",
        })
    if high_entropy_sections:
        unknowns.append({
            "scope": "wasm_high_entropy",
            "detail": f"High-entropy section(s) detected: {', '.join(high_entropy_sections)}; inspect for embedded encrypted payloads.",
        })
    unknowns.append({
        "scope": "wasm_decompilation",
        "detail": "Instruction-level WAT disassembly requires WABT (wasm-objdump / wasm2wat) or Ghidra.",
    })

    return {
        "is_wasm": True,
        "name": name,
        "file_size": file_size,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "version": version,
        "overall_entropy": overall_entropy,
        "truncated": truncated,
        "section_count": len(sections),
        "sections": sections,
        "custom_sections": custom_sections,
        "has_debug_info": has_debug_info,
        "high_entropy_sections": high_entropy_sections,
        "type_count": type_count,
        "types": types,
        "import_count": import_count,
        "imports": imports,
        "defined_function_count": defined_function_count,
        "memories": memories,
        "export_count": export_count,
        "exports": exports,
        "interesting_exports": interesting_exports,
        "start_function_index": start_function_index,
        "code_body_count": code_body_count,
        "max_code_body_size": max_code_body_size,
        "data_segment_count": data_segment_count,
        "data_bytes_total": data_bytes_total,
        "runtime_hints": runtime_hints,
        "strings": strings,
        "unknowns": unknowns,
    }


def inspect_wasm(path: str | Path) -> dict[str, Any]:
    """Read and inspect a WebAssembly binary from disk with zero external dependencies."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"target file does not exist: {target}")
    with target.open("rb") as fh:
        data = fh.read(_MAX_FILE_BYTES)
    return inspect_wasm_bytes(data, name=target.name)
