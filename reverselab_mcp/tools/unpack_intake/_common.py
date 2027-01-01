"""Shared helpers and dynamic package-level directory accessors for unpack_intake."""

from __future__ import annotations

import json
import math
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from ...artifact_edges import FRIDA_CRYPTO_ACCEPTED_FORMATS
from ...config import EXPORTS_ROOT, SAMPLES_DIR, SCRIPTS_DIR
from ...errors import ToolError
from ...paths import resolve_file, validate_export_schema

UNPACK_EXPORTS_DIR = EXPORTS_ROOT / "unpack"
UNPACKED_SAMPLES_DIR = SAMPLES_DIR / "unpacked"
MAX_UNPACK_SOURCE_BYTES = 128 * 1024 * 1024  # 128 MiB cap for binary dump/payload reads
MAX_UNPACK_JSON_BYTES = 32 * 1024 * 1024  # 32 MiB cap for Frida/unpack JSON reads


def _pkg() -> Any:
    return sys.modules.get(__package__ or "")


def _exports_root() -> Path:
    pkg = _pkg()
    return getattr(pkg, "EXPORTS_ROOT", EXPORTS_ROOT) if pkg is not None else EXPORTS_ROOT


def _unpack_exports_dir() -> Path:
    pkg = _pkg()
    return getattr(pkg, "UNPACK_EXPORTS_DIR", UNPACK_EXPORTS_DIR) if pkg is not None else UNPACK_EXPORTS_DIR


def _unpacked_samples_dir() -> Path:
    pkg = _pkg()
    return getattr(pkg, "UNPACKED_SAMPLES_DIR", UNPACKED_SAMPLES_DIR) if pkg is not None else UNPACKED_SAMPLES_DIR


def _scripts_dir() -> Path:
    pkg = _pkg()
    return getattr(pkg, "SCRIPTS_DIR", SCRIPTS_DIR) if pkg is not None else SCRIPTS_DIR


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")


def _read_source(path: str, *, max_bytes: int | None = None) -> tuple[Path, bytes]:
    source = resolve_file(path)
    limit = MAX_UNPACK_SOURCE_BYTES if max_bytes is None else max_bytes
    size = source.stat().st_size
    if size > limit:
        raise ToolError(
            f"file too large for unpack source read ({size} bytes > max {limit} bytes): {source}"
        )
    return source, source.read_bytes()


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    value = 0.0
    for count in counts:
        if count:
            p = count / total
            value -= p * math.log2(p)
    return round(value, 4)


def _load_json(path: str, *, max_bytes: int | None = None) -> tuple[Path, dict[str, Any]]:
    source = resolve_file(path)
    limit = MAX_UNPACK_JSON_BYTES if max_bytes is None else max_bytes
    size = source.stat().st_size
    if size > limit:
        raise ToolError(
            f"file too large for unpack JSON read ({size} bytes > max {limit} bytes): {source}"
        )
    text = source.read_text(encoding="utf-8-sig", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as orig_exc:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) >= 2 or (source.suffix.lower() in {".jsonl", ".ndjson"} and lines):
            rows: list[dict[str, Any]] = []
            for idx, line in enumerate(lines, start=1):
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as line_exc:
                    raise ValueError(
                        f"JSONL line {idx} is not valid JSON ({line_exc.msg}): {source}"
                    ) from line_exc
                if not isinstance(row, dict):
                    raise ValueError(f"JSONL line {idx} is not a JSON object: {source}") from orig_exc
                rows.append(row)
            messages = [row if isinstance(row.get("payload"), dict) else {"payload": row} for row in rows]
            return source, {"messages": messages, "source_format": "jsonl"}
        raise orig_exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON root is not an object: {source}")
    validate_export_schema(data, FRIDA_CRYPTO_ACCEPTED_FORMATS, "Frida crypto result", source)
    return source, data


def _extract_frida_run_messages(container: Any) -> list[dict[str, Any]]:
    if not isinstance(container, dict):
        return []
    frida_run = container.get("frida_run")
    if not isinstance(frida_run, dict):
        return []
    if isinstance(frida_run.get("messages"), list):
        return [m for m in frida_run["messages"] if isinstance(m, dict)]
    nested = frida_run.get("result")
    if isinstance(nested, dict) and isinstance(nested.get("messages"), list):
        return [m for m in nested["messages"] if isinstance(m, dict)]
    return []


def _messages_from_result(data: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(data.get("messages"), list):
        return [m for m in data["messages"] if isinstance(m, dict)]
    result = data.get("result")
    if isinstance(result, dict) and isinstance(result.get("messages"), list):
        return [m for m in result["messages"] if isinstance(m, dict)]
    top_run_msgs = _extract_frida_run_messages(data)
    if top_run_msgs:
        return top_run_msgs
    summary_run_msgs = _extract_frida_run_messages(data.get("summary"))
    if summary_run_msgs:
        return summary_run_msgs
    return []


def _dedupe(items: list[dict[str, Any]], keys: list[str]) -> list[dict[str, Any]]:
    seen: set[tuple[str, ...]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = tuple(str(item.get(k, "")) for k in keys)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _clean_comment(text: Any) -> str:
    return str(text or "").replace("\r", " ").replace("\n", " ").strip()
