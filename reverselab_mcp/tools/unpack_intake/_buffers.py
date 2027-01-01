"""Frida sidecar/inline buffer extraction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import is_reparse_point

from ...errors import ToolError
from ...paths import ensure_child_path, ensure_under, is_root_itself
from ...registry import _tool
from ...profiles import SHARED_BINARY_ANALYSIS
from ...utils import slug
from .. import triage
from ._carve import carve_payloads_from_dump
from ._common import (
    MAX_UNPACK_SOURCE_BYTES,
    _entropy,
    _exports_root,
    _load_json,
    _messages_from_result,
    _stamp,
    _unpack_exports_dir,
)


def _sidecar_dirs(source: Path, data: dict[str, Any] | None = None) -> list[Path]:
    dirs = [source.parent.resolve()]
    if isinstance(data, dict):
        exports_root = _exports_root()
        containers: list[Any] = [data, data.get("summary")]
        for container in containers:
            if not isinstance(container, dict):
                continue
            frida_run = container.get("frida_run")
            raw_out = str(frida_run.get("output_path", "")).strip() if isinstance(frida_run, dict) else ""
            if not raw_out:
                continue
            try:
                run_file = ensure_under(Path(raw_out), [exports_root], "frida output path")
                if is_root_itself(run_file, [exports_root]):
                    continue
                run_dir = ensure_under(run_file.parent.resolve(), [exports_root], "frida sidecar dir")
                if run_dir not in dirs:
                    dirs.append(run_dir)
            except Exception:
                pass
    return dirs


def _buffer_bytes(message: dict[str, Any], source: Path, data: dict[str, Any] | None = None) -> bytes | None:
    """取一条 frida 消息的完整二进制内容。

    `data_file` 是相对结果 JSON 的侧文件（android_frida_run_script 落盘），
    `data_hex` 是内联 hex（旧格式，或新格式里 <=4KiB 的预览）。侧文件优先：
    预览是截断过的，用它 carve 会得到半截 payload。
    """
    data_file = str(message.get("data_file", "")).strip()
    if data_file:
        for base_dir in _sidecar_dirs(source, data):
            try:
                candidate = ensure_child_path(base_dir, data_file, label="sidecar buffer")
            except ToolError:
                continue
            raw_candidate = base_dir / data_file
            if is_reparse_point(raw_candidate):
                continue
            if candidate.is_file() and candidate.parent == base_dir:
                try:
                    size = candidate.stat().st_size
                except OSError as exc:
                    raise ToolError(f"failed to stat sidecar buffer {candidate.name}: {exc}") from exc
                if size > MAX_UNPACK_SOURCE_BYTES:
                    raise ToolError(
                        f"sidecar buffer exceeds max supported size ({size} > {MAX_UNPACK_SOURCE_BYTES} bytes): {candidate.name}"
                    )
                return candidate.read_bytes()
    data_hex = str(message.get("data_hex", "")).strip()
    if data_hex:
        try:
            return bytes.fromhex(data_hex)
        except ValueError:
            return None
    return None


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'idempotent': False},
    profiles=SHARED_BINARY_ANALYSIS,
)
def extract_frida_buffers(
    result_json_path: str,
    output_subdir: str = "",
    carve: bool = True,
    import_to_samples: bool = True,
    max_buffers: int = 50,
) -> dict[str, Any]:
    """从 Frida JSON 的 data_hex 消息中落盘二进制 buffer，并可自动 carve PE/DEX payload。"""
    if isinstance(max_buffers, bool):
        raise ToolError("max_buffers must be an integer")
    source, data = _load_json(result_json_path)
    messages = _messages_from_result(data)
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpack_exports_dir(), "frida-buffers", safe_subdir, label="frida buffer dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    buffers: list[dict[str, Any]] = []
    for index, message in enumerate(messages):
        if len(buffers) >= max(0, max_buffers):
            break
        blob = _buffer_bytes(message, source, data)
        if blob is None:
            continue
        payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
        role = slug(str(payload.get("buffer_role", "buffer"))) if isinstance(payload, dict) else "buffer"
        path = out_dir / f"{slug(source.stem)}-{index:03d}-{role}-{_stamp()}.bin"
        path.write_bytes(blob)
        item: dict[str, Any] = {
            "index": index,
            "path": str(path),
            "size": len(blob),
            "sha256": triage.hashes(path)["sha256"],
            "entropy": _entropy(blob),
            "payload": payload,
        }
        if carve:
            item["carve"] = carve_payloads_from_dump(
                str(path),
                output_subdir=safe_subdir,
                import_to_samples=import_to_samples,
                max_candidates=10,
                min_size=128,
                run_triage=True,
            )
        buffers.append(item)

    manifest: dict[str, Any] = {
        "source_path": str(source),
        "buffer_count": len(buffers),
        "buffers": buffers,
        "next_actions": [
            "Run sample_full_workup on carved PE sample_path entries.",
            "Use buffer payload metadata to correlate dump source API and caller.",
            "For Android dex buffers, open carved .dex with jadx or Android reverse workflow.",
        ],
    }
    destination = _unpack_exports_dir() / f"{slug(source.stem)}-frida-buffer-extract-{_stamp()}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(destination)
    return manifest
