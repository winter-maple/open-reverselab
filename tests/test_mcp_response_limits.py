from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.utils import MAX_RESPONSE_CHARS, clip_response  # noqa: E402


def _size(value) -> int:
    return len(json.dumps(value, ensure_ascii=False, default=str))


def test_small_response_is_returned_unchanged():
    payload = {"path": "a.exe", "sha256": "abc", "imports": ["a", "b"]}

    assert clip_response(payload) == payload


def test_oversized_single_string_is_truncated_with_marker():
    payload = {"stdout": "x" * (MAX_RESPONSE_CHARS * 2)}

    clipped = clip_response(payload)

    assert _size(clipped) <= MAX_RESPONSE_CHARS
    assert "truncated" in clipped["stdout"]
    assert clipped["stdout"].startswith("x" * 100)


def test_structure_is_preserved_when_clipping_large_dict():
    payload = {"files": [{"path": f"f{i}.bin", "text": "y" * 5000} for i in range(40)]}

    clipped = clip_response(payload)

    assert _size(clipped) <= MAX_RESPONSE_CHARS
    assert len(clipped["files"]) == 40
    assert clipped["files"][0]["path"] == "f0.bin"
    assert "truncated" in clipped["files"][0]["text"]


def test_pathological_many_short_strings_collapses_to_envelope():
    # 几万个短字符串：逐字符串截断救不回来，必须退化成信封而不是硬写进管道
    payload = {"items": [f"item-{i}" for i in range(20000)]}

    clipped = clip_response(payload)

    assert clipped["truncated"] is True
    assert clipped["original_chars"] > MAX_RESPONSE_CHARS
    assert _size(clipped) <= MAX_RESPONSE_CHARS
    assert "preview" in clipped
