"""Frida 二进制流不再被截断。

`android_frida_run_script` 在 120s 窗口内可能累积大量 send() 流量。原始实现把
全部 data_hex 写进结果 JSON（无上限）；中间一版简单截断到 64KiB —— 那更糟：
`extract_frida_buffers` 正是从这个 JSON 读 data_hex 去 carve PE/DEX 的，截断会让
它切出半截 payload 还报成功。

现在二进制流写进同目录 .bin 侧文件，JSON 里留路径 + sha256 + 4KiB 预览，
`_buffer_bytes` 优先读侧文件。
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp import config as mcp_config, paths as mcp_paths  # noqa: E402
from reverselab_mcp.tools import unpack_intake  # noqa: E402


def test_buffer_bytes_prefers_side_file_over_preview(tmp_path):
    """侧文件是完整数据；data_hex_preview 是截断的，必须忽略它。"""
    full = b"A" * 10000
    (tmp_path / "run.buf0000.bin").write_bytes(full)
    message = {
        "data_file": "run.buf0000.bin",
        "data_size": len(full),
        "data_sha256": hashlib.sha256(full).hexdigest(),
        "data_hex_preview": full[:4096].hex(),
        "data_preview_bytes": 4096,
    }

    blob = unpack_intake._buffer_bytes(message, tmp_path / "run.json")

    assert blob == full, "必须读完整侧文件，而不是截断的预览"


def test_buffer_bytes_accepts_legacy_data_hex(tmp_path):
    legacy = b"legacy payload"
    message = {"data_hex": legacy.hex()}

    blob = unpack_intake._buffer_bytes(message, tmp_path / "run.json")

    assert blob == legacy


def test_buffer_bytes_returns_none_without_data(tmp_path):
    assert unpack_intake._buffer_bytes({"type": "send"}, tmp_path / "run.json") is None


def test_buffer_bytes_ignores_side_file_outside_result_dir(tmp_path):
    """侧文件路径必须限制在结果 JSON 同目录内，不能借 ../ 越界读。"""
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"secret")
    run_dir = tmp_path / "runs"
    run_dir.mkdir()
    message = {"data_file": "../outside.bin"}

    blob = unpack_intake._buffer_bytes(message, run_dir / "run.json")

    assert blob is None, "不得跟随 ../ 读到结果目录之外"


def test_buffer_bytes_falls_back_to_hex_when_side_file_missing(tmp_path):
    message = {
        "data_file": "gone.bin",
        "data_hex": b"inline".hex(),
    }

    blob = unpack_intake._buffer_bytes(message, tmp_path / "run.json")

    assert blob == b"inline"


def test_extract_frida_buffers_uses_side_file(tmp_path, monkeypatch):
    """端到端：结果 JSON + 侧文件 -> 完整 buffer。"""
    run_dir = tmp_path / "runs"
    run_dir.mkdir()
    payload = b"\x7fELF" + b"\x00" * 5000
    (run_dir / "run.buf0000.bin").write_bytes(payload)
    result = {
        "messages": [
            {
                "type": "send",
                "payload": {"buffer_role": "dex"},
                "data_file": "run.buf0000.bin",
                "data_size": len(payload),
                "data_hex_preview": payload[:4096].hex(),
            }
        ]
    }
    result_path = run_dir / "run.json"
    result_path.write_text(json.dumps(result), encoding="utf-8")

    out_dir = tmp_path / "out"
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [*mcp_paths.ALLOWED_ROOTS, tmp_path])
    monkeypatch.setattr(mcp_config, "ALLOWED_ROOTS", [*mcp_config.ALLOWED_ROOTS, tmp_path])
    monkeypatch.setattr(unpack_intake, "UNPACK_EXPORTS_DIR", out_dir)

    report = unpack_intake.extract_frida_buffers(str(result_path), carve=False)

    assert report["buffer_count"] == 1
    written = Path(report["buffers"][0]["path"])
    assert written.read_bytes() == payload, "carve 输入必须是完整数据"
    assert report["buffers"][0]["size"] == len(payload)
