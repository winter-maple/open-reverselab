from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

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


# ── 溢出落盘（complete_response_path）────────────────────────────────
# 2026-10-13: 截断只应发生在传输层，不该让磁盘上的数据也丢。超限响应现在
# 会完整落到 exports/misc/spill/，并在结果里带路径。


def test_clipped_strings_include_complete_response_path(tmp_path, monkeypatch):
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    payload = {"stdout": "x" * (MAX_RESPONSE_CHARS * 2)}

    clipped = utils.clip_response(payload)

    assert "complete_response_path" in clipped, "截断后必须给出完整副本的位置"
    spill = tmp_path / clipped["complete_response_path"]
    assert spill.exists(), f"落盘路径不存在: {spill}"
    restored = json.loads(spill.read_text(encoding="utf-8"))
    assert restored == payload, "落盘内容必须与原始响应逐字一致"

def test_clipped_list_response_does_not_crash(tmp_path, monkeypatch):
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    payload = ["x" * (MAX_RESPONSE_CHARS * 2)]

    clipped = utils.clip_response(payload)
    assert isinstance(clipped, dict)
    assert "complete_response_path" in clipped
    assert "items" in clipped
    assert len(clipped["items"]) == 1
    assert "truncated" in clipped["items"][0]


def test_envelope_includes_complete_response_path(tmp_path, monkeypatch):
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    payload = {"items": [f"item-{i}" for i in range(20000)]}

    clipped = utils.clip_response(payload)

    assert clipped["truncated"] is True
    assert "complete_response_path" in clipped
    spill = tmp_path / clipped["complete_response_path"]
    restored = json.loads(spill.read_text(encoding="utf-8"))
    assert restored["items"] == payload["items"]


def test_small_response_has_no_spill(tmp_path, monkeypatch):
    """小响应不落盘 —— 绝大多数调用走这条路径，不该产生磁盘副作用。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    payload = {"path": "a.exe", "sha256": "abc"}

    assert utils.clip_response(payload) == payload
    spill_dir = tmp_path / "exports" / "misc" / "spill"
    assert not spill_dir.exists(), "小响应不应创建 spill 目录"


def test_spill_failure_does_not_break_truncation(tmp_path, monkeypatch):
    """落盘失败时截断结果照常返回，只是没有完整副本。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", boom)
    monkeypatch.setattr(Path, "open", boom)
    payload = {"stdout": "x" * (MAX_RESPONSE_CHARS * 2)}

    clipped = utils.clip_response(payload)

    assert "truncated" in clipped["stdout"]
    assert "complete_response_path" not in clipped


def test_concurrent_spills_do_not_collide(tmp_path, monkeypatch):
    """同一秒内的多次溢出必须各写各的文件。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    paths = [
        utils.clip_response({"stdout": f"{i}" * (MAX_RESPONSE_CHARS * 2)})["complete_response_path"]
        for i in range(3)
    ]

    assert len(set(paths)) == 3, f"落盘路径重复: {paths}"


# ── workspace_read_text 分段续读 ─────────────────────────────────────
# 溢出落盘的完整响应常有几百 KB，单次 12000 字符读不完，靠 offset/next_offset 续读。


def test_workspace_read_text_pages_through_offset(tmp_path, monkeypatch):
    from reverselab_mcp.tools import workspace_crud

    root = tmp_path / "exports"
    root.mkdir(parents=True)
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [root], raising=False)
    target = root / "big.txt"
    target.write_text("".join(f"{i:05d}" for i in range(1000)), encoding="utf-8")

    collected, offset, pages = "", 0, 0
    while True:
        page = workspace_crud.workspace_read_text(str(target), max_chars=4000, offset=offset)
        collected += page["content"]
        pages += 1
        if page["next_offset"] is None:
            break
        offset = page["next_offset"]
        assert pages < 20, "分页没有收敛"

    assert collected == target.read_text(encoding="utf-8")
    assert pages > 1, "4000 字符的窗口读 5000 字符的文件应当不止一页"


def test_workspace_read_text_single_page_reports_no_next_offset(tmp_path, monkeypatch):
    from reverselab_mcp.tools import workspace_crud

    root = tmp_path / "exports"
    root.mkdir(parents=True)
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [root], raising=False)
    target = root / "small.txt"
    target.write_text("hello", encoding="utf-8")

    page = workspace_crud.workspace_read_text(str(target))

    assert page["content"] == "hello"
    assert page["truncated"] is False
    assert page["next_offset"] is None
    assert page["total_chars"] == 5


def test_workspace_read_text_offset_past_end_is_empty(tmp_path, monkeypatch):
    from reverselab_mcp.tools import workspace_crud

    root = tmp_path / "exports"
    root.mkdir(parents=True)
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [root], raising=False)
    target = root / "small.txt"
    target.write_text("hello", encoding="utf-8")

    page = workspace_crud.workspace_read_text(str(target), offset=9999)

    assert page["content"] == ""
    assert page["next_offset"] is None
    assert page["truncated"] is False


# ── 溢出落盘的健壮性与容量 ──
# 2026-10-13 外部审查：clip_response 无条件假设 clipped 是 dict，
# 传 list 会 TypeError；spill 目录无上限。


def test_non_dict_oversized_response_does_not_crash(tmp_path, monkeypatch):
    """list 等非 dict 响应超限时不能崩 —— 崩溃比截断更糟。

    _safe_call 当前恒传 dict（111 个工具都返回 dict），所以这是防御性修复：
    一旦有工具改成返回 list，或者 _safe_call 被复用到别处，硬崩会把一次
    可读的截断变成协议级异常。
    """
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)

    result = utils.clip_response(["A" * 100000])

    assert isinstance(result, dict), "非 dict 响应应被包进信封，而不是崩溃"
    assert "complete_response_path" in result
    assert isinstance(result["items"], list)


def test_non_dict_envelope_path_also_survives(tmp_path, monkeypatch):
    """几万个短字符串的 list 走信封路径，同样不能崩。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)

    result = utils.clip_response([f"item-{i}" for i in range(20000)])

    assert isinstance(result, dict)
    assert result.get("truncated") is True or "complete_response_path" in result


def test_spill_directory_is_capped(tmp_path, monkeypatch):
    """spill 目录超过 SPILL_KEEP 时按 mtime 淘汰最旧的。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    spill_dir = tmp_path / "exports" / "misc" / "spill"
    spill_dir.mkdir(parents=True)

    # 预置 SPILL_KEEP 个旧文件，mtime 递增
    for i in range(utils.SPILL_KEEP):
        f = spill_dir / f"response-20260101-0000{i:02d}.json"
        f.write_text("{}", encoding="utf-8")
        os.utime(f, (1000 + i, 1000 + i))

    utils.clip_response({"stdout": "x" * (MAX_RESPONSE_CHARS * 2)})

    remaining = sorted(spill_dir.glob("response-*.json"))
    assert len(remaining) <= utils.SPILL_KEEP, (
        f"spill 目录未被限制：{len(remaining)} 个文件"
    )


def test_spill_cleanup_failure_does_not_block_response(tmp_path, monkeypatch):
    """淘汰失败（文件被占用等）不能阻断工具返回。"""
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)
    spill_dir = tmp_path / "exports" / "misc" / "spill"
    spill_dir.mkdir(parents=True)
    for i in range(utils.SPILL_KEEP):
        (spill_dir / f"response-old{i:02d}.json").write_text("{}", encoding="utf-8")

    original_unlink = Path.unlink

    def boom(self, *a, **k):
        raise OSError("file in use")

    monkeypatch.setattr(Path, "unlink", boom)
    try:
        result = utils.clip_response({"stdout": "x" * (MAX_RESPONSE_CHARS * 2)})
    finally:
        monkeypatch.setattr(Path, "unlink", original_unlink)

    assert "truncated" in result["stdout"]


def test_read_text_and_clip_response_handle_non_positive_limits(tmp_path, monkeypatch):
    from reverselab_mcp import config as cfg
    from reverselab_mcp import utils

    monkeypatch.setattr(cfg, "REVERSE_ROOT", tmp_path, raising=False)

    non_empty = tmp_path / "sample.txt"
    non_empty.write_text("hello world", encoding="utf-8")
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")

    assert utils.read_text(non_empty, max_chars=0) == "... truncated ...\n"
    assert utils.read_text(non_empty, max_chars=-5) == "... truncated ...\n"
    assert utils.read_text(empty, max_chars=0) == ""

    for bad_limit in (0, -10):
        clipped = utils.clip_response({"a": "hello"}, limit=bad_limit)
        assert isinstance(clipped, dict)
        assert clipped["truncated"] is True
        assert clipped["preview"] == ""

