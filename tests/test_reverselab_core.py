"""Tests for the zero-dependency `reverselab_core` shared kernel."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import load_script_module
from reverselab_core import boards, kb_search, toolchain
from reverselab_mcp.tools import web_ctf


ROOT = Path(__file__).resolve().parents[1]


def test_boards_single_source_of_truth():
    assert boards.KB_BOARDS == (
        "ctf-website",
        "apk-reverse",
        "pe-reverse",
        "general",
        "windows",
    )
    assert set(boards.KB_BOARD_META) == set(boards.KB_BOARDS)
    assert "android" in boards.WORKSPACE_BOARDS
    assert "windows" in boards.WORKSPACE_BOARDS

    dirs = boards.kb_board_dirs(ROOT)
    assert set(dirs) == set(boards.KB_BOARDS)
    assert dirs["ctf-website"] == ROOT / "kb" / "ctf-website" / "techniques"

    assert boards.resolve_kb_board("android") == "apk-reverse"
    assert boards.resolve_kb_board("web") == "ctf-website"
    assert boards.resolve_kb_board("pe") == "pe-reverse"
    assert boards.resolve_kb_board("") == ""
    with pytest.raises(ValueError, match="unknown board"):
        boards.resolve_kb_board("nonexistent-board")


def test_cli_and_mcp_share_single_scoring_implementation():
    kb_router = load_script_module("scripts/ctf-website/kb_router.py", "kb_router_core_test")

    assert kb_router._score_entry is kb_search.score_entry
    assert web_ctf._score_kb_entry is kb_search.score_entry
    assert kb_router._signal_matches is kb_search.signal_matches
    assert web_ctf._signal_matches is kb_search.signal_matches


def test_toolchain_registry_and_discovery(tmp_path, monkeypatch):
    registry = toolchain.load_tool_registry(ROOT)
    assert isinstance(registry.get("tools"), list)
    assert len(registry["tools"]) > 0

    entry = toolchain.find_tool_entry("system.python", ROOT)
    assert entry is not None and entry.get("id") == "system.python"
    assert toolchain.find_tool_entry("does.not.exist", ROOT) is None

    repo = tmp_path / "open-reverselab"
    repo.mkdir()
    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    assert toolchain.discover_data_root(repo) is None
    sibling = tmp_path / "lab-data"
    sibling.mkdir()
    assert toolchain.discover_data_root(repo) == sibling.resolve()
