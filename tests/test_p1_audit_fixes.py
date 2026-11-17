"""Regression tests for P1 audit fixes (CJK kb_router, kb_read_file pagination/tail, KB tool hygiene, triage_target)."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.effects import registered_tool_defs  # noqa: E402
from reverselab_mcp.tools import web_ctf  # noqa: E402

kb_router = load_script_module("scripts/ctf-website/kb_router.py", "kb_router_p1")
sync_kb = load_script_module("scripts/misc/sync_kb_index_signals.py", "sync_kb_p1")
triage_target = load_script_module("scripts/misc/triage_target.py", "triage_target_p1")


@pytest.mark.parametrize(
    "board,query",
    [
        ("apk-reverse", "加密"),
        ("apk-reverse", "混淆"),
        ("apk-reverse", "壳"),
        ("apk-reverse", "native"),
        ("apk-reverse", "网络协议"),
        ("pe-reverse", "脱壳"),
        ("pe-reverse", "壳"),
        ("pe-reverse", "反调试"),
        ("pe-reverse", "加密"),
        ("pe-reverse", "注入"),
        ("pe-reverse", "AOB"),
        ("general", "PRNG"),
        ("general", "加密算法"),
        ("general", "协议格式"),
        ("general", "反作弊"),
    ],
)
def test_canonical_agents_md_signals_match_in_both_mcp_and_cli(board: str, query: str):
    mcp_res = web_ctf.kb_router(query=query, board=board)
    assert mcp_res["total"] > 0, f"MCP kb_router({query!r}, board={board!r}) returned 0 hits"

    cli_res = kb_router.search_scored(query, kb_router.load_index(board), board)
    assert len(cli_res) > 0, f"CLI kb_router({query!r}, board={board!r}) returned 0 hits"
    assert [r["entry"]["id"] for r in cli_res[:5]] == [r["id"] for r in mcp_res["top"][:5]]


def test_cli_kb_router_supports_board_aliases():
    assert kb_router._parse_boards("android,pe,web") == ["apk-reverse", "pe-reverse", "ctf-website"]


def test_kb_read_file_supports_offset_and_preserves_mcp_mapping_tail():
    res = web_ctf.kb_read_file("13-signature/03-key-attacks.md", board="ctf-website", offset=0, max_chars=4096)
    assert res["truncated"] is True
    assert res["next_offset"] == 4096
    assert "mcp_mapping_section" in res
    assert "MCP 工具映射" in res["mcp_mapping_section"]

    page2 = web_ctf.kb_read_file(
        "13-signature/03-key-attacks.md",
        board="ctf-website",
        offset=res["next_offset"],
        max_chars=4096,
    )
    assert page2["offset"] == 4096
    assert page2["returned_chars"] == 4096
    assert page2["content"] != res["content"]


def test_kb_index_files_stay_synced_with_frontmatter_signals():
    for board in sync_kb.BOARDS:
        missing = sync_kb.sync_board(board, check=True)
        assert missing == 0, f"{board} kb-index.json is missing {missing} frontmatter signal(s)"


def test_no_kb_article_maps_phantom_analysis_note_tool():
    registered = {
        tool for tool, _m, _f, _n in registered_tool_defs(MCP_ROOT / "reverselab_mcp" / "tools")
    }
    assert "analysis_note" not in registered
    for md in (ROOT / "kb").rglob("*.md"):
        text = md.read_text(encoding="utf-8", errors="replace")
        assert "`analysis_note`" not in text, f"{md.relative_to(ROOT)} still references nonexistent `analysis_note`"


def test_triage_target_distinguishes_plain_zip_from_apk(tmp_path):
    plain_zip = tmp_path / "archive.zip"
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("readme.txt", "hello")
    res_zip = triage_target.triage_target(str(plain_zip))
    assert res_zip["board"] == "general"
    assert res_zip["fileType"] == "ZIP Archive"

    real_apk = tmp_path / "sample.bin"
    with zipfile.ZipFile(real_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", "dex\n035\x00")
    res_apk = triage_target.triage_target(str(real_apk))
    assert res_apk["board"] == "apk-reverse"
    assert res_apk["fileType"] == "Android Package (APK)"
