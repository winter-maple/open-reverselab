from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import analysis_notes, web_ctf  # noqa: E402


def test_apk_jni_route_references_existing_technique():
    """JNI 信号必须直接路由到那篇文章，而不是整个 native 分类。

    索引按文章拆分后，命中的条目只带一个文件；这条测试守着拆分结果，
    避免又退回「一个条目挂六篇」的粗粒度。
    """
    result = web_ctf.kb_router("JNI_OnLoad RegisterNatives native method", board="apk-reverse")

    assert result["total"] >= 1
    paths = [path for item in result["top"] for path in item["files"]]
    assert any(path.endswith("02-native/06-jni-register-natives-tracing.md") for path in paths)


def test_apk_index_files_stay_under_techniques_root():
    techniques_root = web_ctf.KB_ROOTS["apk-reverse"].resolve()
    data = json.loads((techniques_root / "kb-index.json").read_text(encoding="utf-8"))

    for entry in data["entries"]:
        for relative_path in entry["files"]:
            resolved = (techniques_root / relative_path).resolve()
            assert resolved.is_relative_to(techniques_root)
            assert resolved.is_file()


def test_kb_read_file_rejects_traversal():
    try:
        web_ctf.kb_read_file("../../README.md", board="apk-reverse")
    except ToolError as exc:
        assert "outside allowed roots" in str(exc)
    else:
        raise AssertionError("path traversal must fail")


def test_function_map_schema_separates_confidence_and_review_status(tmp_path, monkeypatch):
    sample = tmp_path / "demo.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    summary_file = tmp_path / "demo-ghidra-summary.json"
    summary_file.write_text("{}", encoding="utf-8")
    notes_dir = tmp_path / "notes"
    notes_dir.mkdir()

    monkeypatch.setattr(analysis_notes, "NOTES_DIR", notes_dir)
    monkeypatch.setattr(analysis_notes, "resolve_file", lambda _p: sample)
    monkeypatch.setattr(analysis_notes, "resolve_summary", lambda _p: summary_file)
    monkeypatch.setattr(
        analysis_notes.triage,
        "triage_pe",
        lambda _p, write_markdown=False: {
            "hashes": {"size": 66, "md5": "0" * 32, "sha1": "0" * 40, "sha256": "0" * 64},
            "rizin_info": {"stdout": {"info": {"bintype": "pe", "arch": "x86", "bits": 64}}},
            "die_scan": {"stdout": {}},
            "die_entropy": {"stdout": {}},
            "sections": {"stdout": {"sections": []}},
            "imports": {"stdout": {"imports": []}},
            "strings": {"stdout": {"strings": []}},
        },
    )
    monkeypatch.setattr(
        analysis_notes.ghidra_summary,
        "load_summary",
        lambda _p: (
            summary_file,
            {
                "program": {"image_base": "0x400000"},
                "functions": [
                    {
                        "name": "FUN_00401000",
                        "entry": "0x401000",
                        "signature": "int FUN_00401000(int)",
                    }
                ],
                "imports": [],
                "strings": [],
            },
        ),
    )

    result = analysis_notes.triage_to_notes(str(sample), summary_path=str(summary_file))
    assert result["function_rows"] == 1
    note_lines = Path(result["note_path"]).read_text(encoding="utf-8").splitlines()

    fn_map_idx = note_lines.index("### Function Map")
    table_lines = [line for line in note_lines[fn_map_idx + 1 : fn_map_idx + 10] if line.startswith("|")]
    assert len(table_lines) >= 3, table_lines
    header, _separator, row = table_lines[0], table_lines[1], table_lines[2]
    header_cells = [cell.strip() for cell in header.strip("|").split("|")]
    row_cells = [cell.strip() for cell in row.strip("|").split("|")]

    assert header_cells == [
        "Address",
        "Current Name",
        "Proposed Name",
        "Purpose / Evidence",
        "Confidence",
        "Review Status",
    ]
    assert len(row_cells) == len(header_cells)
    assert row_cells == [
        "`0x401000`",
        "`FUN_00401000`",
        "`candidate_fun_00401000`",
        "`signature`",
        "`Low`",
        "`Needs review`",
    ]


def test_symbol_evidence_cue_and_candidate_name_are_conservative():
    function = {
        "name": "FUN_00401000",
        "signature": "int FUN_00401000(int)",
        "import_refs": [{"name": "CreateFileW"}],
        "string_refs": [{"value": "config"}],
        "callers": [{"name": "entry"}],
        "callees": [{"name": "FUN_00402000"}],
        "decompile": {"status": "ok"},
    }

    assert analysis_notes._proposed_function_name(function) == "candidate_fun_00401000"
    cue = analysis_notes._function_evidence_cue(function)
    assert "signature" in cue
    assert "imports:1" in cue
    assert "strings:1" in cue
    assert "callers:1" in cue
    assert "callees:1" in cue
    assert "decompile" in cue


# ── kb 索引与文章 frontmatter 的同步 ──


def _index_signals(board: str) -> set[str]:
    root = web_ctf.KB_ROOTS[board]
    data = json.loads((root / "kb-index.json").read_text(encoding="utf-8"))
    return {
        " ".join(sig.lower().split())
        for entry in data["entries"]
        for sig in entry.get("signals") or []
        if isinstance(sig, str)
    }


def test_index_entries_have_no_cross_board_paths():
    """kb_read_file 拒绝越界路径，索引里残留 ../ 会让命中结果读不出来。"""
    for board in web_ctf.KB_ROOTS:
        root = web_ctf.KB_ROOTS[board]
        data = json.loads((root / "kb-index.json").read_text(encoding="utf-8"))
        for entry in data["entries"]:
            for rel in entry.get("files") or []:
                assert ".." not in rel, f"{board}/{entry['id']} points outside its board: {rel}"


def test_routed_paths_are_readable():
    """路由返回的每条路径都必须能被 kb_read_file 打开。"""
    for board in web_ctf.KB_ROOTS:
        root = web_ctf.KB_ROOTS[board]
        data = json.loads((root / "kb-index.json").read_text(encoding="utf-8"))
        for entry in data["entries"]:
            for rel in entry.get("files") or []:
                assert (root / rel).is_file(), f"{board}/{entry['id']} -> {rel} does not exist"


def test_common_tool_signals_are_routable():
    """frontmatter 里的工具名曾经只存在于文章里，kb_router 完全搜不到。"""
    cases = {
        "pe-reverse": ["ghidra", "aslr", "vtable", "virtualallocex"],
        "apk-reverse": ["unity", "unsatisfiedlinkerror"],
        "general": ["angr", "z3", "directx"],
    }
    for board, queries in cases.items():
        signals = _index_signals(board)
        for query in queries:
            assert any(query in sig or sig in query for sig in signals), (
                f"{board} index cannot route {query!r}"
            )


def test_rebuild_filters_unroutable_merged_signals():
    """合并 frontmatter 关键词时，短词和停用词会把整库拉进结果。

    既有信号是人工策展的（jwt / xss / sql 这类短词本身精确），过滤只作用于
    从文章 frontmatter 新并入的那一批。
    """
    from conftest import load_script_module

    rebuild = load_script_module("scripts/misc/rebuild_kb_index.py", "rebuild_kb_index_test")

    assert not rebuild.is_routable("x64")
    assert not rebuild.is_routable("hook")
    assert not rebuild.is_routable("")
    assert rebuild.is_routable("ghidra")
    assert rebuild.is_routable("virtualallocex")


# ── board 名称解析 ──


def test_board_alias_resolves_to_canonical_kb_root():
    assert web_ctf.kb_router("jwt", board="android")["boards_searched"] == ["apk-reverse"]
    assert web_ctf.kb_router("jwt", board="pe")["boards_searched"] == ["pe-reverse"]


def test_unknown_board_raises_instead_of_returning_empty():
    """静默返回空结果会让 agent 把「板块名写错」读成「知识库没有」。"""
    try:
        web_ctf.kb_router("jwt", board="bogus")
    except ToolError as exc:
        assert "unknown board" in str(exc)
    else:
        raise AssertionError("unknown board must raise ToolError")


def test_kb_read_file_autodetects_board():
    """自动探测曾经 catch ValueError，而 ensure_under 抛的是 ToolError。"""
    result = web_ctf.kb_read_file("02-auth/jwt/00-overview.md")
    assert result["board"] == "ctf-website"
    assert "content" in result


def test_no_entry_spans_a_whole_category():
    """一个条目挂 4+ 篇会让路由结果变成「读这 N 篇」而不是「读这一篇」。

    索引按文章拆分后，剩下的多文件条目只应是 2-3 篇的同主题小分组。
    """
    for board in web_ctf.KB_ROOTS:
        root = web_ctf.KB_ROOTS[board]
        data = json.loads((root / "kb-index.json").read_text(encoding="utf-8"))
        for entry in data["entries"]:
            files = entry.get("files") or []
            assert len(files) <= 3, (
                f"{board}/{entry['id']} still bundles {len(files)} articles"
            )


def test_split_entries_keep_topic_id():
    """拆出的第一条继承原条目 id，查询 jwt / dos 这类词仍能命中主题入口。"""
    for board, topic_ids in {
        "ctf-website": ["jwt", "dos", "database-attacks", "paywall-bypass"],
        "apk-reverse": ["native", "packer"],
        "pe-reverse": ["static-analysis", "dynamic-analysis", "license-keygen"],
        "general": ["cheating"],
    }.items():
        root = web_ctf.KB_ROOTS[board]
        data = json.loads((root / "kb-index.json").read_text(encoding="utf-8"))
        ids = {entry["id"] for entry in data["entries"]}
        for topic in topic_ids:
            assert topic in ids, f"{board} lost topic entry {topic!r} after split"


# ── kb_catalog 分类名 ──


def test_catalog_never_uses_a_filename_as_category():
    """windows 板块文章在 techniques/ 顶层，`split("/")[0]` 会拿到文件名。"""
    catalog = web_ctf.kb_catalog("windows")["boards"]["windows"]

    assert "(root)" in catalog["categories"]
    for cat in catalog["categories"]:
        assert not cat.endswith(".md"), f"category is a filename: {cat!r}"


def test_catalog_excludes_navigation_map():
    """attack-network.md 是导航图，不是技术文章，不该占一个分类。"""
    catalog = web_ctf.kb_catalog("ctf-website")["boards"]["ctf-website"]

    assert "attack-network.md" not in catalog["categories"]
    for info in catalog["categories"].values():
        assert "attack-network.md" not in info["entries"]


def test_catalog_reports_planned_entries():
    """零文件条目是待写正文，catalog 要单独列出来而不是丢掉。

    不写死具体 id —— planned 会随文章落地而变化。断言的是不变量：
    planned 与 categories 互斥，且两者的并集覆盖全部条目。
    """
    for board in ("general", "windows"):
        catalog = web_ctf.kb_catalog(board)["boards"][board]
        planned = set(catalog["planned_entries"])
        categorized = {
            entry_id
            for info in catalog["categories"].values()
            for entry_id in info["entries"]
        }

        assert not (planned & categorized), f"{board}: planned leaked into categories"
        # 每个条目要么有正文（出现在某个分类里），要么是 planned
        assert len(planned | categorized) == catalog["total_entries"], (
            f"{board}: {catalog['total_entries']} entries but only "
            f"{len(planned | categorized)} are accounted for"
        )

    # planned 允许为空（所有领域都写完时）。这里只校验它是列表，
    # 存在性由 test_planned_entry_surfaces_status 用合成索引覆盖。
    for board in ("general", "windows"):
        catalog = web_ctf.kb_catalog(board)["boards"][board]
        assert isinstance(catalog["planned_entries"], list)
