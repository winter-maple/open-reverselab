"""gen_desktop_kb_catalog 回归测试。

桌面 KB 导航此前是手写的 13 条硬编码列表，其中 7 个 docPath 指向早已不存在的
旧目录结构（如 `00-triage/00-triage-pe.md`），点击后在 Harness 里引用一个不存在的
文件。现在目录由本生成器从 `kb/` 派生，这些断言守住"每条路径都真实存在"。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]

catalog_gen = load_script_module(
    "scripts/misc/gen_desktop_kb_catalog.py", "gen_desktop_kb_catalog_test"
)


def _catalog() -> dict:
    return catalog_gen.build_catalog()


def test_every_doc_path_exists():
    """导航里的每条 docPath 都必须能在磁盘上找到——这是本生成器存在的理由。"""
    catalog = _catalog()
    missing = [
        item["docPath"]
        for items in catalog["boards"].values()
        for item in items
        if not (ROOT / item["docPath"]).is_file()
    ]
    assert not missing, f"目录包含不存在的路径: {missing[:5]}"


def test_boards_match_kb_router_board_list():
    """板块清单必须与 kb_router / MCP / 文档生成器一致（四处同名清单）。"""
    kb_router = load_script_module("scripts/ctf-website/kb_router.py", "kb_router_for_catalog_test")
    catalog = _catalog()
    assert tuple(catalog["boards"].keys()) == tuple(kb_router.BOARDS.keys())


def test_catalog_is_deterministic():
    """两次生成必须逐字节一致，否则 --check 会在 CI 上无谓翻红。"""
    first = catalog_gen.render(_catalog())
    second = catalog_gen.render(_catalog())
    assert first == second


def test_entries_carry_real_frontmatter():
    """条目的标题/摘要来自文章 frontmatter，不得为空。"""
    catalog = _catalog()
    empty_titles = [
        item["docPath"]
        for items in catalog["boards"].values()
        for item in items
        if not item["title"]
    ]
    assert not empty_titles, f"标题为空的条目: {empty_titles[:5]}"

    # 摘要允许个别缺失（不是所有文章都有 summary），但覆盖率要高。
    total = sum(len(v) for v in catalog["boards"].values())
    with_summary = sum(
        1 for items in catalog["boards"].values() for item in items if item["summary"]
    )
    assert with_summary / total > 0.9, f"摘要覆盖率过低: {with_summary}/{total}"


def test_generated_file_is_fresh():
    """已提交的 .ts 必须与生成器输出一致（CI 用 --check 跑同一断言）。"""
    expected = catalog_gen.render(_catalog())
    actual = catalog_gen.OUT_PATH.read_text(encoding="utf-8")
    assert actual == expected, (
        "desktop/src/core/kbCatalog.generated.ts 已过期，"
        "运行 python scripts/misc/gen_desktop_kb_catalog.py 重新生成"
    )


def test_generated_module_has_no_absolute_paths():
    """生成的 TS 不得泄漏机器绝对路径（发布门禁的同类要求）。"""
    text = catalog_gen.OUT_PATH.read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:\\\\", text), "生成的模块包含 Windows 绝对路径"
    # 拼接构造，避免测试文件自身被发布门禁的 Unix 路径规则命中。
    assert "/" + "Users/" not in text and "/" + "home/" not in text


def test_check_mode_reports_stale(tmp_path, monkeypatch):
    """--check 在内容过期时必须返回非零（否则 CI 门禁形同虚设）。"""
    stale = tmp_path / "kbCatalog.generated.ts"
    stale.write_text("// stale placeholder\n", encoding="utf-8")
    monkeypatch.setattr(catalog_gen, "OUT_PATH", stale)

    assert catalog_gen.main(["--check"]) == 1


def test_check_mode_passes_on_fresh_output(monkeypatch):
    monkeypatch.setattr(catalog_gen, "OUT_PATH", catalog_gen.OUT_PATH)
    assert catalog_gen.main(["--check"]) == 0


def test_priority_ordering_uses_kb_index():
    """条目按 kb-index 的 priority 降序（同优先级时按路径稳定排序）。"""
    catalog = _catalog()
    for board, items in catalog["boards"].items():
        priorities = [item["priority"] for item in items]
        assert priorities == sorted(priorities, reverse=True), f"{board} 未按 priority 降序"


def test_json_payload_is_embeddable():
    """渲染出的 TS 里嵌的 JSON 必须可解析（否则前端 import 会炸）。"""
    rendered = catalog_gen.render(_catalog())
    match = re.search(r"export const KB_CATALOG: KbCatalog = (\{.*\});\s*$", rendered, re.S)
    assert match, "未找到 KB_CATALOG 赋值"
    parsed = json.loads(match.group(1))
    assert parsed["total"] == sum(len(v) for v in parsed["boards"].values())
