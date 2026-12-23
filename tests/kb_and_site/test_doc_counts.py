"""check_doc_counts 与 llms 产物位置的回归测试。

这些测试守的是"文档数字与树不一致"和"生成物写到不部署的目录"两类问题——
两者都曾在真实提交里发生，且都没有任何门禁能发现。
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[2]
checker = load_script_module("scripts/misc/check_doc_counts.py", "check_doc_counts_test")
llms = load_script_module("scripts/misc/generate_llms_txt.py", "generate_llms_txt_test")
sidebar = load_script_module("scripts/misc/gen_vitepress_sidebar.py", "gen_vitepress_sidebar_test")


def test_real_counts_match_the_tree():
    """生成器给出的数字必须与树一致；不一致时检查器必须报出来。"""
    counts = checker.real_counts()
    failures: list[str] = []
    checker.check_global_article_counts(counts, failures)
    checker.check_tool_counts(counts, failures)
    checker.check_board_counts(counts, failures)
    assert not failures, failures


def test_category_count_uses_top_level_dirs():
    """02-auth/jwt 是 02-auth 的子目录，不能再算一个分类。

    旧实现把二级分类也计入 categories，站点显示 ctf-website 26 类，
    而 README 写 25 类——同一份数据两个口径。
    """
    counts = sidebar.board_counts()
    assert counts["ctf-website"]["categories"] == 25
    # 篇数仍然递归计入二级分类
    assert counts["ctf-website"]["articles"] > 100


def test_llms_artifacts_are_generated_into_site_public(tmp_path, monkeypatch):
    """产物必须落在部署源里，且按需生成（不进 git）。

    它们曾在 docs/ 下生成，而 docs/ 早已不是部署源——线上 /llms.txt 404。
    现在由 site build 调用生成器写到 site/public/，所以测试自己触发一次生成。
    """
    assert llms.PUBLIC == ROOT / "site" / "public"

    monkeypatch.setattr(llms, "PUBLIC", tmp_path)
    monkeypatch.setattr(sys, "argv", ["generate_llms_txt.py"])
    assert llms.main() == 0

    assert (tmp_path / "llms.txt").is_file()
    assert (tmp_path / "llms-full.txt").is_file()
    assert not (ROOT / "docs" / "llms.txt").exists()
    assert not (ROOT / "docs" / "llms-full.txt").exists()


def test_llms_article_urls_are_canonical_and_resolvable_shape(tmp_path, monkeypatch):
    """llms.txt 里的文章 URL 必须是站点实际生成的形态。

    VitePress 生成 /kb/<board>/techniques/<slug>（无 .html、无尾斜杠）；
    旧生成器输出 /kb/<board>/<slug>/，线上全是 404。
    """
    monkeypatch.setattr(llms, "PUBLIC", tmp_path)
    monkeypatch.setattr(sys, "argv", ["generate_llms_txt.py"])
    assert llms.main() == 0
    text = (tmp_path / "llms.txt").read_text(encoding="utf-8")

    articles = llms.collect_articles()
    assert articles
    for article in articles[:50]:
        url = article["url"]
        assert "/techniques/" in url, url
        assert not url.endswith("/"), url
        assert not url.endswith(".html"), url
        assert url in text
    assert "ling71671.github.io" not in text
    assert "reverselab.int0.cc" not in text
    assert "https://winter-maple.github.io/open-reverselab" in text


def test_check_doc_counts_cli_exits_zero_on_clean_tree():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/misc/check_doc_counts.py"), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["failures"] == []
    assert payload["counts"]["articles"] > 0


def test_claim_helper_flags_drift(tmp_path, monkeypatch):
    """_claim 必须能抓到数字漂移，而不是只看有没有匹配。"""
    doc = tmp_path / "doc.md"
    doc.write_text("共 999 篇文章\n", encoding="utf-8")
    monkeypatch.setattr(checker, "ROOT", tmp_path)

    failures: list[str] = []
    checker._claim(failures, "doc.md", r"(\d+) 篇文章", 204, "articles")
    assert failures and "999" in failures[0] and "204" in failures[0]


def test_claim_helper_requires_a_claim(tmp_path, monkeypatch):
    """文档里找不到声明本身也是失败——否则删掉数字就能"通过"。"""
    doc = tmp_path / "doc.md"
    doc.write_text("没有数字\n", encoding="utf-8")
    monkeypatch.setattr(checker, "ROOT", tmp_path)

    failures: list[str] = []
    checker._claim(failures, "doc.md", r"(\d+) 篇文章", 204, "articles")
    assert failures and "no claim matched" in failures[0]


def test_check_doc_counts_fix_mode_updates_drifted_files(tmp_path, monkeypatch):
    """--fix 模式应自动把漂移的手写计数刷新为 real_counts()。"""
    (tmp_path / "site" / "en").mkdir(parents=True)
    (tmp_path / "boards" / "android").mkdir(parents=True)
    (tmp_path / "site" / "index.md").write_text("收录 12 篇文章\n", encoding="utf-8")
    (tmp_path / "site" / "en" / "index.md").write_text("Contains 12 articles\n", encoding="utf-8")
    (tmp_path / "boards" / "android" / "AI-USAGE.md").write_text(
        "APK 逆向知识库位于 `kb/apk-reverse/`，5 个分类 10 篇技术文件。\n", encoding="utf-8"
    )
    monkeypatch.setattr(checker, "ROOT", tmp_path)
    counts = {
        "articles": 250,
        "registry_tools": 38,
        "mcp_tools": 141,
        "per_board": {
            "ctf-website": {"categories": 25, "articles": 150},
            "apk-reverse": {"categories": 8, "articles": 24},
            "pe-reverse": {"categories": 9, "articles": 29},
            "general": {"categories": 10, "articles": 43},
            "windows": {"categories": 0, "articles": 4},
        },
    }
    modified = checker.fix_doc_counts(counts)
    assert "site/index.md" in modified
    assert "site/en/index.md" in modified
    assert "boards/android/AI-USAGE.md" in modified
    assert "250 篇文章" in (tmp_path / "site" / "index.md").read_text(encoding="utf-8")
    assert "250 articles" in (tmp_path / "site" / "en" / "index.md").read_text(encoding="utf-8")
    assert "8 个分类 24 篇技术文件" in (tmp_path / "boards" / "android" / "AI-USAGE.md").read_text(encoding="utf-8")
