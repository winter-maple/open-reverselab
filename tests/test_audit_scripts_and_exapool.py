"""Behavioral unit tests for audit/prepush scripts and ExaPoolMCP KeyPool."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]


def test_kb_doc_audit_catches_metadata_and_mcp_errors(tmp_path: Path) -> None:
    audit = load_script_module("scripts/misc/kb_doc_audit.py", "kb_doc_audit_behavior")
    padding = "验证步骤与分析细节：" + ("记录请求响应、状态码与证据路径，复现可重复验证闭环。" * 35)
    doc_ok = tmp_path / "good.md"
    doc_ok.write_text(
        "---\n"
        "id: demo-good\n"
        "title: Demo Good\n"
        "title_en: Demo Good\n"
        "summary: Demo summary\n"
        "summary_en: Demo summary\n"
        "board: ctf-website\n"
        "category: 01-recon\n"
        "signals: [http]\n"
        "keywords: [http]\n"
        "difficulty: medium\n"
        "tags: [web]\n"
        "language: zh-CN\n"
        "last_updated: '2026-12-17'\n"
        "mcp_tools: [http_probe]\n"
        "related_articles: [demo-good]\n"
        "---\n\n"
        "# Demo\n\n"
        "## 1. 适用场景与操作流程\n\n"
        f"{padding}\n\n"
        "## 2. 攻击链与证据留存\n\n"
        "```python\nprint(1)\n```\n\n"
        "## MCP 工具映射\n\n"
        "| 步骤 | MCP 工具 |\n|---|---|\n| 探测 | `http_probe` |\n",
        encoding="utf-8",
    )
    doc_bad = tmp_path / "bad.md"
    doc_bad.write_text(
        "---\n"
        "id: demo-bad\n"
        "title: Demo Bad\n"
        "title_en: Demo Bad\n"
        "summary: Demo summary\n"
        "summary_en: Demo summary\n"
        "board: ctf-website\n"
        "category: 01-recon\n"
        "signals: [http]\n"
        "keywords: [http]\n"
        "difficulty: medium\n"
        "tags: [web]\n"
        "language: zh-CN\n"
        "last_updated: '2026-12-17'\n"
        "mcp_tools: [nonexistent_tool]\n"
        "related_articles: [missing-article-id]\n"
        "---\n\n"
        "# Demo\n\n"
        "## 1. 适用场景与操作流程\n\n"
        f"{padding}\n\n"
        "## 2. 证据留存\n\n"
        "```python\nprint(1)\n```\n\n"
        "## MCP 工具映射\n\n"
        "| 步骤 | MCP 工具 |\n|---|---|\n| 探测 | `http_probe` |\n",
        encoding="utf-8",
    )

    known_ids = frozenset({"demo-good", "demo-bad"})
    known_tools = frozenset({"http_probe"})
    assert audit.audit(doc_ok, known_ids=known_ids, registered_mcp=known_tools) == []

    errs = audit.audit(doc_bad, known_ids=known_ids, registered_mcp=known_tools)
    assert "broken-related-id:missing-article-id" in errs
    assert "unknown-mcp-tool:nonexistent_tool" in errs
    assert "mcp-fm-drift:http_probe" in errs

    net = tmp_path / "attack-network.md"
    net.write_text("# Net\n\n[good](good.md)\n[broken](does-not-exist.md)\n", encoding="utf-8")
    net_errs = audit.local_link_errors(net, net.read_text(encoding="utf-8"))
    assert net_errs == ["broken-link:does-not-exist.md"]


def test_seo_audit_detects_missing_frontmatter_and_robots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seo = load_script_module("scripts/misc/seo_audit.py", "seo_audit_behavior")
    site_dir = tmp_path / "site"
    (site_dir / "public").mkdir(parents=True)
    (site_dir / "public" / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    monkeypatch.setattr(seo, "SITE", site_dir)
    monkeypatch.setattr(seo, "PUBLIC", site_dir / "public")
    issues = seo.check_robots()
    assert "robots-missing-sitemap-ref" in issues


def test_prepush_check_summarises_and_lists_core_gates() -> None:
    prepush = load_script_module("scripts/misc/prepush_check.py", "prepush_check_behavior")
    checks = prepush.build_checks(skip_site=True)
    names = [name for name, *_ in checks]
    assert "public release" in names
    assert "dead links" in names
    assert "kb doc audit" in names
    assert "pytest" in names
    assert prepush._summarise({"output": "line 1\nFAIL: something broke\nfooter"}) == "FAIL: something broke"


def test_exapool_keypool_rotation_and_cooldown(tmp_path: Path) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    path = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "exa_pool_mcp.py"
    spec = importlib.util.spec_from_file_location("exa_pool_mcp_behavior", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pool = mod.KeyPool(home=tmp_path)
    with pytest.raises(mod.ExaError, match="缺少密钥文件"):
        pool.load()

    keys = ["exa-test-key-alpha-0001", "exa-test-key-beta-0002"]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": keys, "strategy": "roundrobin"}), encoding="utf-8")

    kid1, key1 = pool.choose()
    assert key1 in keys
    pool.report(kid1, ok=True, status=200, cost=0.007)
    kid2, key2 = pool.choose()
    assert key2 != key1

    # Put second key into 429 cooldown -> next choose must rotate back to key1
    pool.report(kid2, ok=False, status=429, note="rate limited")
    kid3, key3 = pool.choose()
    assert key3 == key1 and kid3 == kid1

    # Both keys cooled down -> raises ExaError with recovery hint
    pool.report(kid1, ok=False, status=401, note="unauthorized")
    with pytest.raises(mod.ExaError, match="全部在冷却"):
        pool.choose()

    status = pool.status()
    assert status["strategy"] == "roundrobin"
    assert len(status["keys"]) == 2
    assert all(row["available_in_s"] > 0 for row in status["keys"])
    assert all(k not in json.dumps(status) for k in keys)
