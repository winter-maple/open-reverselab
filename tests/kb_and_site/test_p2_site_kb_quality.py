"""P2 regression tests for VitePress site SEO/a11y/scripts, board metadata, and KB audit."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core.boards import KB_BOARD_META  # noqa: E402
from scripts.misc import kb_doc_audit  # noqa: E402

NODE_BIN = shutil.which("node")


def test_windows_board_metadata_hue_and_blurb_match_actual_kb() -> None:
    """Windows board hue must not collide with ctf-website (278), and blurbs must match its 4 KB docs."""
    ctf_hue = int(KB_BOARD_META["ctf-website"]["hue"])
    win_hue = int(KB_BOARD_META["windows"]["hue"])
    assert abs(win_hue - ctf_hue) >= 20, f"windows hue {win_hue} too close to ctf-website hue {ctf_hue}"

    zh_blurb = KB_BOARD_META["windows"]["blurb"]
    for kw in ("配置注入", "持久化", "组件劫持", "Native Messaging"):
        assert kw in zh_blurb
    assert "权限提升" not in zh_blurb
    assert "进程注入" not in zh_blurb

    homepage = (ROOT / "site" / ".vitepress" / "theme" / "HomePage.vue").read_text(encoding="utf-8")
    assert "privilege escalation" not in homepage.lower()
    assert "process injection" not in homepage.lower()
    assert "component hijacking" in homepage.lower()
    assert "Native Messaging" in homepage


def test_bilingual_faq_semantics_and_codex_context_chain() -> None:
    zh_faq = (ROOT / "site" / "faq.md").read_text(encoding="utf-8")
    en_faq = (ROOT / "site" / "en" / "faq.md").read_text(encoding="utf-8")

    assert "CODEX.md" in zh_faq
    assert "CODEX.md" in en_faq
    assert "Does ReverseLab include built-in execution guardrails / blocking?" in en_faq
    assert "Does ReverseLab execute requests on its own?" not in en_faq


def test_site_config_404_a11y_and_router_chaining() -> None:
    config = (ROOT / "site" / ".vitepress" / "config.mts").read_text(encoding="utf-8")
    assert "escapeHtml" in config
    assert "rel === '404.md'" in config
    assert "og:title" in config and "og:description" in config
    assert "rel: 'canonical'" in config
    assert "${siteUrl}/assets/social-preview.png" in config
    assert ".replace(/\\\\/g, '/')" in config

    page_404 = (ROOT / "site" / "404.md").read_text(encoding="utf-8")
    assert "Page Not Found" in page_404
    assert "页面不存在" in page_404

    mcp_page = (ROOT / "site" / ".vitepress" / "theme" / "McpToolsPage.vue").read_text(encoding="utf-8")
    for token in (
        'id="rl-tools-tab-mcp"',
        'id="rl-tools-tab-graph"',
        'id="rl-tools-tab-registry"',
        'role="tabpanel"',
        'aria-labelledby="rl-tools-tab-mcp"',
        'aria-labelledby="rl-tools-tab-graph"',
        'aria-labelledby="rl-tools-tab-registry"',
        ":tabindex=\"activeSection === 'mcp' ? 0 : -1\"",
        "onSectionTabKeydown",
        ':aria-selected="activeSection === \'graph\'"',
        '.rl-switch-btn[aria-selected="true"]::after',
        ":aria-pressed=\"activeSafety === item.id\"",
        ":aria-pressed=\"activeProfile === p\"",
    ):
        assert token in mcp_page, f"McpToolsPage.vue missing a11y token: {token}"

    theme_index = (ROOT / "site" / ".vitepress" / "theme" / "index.ts").read_text(encoding="utf-8")
    assert "prevAfterRouteChange" in theme_index
    assert "prevAfterRouteChange?.(to)" in theme_index


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_ensure_kb_copies_only_markdown_and_skips_symlinks(tmp_path: Path) -> None:
    src_kb = tmp_path / "kb"
    sub = src_kb / "pe-reverse" / "techniques"
    sub.mkdir(parents=True)
    (sub / "sample.md").write_text("# Sample\n", encoding="utf-8")
    (sub / "kb-index.json").write_text('{"items": []}\n', encoding="utf-8")
    (sub / "findings.jsonl").write_text("{}\n", encoding="utf-8")
    (sub / ".gitkeep").write_text("", encoding="utf-8")

    site_dir = tmp_path / "site"
    site_dir.mkdir()
    script = str(ROOT / "site" / "scripts" / "ensure-kb.mjs")

    first = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir), "--kb-source", str(src_kb)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert first.returncode == 0, first.stderr or first.stdout
    dst_sub = site_dir / "kb" / "pe-reverse" / "techniques"
    assert (dst_sub / "sample.md").is_file()
    assert not (dst_sub / "kb-index.json").exists()
    assert not (dst_sub / "findings.jsonl").exists()
    assert not (dst_sub / ".gitkeep").exists()

    # Second run is a no-op
    second = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir), "--kb-source", str(src_kb)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert second.returncode == 0, second.stderr or second.stdout
    assert "up to date" in second.stdout

    # Stray non-md file in site/kb triggers re-sync and cleanup
    stray = dst_sub / "kb-index.json"
    stray.write_text("stale", encoding="utf-8")
    third = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir), "--kb-source", str(src_kb)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert third.returncode == 0, third.stderr or third.stdout
    assert not stray.exists()
    assert (dst_sub / "sample.md").is_file()


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_gen_en_kb_stubs_handles_escaped_quotes_in_frontmatter(tmp_path: Path) -> None:
    site_dir = tmp_path / "site"
    tech_dir = site_dir / "kb" / "general" / "techniques"
    tech_dir.mkdir(parents=True)
    (tech_dir / "quoted.md").write_text(
        (
            "---\n"
            'id: "general/quoted"\n'
            'title: "带引号标题"\n'
            'title_en: "Analyzing \\"Quoted\\" Binaries"\n'
            'summary_en: "Handles \\"escaped quotes\\" and --- safely."\n'
            "---\n\n"
            "# 带引号标题\n"
        ),
        encoding="utf-8",
    )

    script = str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")
    proc = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    stub = (site_dir / "en" / "kb" / "general" / "techniques" / "quoted.md").read_text(encoding="utf-8")
    assert 'title: "Analyzing \\"Quoted\\" Binaries"' in stub
    assert 'description: "Handles \\"escaped quotes\\" and --- safely."' in stub


def test_kb_doc_audit_bidirectional_drift_and_unknown_table_tool(tmp_path: Path) -> None:
    sample = tmp_path / "demo.md"
    body_padding = "Reverse engineering evidence line.\n" * 40
    sample.write_text(
        (
            "---\n"
            'id: "general/demo"\n'
            'title: "示例 --- 标题"\n'
            'title_en: "Demo --- Title"\n'
            'summary: "包含 --- 分隔符的摘要"\n'
            'summary_en: "Summary with --- inline"\n'
            'board: "general"\n'
            'category: "methodology"\n'
            'signals: ["demo"]\n'
            'keywords: ["demo"]\n'
            'difficulty: "beginner"\n'
            'tags: ["demo"]\n'
            'language: "zh-CN"\n'
            'last_updated: "2026-12-18"\n'
            'mcp_tools: ["kb_router", "hash_file"]\n'
            "---\n\n"
            "# 示例标题\n\n"
            "## 攻击链\n\n"
            "```python\nprint('ok')\n```\n\n"
            f"{body_padding}\n"
            "## 证据与验证闭环\n\n"
            "- 记录 SHA256 与输出。\n\n"
            "## MCP 工具映射\n\n"
            "| 步骤 | MCP 工具 | 说明 |\n"
            "|---|---|---|\n"
            "| 路由 | `kb_router` | 检索知识库 |\n"
            "| 初筛 | `triage_pe` | 未写入 frontmatter |\n"
            "| 拼写错误 | `ghidra_headles_analyze` | 拼错的工具名 |\n"
        ),
        encoding="utf-8",
    )

    registered = kb_doc_audit._load_registered_mcp_tools()
    failures = kb_doc_audit.audit(sample, known_ids=frozenset({"general/demo"}), registered_mcp=registered)
    assert "malformed-frontmatter" not in failures
    assert "mcp-body-drift:hash_file" in failures
    assert "mcp-fm-drift:triage_pe" in failures
    assert "unknown-body-mcp-tool:ghidra_headles_analyze" in failures


def test_kb_decision_tree_new_tools_and_board_links() -> None:
    tree = (ROOT / "kb" / "general" / "techniques" / "methodology" / "02-toolchain-decision-tree.md").read_text(
        encoding="utf-8"
    )
    for idx in range(1, 6):
        assert not re.search(rf"-->\s*Tools{idx}\s*$", tree, re.M), f"Dangling Mermaid node Tools{idx}"
        assert f'Tools{idx}["' in tree

    new_tools = (
        "static_backend_status",
        "ida_headless_analyze",
        "static_headless_analyze",
        "dotnet_metadata",
        "dotnet_list_types",
        "dotnet_decompile_type",
        "pcap_summary",
        "pcap_extract_http",
        "wasm_info",
    )
    for tool in new_tools:
        assert tool in tree, f"{tool} missing from 02-toolchain-decision-tree.md"

    for rel in (
        "kb/pe-reverse/README.md",
        "kb/apk-reverse/README.md",
        "kb/general/README.md",
    ):
        assert "techniques/attack-network.md" in (ROOT / rel).read_text(encoding="utf-8"), rel

    assert "kb/windows/" in (ROOT / "kb" / "AI-USAGE.md").read_text(encoding="utf-8")
    assert "07-yara-sigma/" in (ROOT / "kb" / "pe-reverse" / "techniques" / "attack-network.md").read_text(
        encoding="utf-8"
    )
    gen_an = (ROOT / "kb" / "general" / "techniques" / "attack-network.md").read_text(encoding="utf-8")
    assert "hardware/" in gen_an and "radio/" in gen_an


def test_docs_and_changelog_updated() -> None:
    meta_doc = (ROOT / "docs" / "mcp-metadata-layer.md").read_text(encoding="utf-8")
    assert "evidence_ledger.py" in meta_doc
    assert "pre-push" in meta_doc
    assert "prepush_check.py" in meta_doc

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased = changelog.split("## [1.2.1]", 1)[0]
    for marker in ("IDA-first", "dotnet_metadata", "demo_walkthrough.py", "ops"):
        assert marker in unreleased, f"CHANGELOG [Unreleased] missing {marker}"


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_p1_site_config_scripts_and_components(tmp_path: Path) -> None:
    config = (ROOT / "site" / ".vitepress" / "config.mts").read_text(encoding="utf-8")
    assert "cleanUrls: true" in config
    assert r"[ \t]*\r?$/gm" in config
    assert "path === base || path.indexOf(base + '/') === 0" in config
    assert "'en/404'" in config

    theme_index = (ROOT / "site" / ".vitepress" / "theme" / "index.ts").read_text(encoding="utf-8")
    assert "to === rawBase || to.startsWith(rawBase + '/')" in theme_index

    page_404 = (ROOT / "site" / "404.md").read_text(encoding="utf-8")
    assert "path === rawBase || path.startsWith(rawBase + '/')" in page_404

    mcp_page = (ROOT / "site" / ".vitepress" / "theme" / "McpToolsPage.vue").read_text(encoding="utf-8")
    assert "const pruningProfileCount = profileOrder.length - 1" in mcp_page
    assert "{{ pruningProfileCount }}" in mcp_page

    homepage = (ROOT / "site" / ".vitepress" / "theme" / "HomePage.vue").read_text(encoding="utf-8")
    assert "flex-shrink: 0" in homepage
    assert "copyAnnouncement.value = ''" in homepage

    # ensure-kb.mjs exits cleanly without deleting existing site/kb when --kb-source is missing
    site_dir = tmp_path / "site"
    existing_kb = site_dir / "kb" / "existing.md"
    existing_kb.parent.mkdir(parents=True)
    existing_kb.write_text("# Keep Me\n", encoding="utf-8")
    ensure_script = str(ROOT / "site" / "scripts" / "ensure-kb.mjs")
    bad_src = subprocess.run(
        [NODE_BIN, ensure_script, "--site-dir", str(site_dir), "--kb-source", str(tmp_path / "missing-kb")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert bad_src.returncode != 0
    assert existing_kb.is_file()

    # gen-en-kb-stubs.mjs handles UTF-8 BOM and summary_en: >+
    bom_doc = site_dir / "kb" / "bom-test.md"
    bom_doc.write_bytes(
        "\ufeff---\r\ntitle_en: BOM Title\r\nsummary_en: >+\r\n  Line one\r\n  Line two\r\n---\r\n# Body\r\n".encode("utf-8")
    )
    stub_script = str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")
    stub_proc = subprocess.run(
        [NODE_BIN, stub_script, "--site-dir", str(site_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert stub_proc.returncode == 0, stub_proc.stderr or stub_proc.stdout
    stub_text = (site_dir / "en" / "kb" / "bom-test.md").read_text(encoding="utf-8")
    assert 'title: "BOM Title"' in stub_text
    assert 'description: "Line one Line two"' in stub_text


def test_kb_doc_audit_handles_whitespace_links_query_strings_and_scalar_fm_lists(tmp_path: Path) -> None:
    target = tmp_path / "target.md"
    target.write_text("# Target\n", encoding="utf-8")
    doc = tmp_path / "doc.md"
    assert kb_doc_audit.local_link_errors(doc, "[blank](   )\n[qs](target.md?v=1)\n") == []

    body_padding = "Reverse engineering evidence line.\n" * 40
    doc.write_text(
        (
            "---\n"
            'id: "general/scalar"\n'
            'title: "标量测试"\n'
            'title_en: "Scalar Test"\n'
            'summary: "摘要"\n'
            'summary_en: "Summary"\n'
            'board: "general"\n'
            'category: "methodology"\n'
            'signals: ["scalar"]\n'
            'keywords: ["scalar"]\n'
            'difficulty: "beginner"\n'
            'tags: ["scalar"]\n'
            'language: "zh-CN"\n'
            'last_updated: "2026-12-24"\n'
            'related_articles: "general/other"\n'
            'mcp_tools: "kb_router"\n'
            "---\n\n"
            "# 标题\n\n"
            "## 攻击链\n\n"
            "```python\nprint('ok')\n```\n\n"
            f"{body_padding}\n"
            "## 证据与验证闭环\n\n"
            "- 验证输出。\n\n"
            "## MCP 工具映射\n\n"
            "| 步骤 | MCP 工具 | 说明 |\n"
            "|---|---|---|\n"
            "| 路由 | `kb_router` | 检索 |\n"
        ),
        encoding="utf-8",
    )
    registered = kb_doc_audit._load_registered_mcp_tools()
    failures = kb_doc_audit.audit(doc, known_ids=frozenset({"general/scalar"}), registered_mcp=registered)
    assert "fm-invalid-type:related_articles" in failures
    assert "fm-invalid-type:mcp_tools" in failures

