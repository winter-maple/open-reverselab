"""P2 behavioral and contract tests for VitePress site scripts, config, HomePage, and synced docs."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NODE_BIN = shutil.which("node")


def _make_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a directory symlink (POSIX) or NTFS junction (Windows, no admin required)."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
    else:
        os.symlink(target_path, link_path, target_is_directory=True)


def _remove_dir_link(link_path: Path) -> None:
    if not link_path.exists() and not link_path.is_symlink():
        return
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "rmdir", str(link_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
    else:
        link_path.unlink(missing_ok=True)


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_gen_en_kb_stubs_empty_yaml_keys_do_not_swallow_next_line(tmp_path: Path) -> None:
    """Empty title_en:/summary_en: must never cross newlines and swallow the following YAML key."""
    site_dir = tmp_path / "site"
    tech_dir = site_dir / "kb" / "ctf-website" / "techniques"
    tech_dir.mkdir(parents=True)

    (tech_dir / "empty-title.md").write_text(
        (
            "---\n"
            'title: "中文标题"\n'
            "title_en:\n"
            'summary_en: "Valid English summary"\n'
            'board: "ctf-website"\n'
            "---\n\n# Empty Title\n"
        ),
        encoding="utf-8",
    )
    (tech_dir / "empty-summary.md").write_text(
        (
            "---\n"
            'title_en: "Clean Title"\n'
            "summary_en:\n"
            'board: "ctf-website"\n'
            "---\n\n# Empty Summary\n"
        ),
        encoding="utf-8",
    )
    (tech_dir / "empty-block-summary.md").write_text(
        (
            "---\n"
            'title_en: "Block Scalar Empty"\n'
            "summary_en: >\n"
            'board: "ctf-website"\n'
            "---\n\n# Empty Block\n"
        ),
        encoding="utf-8",
    )
    (tech_dir / "both-empty-spaces.md").write_text(
        (
            "---\n"
            "title_en:   \n"
            "summary_en:   \n"
            'board: "ctf-website"\n'
            "---\n\n# Both Empty\n"
        ),
        encoding="utf-8",
    )
    (tech_dir / "valid-multiline.md").write_text(
        (
            "---\n"
            'title_en: "Multiline Valid"\n'
            "summary_en: >\n"
            "  First line of summary\n"
            "  second line of summary.\n"
            'board: "ctf-website"\n'
            "---\n\n# Multiline\n"
        ),
        encoding="utf-8",
    )

    script = str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")
    proc = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    en_tech = site_dir / "en" / "kb" / "ctf-website" / "techniques"

    empty_title_stub = (en_tech / "empty-title.md").read_text(encoding="utf-8")
    assert "title:" not in empty_title_stub
    assert 'description: "Valid English summary"' in empty_title_stub

    empty_summary_stub = (en_tech / "empty-summary.md").read_text(encoding="utf-8")
    assert 'title: "Clean Title"' in empty_summary_stub
    assert "description:" not in empty_summary_stub
    assert "board:" not in empty_summary_stub

    empty_block_stub = (en_tech / "empty-block-summary.md").read_text(encoding="utf-8")
    assert 'title: "Block Scalar Empty"' in empty_block_stub
    assert "description:" not in empty_block_stub
    assert '">"' not in empty_block_stub

    both_empty_stub = (en_tech / "both-empty-spaces.md").read_text(encoding="utf-8")
    assert both_empty_stub == "<!-- @include: @/kb/ctf-website/techniques/both-empty-spaces.md -->\n"

    multiline_stub = (en_tech / "valid-multiline.md").read_text(encoding="utf-8")
    assert 'title: "Multiline Valid"' in multiline_stub
    assert 'description: "First line of summary second line of summary."' in multiline_stub


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_gen_en_kb_stubs_refuses_symlink_or_junction_en_kb_dir(tmp_path: Path) -> None:
    """gen-en-kb-stubs.mjs must fail closed when en/, en/kb/, or nested target dirs are symlinks/junctions."""
    script = str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")

    # Case 1: site/en/kb is itself a symlink/junction pointing outside
    site1 = tmp_path / "site1"
    outside1 = tmp_path / "outside1"
    outside1.mkdir()
    sentinel1 = outside1 / "keep.txt"
    sentinel1.write_text("DO_NOT_DELETE", encoding="utf-8")
    (site1 / "kb" / "ctf-website").mkdir(parents=True)
    (site1 / "kb" / "ctf-website" / "README.md").write_text("# KB\n", encoding="utf-8")

    en_kb_link = site1 / "en" / "kb"
    _make_dir_link(en_kb_link, outside1)
    try:
        proc = subprocess.run(
            [NODE_BIN, script, "--site-dir", str(site1)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert proc.returncode != 0, "expected failure when en/kb is a symlink/junction"
        assert "symlink/reparse" in (proc.stderr + proc.stdout).lower()
        assert sentinel1.read_text(encoding="utf-8") == "DO_NOT_DELETE"
        assert not (outside1 / "ctf-website").exists()
    finally:
        _remove_dir_link(en_kb_link)

    # Case 2: site/en itself is a symlink/junction pointing outside
    site2 = tmp_path / "site2"
    outside2 = tmp_path / "outside2"
    outside2.mkdir()
    (site2 / "kb" / "ctf-website").mkdir(parents=True)
    (site2 / "kb" / "ctf-website" / "README.md").write_text("# KB\n", encoding="utf-8")
    en_link = site2 / "en"
    _make_dir_link(en_link, outside2)
    try:
        proc2 = subprocess.run(
            [NODE_BIN, script, "--site-dir", str(site2)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert proc2.returncode != 0, "expected failure when en/ is a symlink/junction"
        assert "symlink/reparse" in (proc2.stderr + proc2.stdout).lower()
        assert not (outside2 / "kb").exists()
    finally:
        _remove_dir_link(en_link)

    # Case 3: nested subdirectory under site/en/kb is a symlink/junction
    site3 = tmp_path / "site3"
    outside3 = tmp_path / "outside3"
    outside3.mkdir()
    (site3 / "kb" / "ctf-website").mkdir(parents=True)
    (site3 / "kb" / "ctf-website" / "README.md").write_text("# KB\n", encoding="utf-8")
    nested_link = site3 / "en" / "kb" / "ctf-website"
    _make_dir_link(nested_link, outside3)
    try:
        proc3 = subprocess.run(
            [NODE_BIN, script, "--site-dir", str(site3)],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert proc3.returncode != 0, "expected failure when nested en/kb subdir is a symlink/junction"
        assert "symlink/reparse" in (proc3.stderr + proc3.stdout).lower()
        assert not (outside3 / "README.md").exists()
    finally:
        _remove_dir_link(nested_link)


def _build_synthetic_dist(
    tmp_path: Path,
    *,
    base_prefix: str = "/",
    site_url: str = "https://site.example/open-reverselab",
    kb_count: int = 200,
) -> tuple[Path, Path]:
    """Copy real verify-links.mjs into an isolated tmp site tree with a valid synthetic dist."""
    site_dir = tmp_path / "site"
    scripts_dir = site_dir / "scripts"
    dist_dir = site_dir / ".vitepress" / "dist"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    verify_script = scripts_dir / "verify-links.mjs"
    shutil.copyfile(ROOT / "site" / "scripts" / "verify-links.mjs", verify_script)

    zh_kb_dir = dist_dir / "kb" / "ctf-website"
    en_kb_dir = dist_dir / "en" / "kb" / "ctf-website"
    zh_kb_dir.mkdir(parents=True, exist_ok=True)
    en_kb_dir.mkdir(parents=True, exist_ok=True)

    url_entries: list[str] = [
        f"<url><loc>{site_url}/</loc></url>",
        f"<url><loc>{site_url}/en/</loc></url>",
    ]
    for i in range(kb_count):
        slug = f"article-{i:03d}"
        (zh_kb_dir / f"{slug}.html").write_text(
            f'<!doctype html><html><body><h1>Article {i}</h1><a href="{base_prefix}">Home</a></body></html>\n',
            encoding="utf-8",
        )
        (en_kb_dir / f"{slug}.html").write_text(
            f'<!doctype html><html><body><h1>Article {i} EN</h1><a href="{base_prefix}en/">Home</a></body></html>\n',
            encoding="utf-8",
        )
        url_entries.append(f"<url><loc>{site_url}/kb/ctf-website/{slug}</loc></url>")
        url_entries.append(f"<url><loc>{site_url}/en/kb/ctf-website/{slug}</loc></url>")

    (dist_dir / "index.html").write_text(
        f'<!doctype html><html><body><h1>Home</h1><a href="{base_prefix}kb/ctf-website/article-000">First</a></body></html>\n',
        encoding="utf-8",
    )
    (dist_dir / "en" / "index.html").write_text(
        f'<!doctype html><html><body><h1>Home EN</h1><a href="{base_prefix}en/kb/ctf-website/article-000">First</a></body></html>\n',
        encoding="utf-8",
    )
    (dist_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?><urlset>\n' + "\n".join(url_entries) + "\n</urlset>\n",
        encoding="utf-8",
    )
    return verify_script, dist_dir


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_verify_links_behavior_clean_subpath_broken_links_and_sitemap(tmp_path: Path) -> None:
    """Behavioral tests for site/scripts/verify-links.mjs across root, subpath, broken links, and sitemap."""
    site_url = "https://site.example/open-reverselab"

    # 1) Clean root '/' dist passes
    root_dir = tmp_path / "case_root"
    verify_script, dist_dir = _build_synthetic_dist(root_dir, base_prefix="/", site_url=site_url)
    env = {**os.environ, "VITEPRESS_BASE": "/", "VITEPRESS_SITE_URL": site_url}
    ok_proc = subprocess.run(
        [NODE_BIN, str(verify_script)],
        cwd=str(root_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr or ok_proc.stdout
    assert "no missing targets" in ok_proc.stdout
    assert "200 KB pages" in ok_proc.stdout

    # 2) Clean sub-path '/open-reverselab/' dist passes
    sub_dir = tmp_path / "case_sub"
    sub_script, sub_dist = _build_synthetic_dist(sub_dir, base_prefix="/open-reverselab/", site_url=site_url)
    sub_env = {**os.environ, "VITEPRESS_BASE": "/open-reverselab/", "VITEPRESS_SITE_URL": site_url}
    sub_proc = subprocess.run(
        [NODE_BIN, str(sub_script)],
        cwd=str(sub_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert sub_proc.returncode == 0, sub_proc.stderr or sub_proc.stdout
    assert "no missing targets" in sub_proc.stdout

    # 3) Link outside site base on sub-path build fails
    (sub_dist / "index.html").write_text(
        '<!doctype html><html><body><h1>Home</h1><a href="/wrong-prefix/page">Bad</a></body></html>\n',
        encoding="utf-8",
    )
    outside_proc = subprocess.run(
        [NODE_BIN, str(sub_script)],
        cwd=str(sub_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert outside_proc.returncode != 0
    assert "outside site base" in (outside_proc.stderr + outside_proc.stdout)

    # 4) Broken internal link fails loudly
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><body><h1>Home</h1><a href="/kb/ctf-website/missing-page">Broken</a></body></html>\n',
        encoding="utf-8",
    )
    broken_proc = subprocess.run(
        [NODE_BIN, str(verify_script)],
        cwd=str(root_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert broken_proc.returncode != 0
    assert "missing-page" in (broken_proc.stderr + broken_proc.stdout)

    # 5) Malformed percent-encoding fails loudly
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><body><h1>Home</h1><a href="/%E0%A4%A">Malformed</a></body></html>\n',
        encoding="utf-8",
    )
    pct_proc = subprocess.run(
        [NODE_BIN, str(verify_script)],
        cwd=str(root_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert pct_proc.returncode != 0
    assert "malformed percent-encoding" in (pct_proc.stderr + pct_proc.stdout)

    # Restore valid index.html, then test missing English KB page detection
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><body><h1>Home</h1><a href="/kb/ctf-website/article-000">First</a></body></html>\n',
        encoding="utf-8",
    )
    en_article = dist_dir / "en" / "kb" / "ctf-website" / "article-001.html"
    en_backup = en_article.read_text(encoding="utf-8")
    en_article.unlink()
    missing_en_proc = subprocess.run(
        [NODE_BIN, str(verify_script)],
        cwd=str(root_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert missing_en_proc.returncode != 0
    assert "Missing English KB page" in (missing_en_proc.stderr + missing_en_proc.stdout)
    en_article.write_text(en_backup, encoding="utf-8")

    # 6) Sitemap indexing 404.html fails loudly
    sitemap_path = dist_dir / "sitemap.xml"
    sitemap_orig = sitemap_path.read_text(encoding="utf-8")
    sitemap_path.write_text(
        sitemap_orig.replace("</urlset>", f"<url><loc>{site_url}/404.html</loc></url></urlset>"),
        encoding="utf-8",
    )
    sm_proc = subprocess.run(
        [NODE_BIN, str(verify_script)],
        cwd=str(root_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert sm_proc.returncode != 0
    assert "404" in (sm_proc.stderr + sm_proc.stdout)


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_vitepress_config_derives_kb_descriptions_and_preserves_frontmatter_head() -> None:
    """config.mts must index fm.summary, populate zh KB meta descriptions, and preserve frontmatter head."""
    config_text = (ROOT / "site" / ".vitepress" / "config.mts").read_text(encoding="utf-8")
    assert "fm.summary" in config_text
    assert re.search(r"\[fm\.title,\s*fm\.title_en,\s*fm\.description,\s*fm\.summary,\s*fm\.summary_en\]", config_text)
    assert "transformPageData(pageData)" in config_text
    assert "hasHeadTag(fmHead, 'meta', 'property', 'og:title')" in config_text
    assert "hasHeadTag(fmHead, 'meta', 'property', 'og:description')" in config_text
    assert "hasHeadTag(fmHead, 'meta', 'name', 'description')" in config_text

    # Execute derivePageDescription & hasHeadTag directly in Node (stripped of TS annotations)
    node_check = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[1], 'utf8');

function extractFn(name) {
  const re = new RegExp(`function ${name}\\([\\s\\S]*?\\n\\}`, 'm');
  const m = re.exec(src);
  assert.ok(m, `missing ${name}`);
  return m[0]
    .replace(/\??:\s*Record<string,\s*unknown>/g, '')
    .replace(/\??:\s*(?:string|boolean|unknown)/g, '')
    .replace(/\s+as\s+Record<string,\s*unknown>/g, '');
}

const helpers = vm.runInNewContext(
  extractFn('derivePageDescription') + '\n' + extractFn('hasHeadTag') + '\n({ derivePageDescription, hasHeadTag })'
);

// Chinese KB article with only fm.summary gets its summary (not empty fallback to homepage)
assert.strictEqual(
  helpers.derivePageDescription({ summary: '  Line 1\n  Line 2  ' }, false, 'T', 'kb/ctf-website/techniques/a.md', ''),
  'Line 1 Line 2'
);
// English KB article prefers fm.summary_en over fm.summary
assert.strictEqual(
  helpers.derivePageDescription(
    { summary: '中文摘要', summary_en: 'English summary' },
    true,
    'T',
    'en/kb/ctf-website/techniques/a.md',
    ''
  ),
  'English summary'
);
// KB landing page without summary/description synthesizes title-based description
assert.strictEqual(
  helpers.derivePageDescription({}, false, 'Web 攻击网', 'kb/ctf-website/techniques/attack-network.md', ''),
  'Web 攻击网 — ReverseLab 逆向工程知识库。'
);
assert.strictEqual(
  helpers.derivePageDescription({}, true, 'Web Attack Network', 'en/kb/ctf-website/techniques/attack-network.md', ''),
  'Web Attack Network — ReverseLab Knowledge Base.'
);
// Frontmatter head detection prevents overwriting en/index.md & en/mcp-tools.md og tags
const enIndexHead = [
  ['meta', { property: 'og:locale', content: 'en_US' }],
  ['meta', { property: 'og:title', content: 'Open-ReverseLab — AI Reverse Engineering Agent & MCP Lab' }],
  ['meta', { property: 'og:description', content: 'Custom EN index OG description' }],
];
assert.strictEqual(helpers.hasHeadTag(enIndexHead, 'meta', 'property', 'og:title'), true);
assert.strictEqual(helpers.hasHeadTag(enIndexHead, 'meta', 'property', 'og:description'), true);
assert.strictEqual(helpers.hasHeadTag(enIndexHead, 'link', 'rel', 'canonical'), false);
console.log('CONFIG_HELPERS_OK');
"""
    proc = subprocess.run(
        [NODE_BIN, "-e", node_check, str(ROOT / "site" / ".vitepress" / "config.mts")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "CONFIG_HELPERS_OK" in proc.stdout


def test_homepage_vue_accessibility_responsive_header_and_windows_card() -> None:
    """HomePage.vue fixes repeated aria-live copy announcements, narrow-screen header wrap, and Windows 0 categories."""
    vue = (ROOT / "site" / ".vitepress" / "theme" / "HomePage.vue").read_text(encoding="utf-8")
    boards_path = ROOT / "site" / ".vitepress" / "boards.json"

    # 1) Repeated copy aria-live uses rAF + setTimeout with onBeforeUnmount cleanup (no queueMicrotask)
    assert "queueMicrotask" not in vue
    assert "requestAnimationFrame" in vue
    assert "cancelAnimationFrame" in vue
    assert "onBeforeUnmount" in vue
    assert 'aria-live="polite"' in vue
    assert 'aria-atomic="true"' in vue

    # 2) Narrow-screen terminal header wraps instead of clipping copy/tab buttons
    header_css = re.search(r"\.rl-terminal-header\s*\{[^}]*\}", vue)
    buttons_css = re.search(r"\.rl-terminal-buttons\s*\{[^}]*\}", vue)
    copy_css = re.search(r"\.rl-copy-btn\s*\{[^}]*\}", vue)
    assert header_css and "flex-wrap: wrap" in header_css.group(0) and "gap:" in header_css.group(0)
    assert buttons_css and "flex-wrap: wrap" in buttons_css.group(0)
    assert copy_css and "flex-shrink: 0" in copy_css.group(0) and "margin-inline-start: auto" in copy_css.group(0)

    # 3) Windows card (categories === 0) must not display "0 类技术" / "0 Categories"
    win_tech = ROOT / "kb" / "windows" / "techniques"
    assert [p for p in win_tech.iterdir() if p.is_dir()] == []
    assert (
        len([p for p in win_tech.glob("*.md") if p.name.lower() not in {"readme.md", "attack-network.md"}]) >= 1
    )
    if boards_path.is_file():
        boards = json.loads(boards_path.read_text(encoding="utf-8"))
        assert boards["windows"]["categories"] == 0
        assert boards["windows"]["articles"] >= 1
    assert 'v-if="boardList[b].categories > 0"' in vue


def test_docs_sync_fleet_termination_ai_usage_and_usage_gates() -> None:
    """Docs stay aligned with ctf-24h-fleet.js termination, real tool dirs, pre-push gate, and test counts."""
    orch = (ROOT / "kb" / "ctf-website" / "techniques" / "00-workflow" / "24h-loop-orchestration.md").read_text(
        encoding="utf-8"
    )
    assert "ctf-24h-fleet.js" in orch
    assert "混合终止态" in orch
    assert "全部 DONE -> `DONE`" not in orch

    ai_usage = (ROOT / "AI-USAGE.md").read_text(encoding="utf-8")
    assert "`tools/general/`" not in ai_usage
    assert "`tools/common/`" in ai_usage
    assert "`tools/ai-tool-registry.json`" in ai_usage

    usage = (ROOT / "USAGE.md").read_text(encoding="utf-8")
    assert "prepush_check.py" in usage
    assert "pre-push" in usage
    assert "560+ 测试" not in usage
    assert "900+ 测试" in usage
