"""site/ 页面的 frontmatter 必须是合法 YAML。

vitepress build 在 frontmatter 解析失败时会直接终止整站构建：
`site/en/index.md` 的 og:description 值里含未加引号的 ": "，YAML 把它当成映射
分隔符，导致构建长期失败（release-check 不跑站点构建，所以一直没被发现）。
这里用与 VitePress 相同的 YAML 语义做前置校验。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml", reason="校验 frontmatter 需要 pyyaml")


ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
FRONTMATTER_RE = re.compile(
    r"\A\ufeff?[ \t]*\n*---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)",
    re.S,
)


def site_pages() -> list[Path]:
    """site/ 下真正的页面：排除 node_modules 与构建时拷进来的 kb/ 副本。"""
    pages = []
    for path in SITE.rglob("*.md"):
        parts = path.relative_to(SITE).parts
        if "node_modules" in parts or "kb" in parts:
            continue
        pages.append(path)
    return sorted(pages)


def test_site_pages_are_discovered():
    """防止下面的校验因为扫不到文件而空转通过。

    site/ 下真正的页面只有个位数（构建时拷进来的 site/kb/ 是 KB 文章副本，已排除）。
    """
    pages = site_pages()
    names = {p.relative_to(SITE).as_posix() for p in pages}

    assert len(pages) >= 5
    assert {"index.md", "en/index.md", "404.md"} <= names


def test_site_frontmatter_is_valid_yaml():
    invalid: list[tuple[str, str]] = []

    for page in site_pages():
        text = page.read_text(encoding="utf-8")
        if not re.match(r"\A\ufeff?[ \t]*\n*---[ \t]*(?:\r?\n|\Z)", text):
            continue
        match = FRONTMATTER_RE.match(text)
        if not match:
            invalid.append((page.relative_to(ROOT).as_posix(), "unclosed frontmatter block"))
            continue
        try:
            parsed = yaml.safe_load(match.group(1))
            if not isinstance(parsed, dict):
                invalid.append((page.relative_to(ROOT).as_posix(), "frontmatter must be a YAML mapping"))
        except yaml.YAMLError as exc:
            invalid.append((page.relative_to(ROOT).as_posix(), str(exc).splitlines()[0]))

    assert not invalid, f"frontmatter 会让 vitepress build 失败: {invalid}"
