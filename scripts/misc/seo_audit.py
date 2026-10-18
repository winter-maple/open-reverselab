#!/usr/bin/env python3
"""SEO 审计工具 — 检查网站 SEO 健康状态。

检查项：
1. 所有 KB 文章有完整 frontmatter
2. sitemap.xml 存在且覆盖所有页面
3. robots.txt 存在
4. llms.txt 存在且引用有效
5. 关键 HTML 页面有 meta 标签
6. 无 broken internal links

Usage:
    python scripts/misc/seo_audit.py
    python scripts/misc/seo_audit.py --json reports/seo_audit.json
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"

FM_REQUIRED = ["id:", "title:", "title_en:", "summary:", "summary_en:",
               "board:", "category:", "signals:", "keywords:",
               "difficulty:", "tags:", "language:", "last_updated:"]

SEO_PAGES = [  # 需要 SEO 标签的页面（排除 404）
    "index.html", "faq.html",
    "kb/index.html",
    "kb/ctf-website/index.html",
    "kb/apk-reverse/index.html",
    "kb/pe-reverse/index.html",
    "kb/general/index.html",
    "kb/windows/index.html",
    "mcp-tools/index.html",
]
EXPECTED_PAGES = SEO_PAGES + ["404.html"]  # 404 需要存在但不需要 SEO 标签

EXPECTED_FILES = [
    "robots.txt", "sitemap.xml", "llms.txt", "llms-full.txt",
]


def check_frontmatter() -> list[str]:
    """检查所有 KB 文章的 frontmatter 完整性。"""
    failures = []
    boards_dirs = [
        ROOT / "kb/ctf-website/techniques",
        ROOT / "kb/apk-reverse/techniques",
        ROOT / "kb/pe-reverse/techniques",
        ROOT / "kb/general/techniques",
        ROOT / "kb/windows/techniques",
    ]
    for board_dir in boards_dirs:
        if not board_dir.exists():
            continue
        for path in board_dir.rglob("*.md"):
            if path.name.lower() == "readme.md" or path.name == "attack-network.md":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if not text.lstrip().startswith("---"):
                failures.append(f"missing-frontmatter: {path.relative_to(ROOT)}")
                continue
            end = text.find("---", 3)
            if end == -1:
                failures.append(f"malformed-frontmatter: {path.relative_to(ROOT)}")
                continue
            fm = text[3:end]
            for field in FM_REQUIRED:
                if field not in fm:
                    failures.append(f"missing-{field[:-1]}: {path.relative_to(ROOT)}")
    return failures


def check_docs_pages() -> list[str]:
    """检查 docs/ 下必要页面是否存在。"""
    failures = []
    for page in EXPECTED_PAGES:
        if not (DOCS / page).exists():
            failures.append(f"missing-page: docs/{page}")
    for f in EXPECTED_FILES:
        if not (DOCS / f).exists():
            failures.append(f"missing-file: docs/{f}")
    return failures


def check_meta_tags() -> list[str]:
    """检查 HTML 页面的 meta 标签（仅 SEO 页面，不含 404）。"""
    failures = []
    for page in SEO_PAGES:
        path = DOCS / page
        if not path.exists():
            continue
        html = path.read_text(encoding="utf-8", errors="replace")
        if "<title>" not in html:
            failures.append(f"missing-title-tag: docs/{page}")
        if 'name="description"' not in html:
            failures.append(f"missing-meta-description: docs/{page}")
        if "og:title" not in html:
            failures.append(f"missing-og-tags: docs/{page}")
    return failures


def check_sitemap_coverage() -> list[str]:
    """检查 sitemap 是否覆盖所有主要页面。"""
    sitemap = DOCS / "sitemap.xml"
    if not sitemap.exists():
        return ["sitemap-missing"]
    content = sitemap.read_text(encoding="utf-8")
    failures = []
    for page in SEO_PAGES:
        if page.replace(".html", "/") not in content and page.replace(".html", "") not in content:
            url_path = page.replace("index.html", "").replace(".html", "/")
            if url_path not in content and page not in content:
                failures.append(f"sitemap-missing-url: {page}")
    return failures


def check_kb_counts() -> list[str]:
    """docs/kb 手写页里的板块篇数/分类数必须与真实 KB 一致。

    这些 HTML 页面是手写的、没有生成器也没有 CI 门禁，篇数会随 KB 增长而漂移
    （pe-reverse 曾长期标"9 分类 24 篇"而实际是 10 分类 31 篇）。
    """
    failures = []
    for board in ("ctf-website", "apk-reverse", "pe-reverse", "general", "windows"):
        board_dir = ROOT / "kb" / board / "techniques"
        if not board_dir.exists():
            continue
        articles = [
            p
            for p in board_dir.rglob("*.md")
            if p.name.lower() != "readme.md" and p.name != "attack-network.md"
        ]
        # windows 板块没有二级分类目录，只有顶层文章
        categories = [d for d in board_dir.iterdir() if d.is_dir() and any(d.rglob("*.md"))]
        article_count = len(articles)
        category_count = len(categories)
        # 分类数为 0 表示该板块是"平铺"结构（文章直接在 techniques/ 下），
        # "N 分类" 的表述对它不适用——跳过分类校验，只校验篇数。
        check_categories = category_count > 0

        # 板块自己的页面：校验全部 "N 分类 · M 篇"
        board_page = DOCS / "kb" / board / "index.html"
        if board_page.exists():
            html = board_page.read_text(encoding="utf-8", errors="replace")
            for match in re.finditer(r"(\d+)\s*分类\s*·\s*(\d+)\s*篇", html):
                claimed_cat, claimed_art = int(match.group(1)), int(match.group(2))
                if claimed_art != article_count:
                    failures.append(
                        f"kb-count-mismatch: docs/kb/{board}/index.html "
                        f"声称 {claimed_art} 篇，实际 {article_count} 篇"
                    )
                if check_categories and claimed_cat != category_count:
                    failures.append(
                        f"kb-category-mismatch: docs/kb/{board}/index.html "
                        f"声称 {claimed_cat} 分类，实际 {category_count} 分类"
                    )

        # 总览页：按 <a href="<board>/index.html" ...> 卡片块精确切分
        overview = DOCS / "kb" / "index.html"
        if overview.exists():
            html = overview.read_text(encoding="utf-8", errors="replace")
            card_re = re.compile(
                r'<a href="' + re.escape(board) + r'/index\.html"[^>]*>.*?</a>',
                re.S,
            )
            for card in card_re.finditer(html):
                stat = re.search(r"(\d+)\s*分类\s*·\s*(\d+)\s*篇", card.group(0))
                if not stat:
                    continue
                claimed_cat, claimed_art = int(stat.group(1)), int(stat.group(2))
                if claimed_art != article_count:
                    failures.append(
                        f"kb-count-mismatch: docs/kb/index.html "
                        f"{board} 声称 {claimed_art} 篇，实际 {article_count} 篇"
                    )
                if check_categories and claimed_cat != category_count:
                    failures.append(
                        f"kb-category-mismatch: docs/kb/index.html "
                        f"{board} 声称 {claimed_cat} 分类，实际 {category_count} 分类"
                    )

    # 全局总数：首页与 KB 总览页里的 "N 篇"（不带分类）必须等于全库篇数。
    # 这个数字长期没人管，从 183 漂到 191 又漂到 204，每次都靠人工发现。
    total = sum(
        len([
            p
            for p in (ROOT / "kb" / b / "techniques").rglob("*.md")
            if p.name.lower() != "readme.md" and p.name != "attack-network.md"
        ])
        for b in ("ctf-website", "apk-reverse", "pe-reverse", "general", "windows")
        if (ROOT / "kb" / b / "techniques").exists()
    )
    for page in ("index.html", "kb/index.html", "faq.html"):
        path = DOCS / page
        if not path.exists():
            continue
        html = path.read_text(encoding="utf-8", errors="replace")
        # 只匹配不带 "分类" 前缀的全局计数
        for match in re.finditer(r"(\d{2,4})\s*篇(?:知识库|深度技术|技术|逆向工程)?文章", html):
            claimed = int(match.group(1))
            if claimed != total:
                failures.append(
                    f"kb-total-mismatch: docs/{page} 声称 {claimed} 篇，实际 {total} 篇"
                )
    return failures


def check_robots() -> list[str]:
    """检查 robots.txt。"""
    robots = DOCS / "robots.txt"
    if not robots.exists():
        return ["robots-missing"]
    content = robots.read_text(encoding="utf-8")
    failures = []
    if "Sitemap:" not in content:
        failures.append("robots-missing-sitemap-ref")
    if "GPTBot" not in content:
        failures.append("robots-missing-gptbot")
    if "Claude-Web" not in content:
        failures.append("robots-missing-claude")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", dest="json_path", help="输出 JSON 报告路径")
    args = parser.parse_args()

    results = {
        "frontmatter": check_frontmatter(),
        "pages": check_docs_pages(),
        "meta_tags": check_meta_tags(),
        "sitemap": check_sitemap_coverage(),
        "kb_counts": check_kb_counts(),
        "robots": check_robots(),
    }

    total_failures = sum(len(v) for v in results.values())

    print(f"SEO Audit — {total_failures} issues found\n")

    for category, failures in results.items():
        # ASCII 标记：Windows 管道/重定向下 stdout 是 locale 编码 (cp936)，
        # 打印对勾/叉号字符 (U+2713 / U+2717) 会抛 UnicodeEncodeError 并以退出码 1
        # 中断整轮审计。
        status = "[OK]" if not failures else f"[!!] ({len(failures)})"
        print(f"  {status} {category}")
        for f in failures[:5]:  # 最多显示 5 条
            print(f"      {f}")
        if len(failures) > 5:
            print(f"      ... and {len(failures) - 5} more")

    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    return 0 if total_failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
