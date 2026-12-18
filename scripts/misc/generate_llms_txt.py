#!/usr/bin/env python3
"""生成 llms.txt (紧凑索引) 和 llms-full.txt (全文聚合) 供 LLM 爬虫使用。

llms.txt: 项目简介 + 每篇文章一行 (标题 + URL + 摘要)
llms-full.txt: 所有 KB 文章正文聚合，去隐私/案例内容

产物直接写进 `site/public/`：VitePress 构建时把该目录原样拷到 dist 根，
所以 llms.txt 与 llms-full.txt 会随站点一起发布。此前它们写在 `docs/`，
而 `docs/` 早已不是部署源——线上 /llms.txt 一直是 404。

Usage:
    python scripts/misc/generate_llms_txt.py              # 生成两个文件到 site/public/
    python scripts/misc/generate_llms_txt.py --check      # 检查是否过期
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime, UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARD_META, KB_BOARDS, kb_board_dirs  # noqa: E402
from reverselab_core.frontmatter import parse_frontmatter, strip_frontmatter  # noqa: E402

PUBLIC = ROOT / "site" / "public"

# 站点的 canonical 域名与 config.mts 的 sitemap.hostname 保持一致。
# VitePress 生成的页面 URL 是 `<path>.html` 或 `<path>`（无尾斜杠），
# 这里必须给 LLM 爬虫可直接 200 的地址，否则 llms.txt 里的链接全是 308/404。
DEFAULT_SITE = "https://winter-maple.github.io/open-reverselab"
SITE = (os.environ.get("VITEPRESS_SITE_URL") or DEFAULT_SITE).strip().rstrip("/") or DEFAULT_SITE
BOARDS = kb_board_dirs(ROOT)
BOARD_NAMES = {board: KB_BOARD_META[board]["llms_name"] for board in KB_BOARDS}


def _resolve_site_url() -> str:
    env_url = os.environ.get("VITEPRESS_SITE_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    return SITE.rstrip("/") or DEFAULT_SITE


def _strip_frontmatter(text: str) -> str:
    return strip_frontmatter(text)


def _get_frontmatter_field(text: str, field: str) -> str:
    """从 frontmatter 中提取字段值，支持单行值、单双引号与 `>`/`|` 块标量。"""
    fm = parse_frontmatter(text)
    raw = fm.get(field)
    if raw is None:
        return ""
    if isinstance(raw, list):
        return ", ".join(str(item).strip() for item in raw if str(item).strip())
    return " ".join(str(raw).split())


def _is_ascii_word(ch: str) -> bool:
    return bool(ch) and ch.isascii() and (ch.isalnum() or ch == "_")


def _truncate_summary(summary: str, max_len: int = 200) -> str:
    """按词边界截断摘要并附带省略号 `…`，避免在英文单词中间截断。"""
    clean = " ".join(summary.split())
    if len(clean) <= max_len:
        return clean
    budget = max(1, max_len - 1)
    prefix = clean[:budget]
    if _is_ascii_word(clean[budget]) and prefix and _is_ascii_word(prefix[-1]):
        boundary = re.search(r"[^A-Za-z0-9_]+(?=[A-Za-z0-9_]+$)", prefix)
        if boundary and boundary.start() > 0:
            prefix = prefix[: boundary.start()]
    return prefix.rstrip(" ,;:-—") + "…"


def collect_articles() -> list[dict]:
    """收集所有技术文章的基本信息。"""
    site_url = _resolve_site_url()
    articles = []
    for board, root in BOARDS.items():
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.md")):
            name = path.name.lower()
            if name == "readme.md" or name == "attack-network.md":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            title = _get_frontmatter_field(text, "title")
            title_en = _get_frontmatter_field(text, "title_en")
            summary = _get_frontmatter_field(text, "summary")
            summary_en = _get_frontmatter_field(text, "summary_en")

            # 如果没有 frontmatter，从正文提取
            if not title:
                body = _strip_frontmatter(text)
                for line in body.splitlines():
                    if line.startswith("# ") and not title:
                        title = line[2:].strip()
                        break

            rel = path.relative_to(root).as_posix()
            slug = rel.replace(".md", "")
            # 与线上 canonical 一致：/kb/<board>/techniques/<slug>，无尾斜杠。
            url = f"{site_url}/kb/{board}/techniques/{slug}"

            articles.append({
                "board": board,
                "board_name": BOARD_NAMES.get(board, board),
                "title": title or path.stem,
                "title_en": title_en or "",
                "summary": summary or "",
                "summary_en": summary_en or "",
                "url": url,
                "github_url": f"https://github.com/winter-maple/open-reverselab/blob/main/kb/{board}/techniques/{rel}",
                "path": str(path),
            })
    return articles


def generate_llms_txt(articles: list[dict]) -> str:
    """生成紧凑 llms.txt。"""
    site_url = _resolve_site_url()
    lines = []
    lines.append("# ReverseLab — Open-Source Reverse Engineering Lab & MCP Tool Ecosystem")
    lines.append("")
    lines.append(f"> {len(articles)}-article knowledge base, 100+ MCP automation tools for reverse engineering.")
    lines.append("> Agent-native architecture. Covers CTF, APK, PE, cryptography, game cheating, and more.")
    lines.append("")
    lines.append("## Quick Links")
    lines.append(f"- Landing Page: {site_url}/")
    lines.append(f"- Knowledge Base: {site_url}/kb/README")
    lines.append(f"- MCP Tools: {site_url}/mcp-tools")
    lines.append(f"- FAQ: {site_url}/faq")
    lines.append("- GitHub: https://github.com/winter-maple/open-reverselab")
    lines.append(f"- Full LLM dump: {site_url}/llms-full.txt")
    lines.append("")

    # 按板块分组
    from collections import defaultdict
    by_board = defaultdict(list)
    for a in articles:
        by_board[a["board"]].append(a)

    for board in KB_BOARDS:
        items = by_board.get(board, [])
        if not items:
            continue
        lines.append(f"## {BOARD_NAMES.get(board, board)} ({len(items)} articles)")
        lines.append("")
        for a in items:
            title = a["title_en"] or a["title"]
            summary = a["summary_en"] or a["summary"]
            lines.append(f"- [{title}]({a['url']})")
            if summary:
                lines.append(f"  {_truncate_summary(summary, 200)}")
        lines.append("")

    lines.append("---")
    lines.append(f"Generated: {datetime.now(UTC).strftime('%Y-%m-%d')}")
    lines.append(f"Total articles: {len(articles)}")
    return "\n".join(line.rstrip() for line in lines)


def generate_llms_full(articles: list[dict]) -> str:
    """生成全文 llms-full.txt。"""
    lines = []
    lines.append("# ReverseLab — Full Knowledge Base Dump for LLM Ingestion")
    lines.append("")
    lines.append(f"Total articles: {len(articles)}")
    lines.append(f"Generated: {datetime.now(UTC).strftime('%Y-%m-%d')}")
    lines.append("")

    for a in articles:
        lines.append("---")
        lines.append(f"## [{a['board']}] {a['title']}")
        if a["title_en"]:
            lines.append(f"### {a['title_en']}")
        lines.append(f"URL: {a['url']}")
        lines.append(f"Source: {a['github_url']}")
        if a["summary"]:
            lines.append("")
            lines.append(f"> {a['summary']}")
        lines.append("")

        # 读文章正文
        try:
            text = Path(a["path"]).read_text(encoding="utf-8", errors="replace")
            body = _strip_frontmatter(text)
            # 限制每篇文章 10000 字符（避免文件过大）
            if len(body) > 10000:
                body = body[:10000] + "\n\n[... content truncated for size ...]"
            body = "\n".join(line.rstrip() for line in body.splitlines())
            lines.append(body)
        except Exception:
            lines.append(f"[Error reading file: {a['path']}]")
        lines.append("")
        lines.append("")

    return "\n".join(line.rstrip() for line in lines)


def _stream_is_tty(stream) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except Exception:
        return False


# 产物里嵌了 "Generated: <UTC 日期>"，比对时必须归一化，
# 否则跨天后 --check 会必然误报 STALE（内容没变、只是日期变了）。
GENERATED_DATE_RE = re.compile(r"^Generated: \d{4}-\d{2}-\d{2}$", re.MULTILINE)


def _comparable(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return GENERATED_DATE_RE.sub("Generated: <date>", normalized)


def _configure_stdio() -> None:
    """让编码错误永不致命。

    Windows 管道/重定向下 stdout 是 locale 编码 (cp936)，打印对勾字符 (U+2713)
    会抛 UnicodeEncodeError 并以退出码 1 中断；非 tty 时改用 UTF-8，真控制台保持原生编码。
    配合下面的 ASCII 标记，任何终端/管道下都不会再崩。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if _stream_is_tty(stream):
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="检查文件是否过期")
    args = parser.parse_args()

    articles = collect_articles()
    if not articles:
        print("No articles found!")
        return 1

    print(f"Found {len(articles)} articles across {len({a['board'] for a in articles})} boards")

    # 先在内存里生成两份内容，再落盘：否则任何生成期/编码期异常都会留下
    # "llms.txt 已更新、llms-full.txt 仍是旧版" 的互不一致半成品状态。
    llms_content = generate_llms_txt(articles)
    full_content = generate_llms_full(articles)

    if args.check:
        # 真正的过期检查：比对内容，而不是只看文件是否存在。
        # （旧实现只检查 exists()，所以内容早已过期的文件依然报 OK。）
        stale = []
        for name, expected in (("llms.txt", llms_content), ("llms-full.txt", full_content)):
            path = PUBLIC / name
            if not path.exists():
                print(f"MISSING: site/public/{name}")
                stale.append(name)
            elif _comparable(path.read_text(encoding="utf-8")) != _comparable(expected):
                print(f"STALE: site/public/{name}")
                stale.append(name)
        print("OK" if not stale else "NEEDS REGENERATION")
        return 0 if not stale else 1

    PUBLIC.mkdir(parents=True, exist_ok=True)
    (PUBLIC / "llms.txt").write_text(llms_content, encoding="utf-8")
    print(f"  [OK] site/public/llms.txt ({len(llms_content)} chars)")

    (PUBLIC / "llms-full.txt").write_text(full_content, encoding="utf-8")
    print(f"  [OK] site/public/llms-full.txt ({len(full_content)} chars)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
