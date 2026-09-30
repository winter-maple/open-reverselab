#!/usr/bin/env python3
"""生成 llms.txt (紧凑索引) 和 llms-full.txt (全文聚合) 供 LLM 爬虫使用。

llms.txt: 项目简介 + 每篇文章一行 (标题 + URL + 摘要)
llms-full.txt: 所有 KB 文章正文聚合，去隐私/案例内容

Usage:
    python scripts/misc/generate_llms_txt.py              # 生成两个文件到 docs/
    python scripts/misc/generate_llms_txt.py --check      # 检查是否过期
"""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
BOARDS = {
    "ctf-website": (ROOT / "kb/ctf-website/techniques", "https://ling71671.github.io/open-reverselab/kb/ctf-website/"),
    "apk-reverse": (ROOT / "kb/apk-reverse/techniques", "https://ling71671.github.io/open-reverselab/kb/apk-reverse/"),
    "pe-reverse": (ROOT / "kb/pe-reverse/techniques", "https://ling71671.github.io/open-reverselab/kb/pe-reverse/"),
    "general": (ROOT / "kb/general/techniques", "https://ling71671.github.io/open-reverselab/kb/general/"),
    "windows": (ROOT / "kb/windows/techniques", "https://ling71671.github.io/open-reverselab/kb/windows/"),
}

BOARD_NAMES = {
    "ctf-website": "CTF Website — Web 攻击全表面",
    "apk-reverse": "APK Reverse — Android 逆向工程",
    "pe-reverse": "PE Reverse — Windows 二进制分析",
    "general": "General — 跨领域逆向工程",
    "windows": "Windows — 系统安全专项",
}


def _strip_frontmatter(text: str) -> str:
    t = text.lstrip()
    if t.startswith("---"):
        end = t.find("---", 3)
        if end != -1:
            return t[end + 3:].lstrip()
    return text


# YAML 块标量指示符（summary: > / |- 等）：值在后续缩进行里，不在同一行。
_BLOCK_SCALAR_RE = re.compile(r"^[>|][+-]?$")


def _get_frontmatter_field(text: str, field: str) -> str:
    """从 frontmatter 中提取字段值，支持单行值与 `>`/`|` 块标量。

    块标量必须走收集分支：若单行分支先命中 `summary: >`，会把指示符本身
    `>` 当值返回——llms.txt 曾因此输出 191 条空摘要，且 --check 因两侧
    同样坏而恒等通过（两边都是同一个生成器写的）。
    """
    t = text.lstrip()
    if not t.startswith("---"):
        return ""
    end = t.find("---", 3)
    if end == -1:
        return ""
    lines = t[3:end].splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith(f"{field}:"):
            continue
        raw = stripped[len(f"{field}:"):].strip()
        if not _BLOCK_SCALAR_RE.match(raw):
            return raw.strip('"')
        # 块标量：收集后续缩进行；列 0 的行 = 下一个键，停止。
        collected = []
        for cont in lines[idx + 1:]:
            if not cont.strip():
                continue
            if cont[0] not in " \t":
                break
            collected.append(cont.strip())
        return " ".join(collected)
    return ""


def collect_articles() -> list[dict]:
    """收集所有技术文章的基本信息。"""
    articles = []
    for board, (root, base_url) in BOARDS.items():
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
            url = f"{base_url}techniques/{slug}/" if not base_url.endswith("/") else f"{base_url}{slug}/"

            articles.append({
                "board": board,
                "board_name": BOARD_NAMES.get(board, board),
                "title": title or path.stem,
                "title_en": title_en or "",
                "summary": summary or "",
                "summary_en": summary_en or "",
                "url": url,
                "github_url": f"https://github.com/LING71671/open-reverselab/blob/main/kb/{board}/techniques/{rel}",
                "path": str(path),
            })
    return articles


def generate_llms_txt(articles: list[dict]) -> str:
    """生成紧凑 llms.txt。"""
    lines = []
    lines.append("# ReverseLab — Open-Source Reverse Engineering Lab & MCP Tool Ecosystem")
    lines.append("")
    lines.append(f"> {len(articles)}-article knowledge base, 100+ MCP automation tools for reverse engineering.")
    lines.append("> Agent-native architecture. Covers CTF, APK, PE, cryptography, game cheating, and more.")
    lines.append("")
    lines.append("## Quick Links")
    lines.append("- Landing Page: https://ling71671.github.io/open-reverselab/")
    lines.append("- Knowledge Base: https://ling71671.github.io/open-reverselab/kb/")
    lines.append("- MCP Tools: https://ling71671.github.io/open-reverselab/mcp-tools/")
    lines.append("- FAQ: https://ling71671.github.io/open-reverselab/faq.html")
    lines.append("- GitHub: https://github.com/LING71671/open-reverselab")
    lines.append("- Full LLM dump: https://ling71671.github.io/open-reverselab/llms-full.txt")
    lines.append("")

    # 按板块分组
    from collections import defaultdict
    by_board = defaultdict(list)
    for a in articles:
        by_board[a["board"]].append(a)

    for board in ["ctf-website", "apk-reverse", "pe-reverse", "general", "windows"]:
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
                lines.append(f"  {summary[:200]}")
        lines.append("")

    lines.append("---")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}")
    lines.append(f"Total articles: {len(articles)}")
    return "\n".join(line.rstrip() for line in lines)


def generate_llms_full(articles: list[dict]) -> str:
    """生成全文 llms-full.txt。"""
    lines = []
    lines.append("# ReverseLab — Full Knowledge Base Dump for LLM Ingestion")
    lines.append("")
    lines.append(f"Total articles: {len(articles)}")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}")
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
    return GENERATED_DATE_RE.sub("Generated: <date>", text)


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

    print(f"Found {len(articles)} articles across {len(set(a['board'] for a in articles))} boards")

    # 先在内存里生成两份内容，再落盘：否则任何生成期/编码期异常都会留下
    # "llms.txt 已更新、llms-full.txt 仍是旧版" 的互不一致半成品状态。
    llms_content = generate_llms_txt(articles)
    full_content = generate_llms_full(articles)

    if args.check:
        # 真正的过期检查：比对内容，而不是只看文件是否存在。
        # （旧实现只检查 exists()，所以内容早已过期的文件依然报 OK。）
        stale = []
        for name, expected in (("llms.txt", llms_content), ("llms-full.txt", full_content)):
            path = DOCS / name
            if not path.exists():
                print(f"MISSING: {name}")
                stale.append(name)
            elif _comparable(path.read_text(encoding="utf-8")) != _comparable(expected):
                print(f"STALE: {name}")
                stale.append(name)
        print("OK" if not stale else "NEEDS REGENERATION")
        return 0 if not stale else 1

    (DOCS / "llms.txt").write_text(llms_content, encoding="utf-8")
    print(f"  [OK] docs/llms.txt ({len(llms_content)} chars)")

    (DOCS / "llms-full.txt").write_text(full_content, encoding="utf-8")
    print(f"  [OK] docs/llms-full.txt ({len(full_content)} chars)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
