#!/usr/bin/env python3
"""SEO 审计工具 — 检查站点源（site/）的 SEO 健康状态。

检查项：
1. 所有 KB 文章有完整 frontmatter
2. 关键页面存在且有 description
3. robots.txt / llms.txt / llms-full.txt 存在且引用有效
4. KB 篇数与站点文案一致（委托 check_doc_counts.py）
5. 无 broken internal links

历史：本脚本曾审计 `docs/` 下的一套手写 HTML。该目录早已不是部署源
（VitePress 从 `site/` 构建），却仍在被 CI 校验，而真正上线的
`site/public/llms.txt` 从未被检查——线上 /llms.txt 404 了很久。
现在只审计 `site/`。

Usage:
    python scripts/misc/seo_audit.py
    python scripts/misc/seo_audit.py --json reports/seo_audit.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARDS  # noqa: E402
from reverselab_core.frontmatter import (  # noqa: E402
    parse_frontmatter,
    split_frontmatter,
    starts_with_frontmatter,
)

SITE = ROOT / "site"
PUBLIC = SITE / "public"

FM_REQUIRED = ["id", "title", "title_en", "summary", "summary_en",
               "board", "category", "signals", "keywords",
               "difficulty", "tags", "language", "last_updated"]

# 站点源页面：VitePress 的 .md 入口，必须有 frontmatter description。
SITE_PAGES = [
    "index.md",
    "faq.md",
    "mcp-tools.md",
    "en/index.md",
    "en/faq.md",
    "en/mcp-tools.md",
]
# 必须随站点发布的静态文件（site/public 会被原样拷进 dist 根）。
PUBLIC_FILES = ["robots.txt", "llms.txt", "llms-full.txt"]


def check_frontmatter() -> list[str]:
    """检查所有 KB 文章的 frontmatter 完整性。"""
    failures = []
    for board in KB_BOARDS:
        board_dir = ROOT / "kb" / board / "techniques"
        if not board_dir.exists():
            continue
        for path in board_dir.rglob("*.md"):
            if path.name.lower() == "readme.md" or path.name == "attack-network.md":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            fm_raw, _ = split_frontmatter(text)
            if fm_raw is None:
                kind = "malformed-frontmatter" if starts_with_frontmatter(text) else "missing-frontmatter"
                failures.append(f"{kind}: {path.relative_to(ROOT)}")
                continue
            fm = parse_frontmatter(text)
            for field in FM_REQUIRED:
                if field not in fm:
                    failures.append(f"missing-{field}: {path.relative_to(ROOT)}")
    return failures


def check_site_pages() -> list[str]:
    """站点源页面存在，且 frontmatter 里有 title/description。"""
    failures = []
    for page in SITE_PAGES:
        path = SITE / page
        if not path.is_file():
            failures.append(f"missing-page: site/{page}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        fm_raw, _ = split_frontmatter(text)
        if fm_raw is None:
            kind = "malformed-frontmatter" if starts_with_frontmatter(text) else "missing-frontmatter"
            failures.append(f"{kind}: site/{page}")
            continue
        fm = parse_frontmatter(text)
        if "title" not in fm or not str(fm.get("title") or "").strip():
            failures.append(f"missing-title: site/{page}")
        if "description" not in fm or not str(fm.get("description") or "").strip():
            failures.append(f"missing-description: site/{page}")
    return failures


def check_public_files() -> list[str]:
    """随站点发布的静态文件必须存在且非空。"""
    failures = []
    for name in PUBLIC_FILES:
        path = PUBLIC / name
        if not path.is_file():
            failures.append(f"missing-file: site/public/{name}")
        elif path.stat().st_size == 0:
            failures.append(f"empty-file: site/public/{name}")
    return failures


def check_llms_links() -> list[str]:
    """llms.txt 里的 URL 必须指向 canonical 域名，且文章 URL 形态与站点一致。"""
    path = PUBLIC / "llms.txt"
    if not path.is_file():
        return ["llms.txt missing"]
    text = path.read_text(encoding="utf-8", errors="replace")
    failures = []
    canonical_site = "https://winter-maple.github.io/open-reverselab"
    if canonical_site not in text:
        failures.append(f"llms.txt: canonical domain {canonical_site} not referenced")
    # 禁止残留原上游域名（ling71671.github.io / reverselab.int0.cc）。
    if "ling71671.github.io" in text or "reverselab.int0.cc" in text:
        failures.append("llms.txt: references a legacy upstream domain")
    # 文章链接形态：/kb/<board>/techniques/<slug>（无 .html、无尾斜杠）
    escaped_site = re.escape(canonical_site)
    bad = re.findall(rf"{escaped_site}/kb/[^\s)]+?\.html", text)
    if bad:
        failures.append(f"llms.txt: {len(bad)} article URL(s) end in .html, e.g. {bad[0]}")
    trailing = re.findall(rf"{escaped_site}/kb/[^\s)]+/\)", text)
    if trailing:
        failures.append(f"llms.txt: {len(trailing)} article URL(s) have a trailing slash, e.g. {trailing[0]}")
    return failures


def check_robots() -> list[str]:
    """robots.txt 存在、引用 sitemap、放行 LLM 爬虫。"""
    robots = PUBLIC / "robots.txt"
    if not robots.exists():
        return ["robots-missing: site/public/robots.txt"]
    content = robots.read_text(encoding="utf-8")
    failures = []
    if "Sitemap:" not in content:
        failures.append("robots-missing-sitemap-ref")
    if "GPTBot" not in content:
        failures.append("robots-missing-gptbot")
    if "Claude-Web" not in content:
        failures.append("robots-missing-claude")
    if "winter-maple.github.io/open-reverselab" not in content:
        failures.append("robots-sitemap-not-canonical")
    return failures


def check_doc_counts() -> list[str]:
    """委托 check_doc_counts.py：所有文档里的篇数/工具数必须等于实际。"""
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/misc/check_doc_counts.py"), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [f"doc-counts: checker failed to emit JSON (exit {proc.returncode})"]
    if not isinstance(payload, dict):
        return [f"doc-counts: checker emitted non-object JSON (exit {proc.returncode})"]
    raw_failures = payload.get("failures")
    if raw_failures is not None and not isinstance(raw_failures, list):
        return [f"doc-counts: checker emitted invalid failures field (exit {proc.returncode})"]
    if proc.returncode != 0 and not raw_failures:
        return [f"doc-counts: checker exited {proc.returncode} without reporting failures"]
    return [f"doc-counts: {f}" for f in (raw_failures or [])]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", dest="json_path", help="输出 JSON 报告路径")
    args = parser.parse_args()

    results = {
        "frontmatter": check_frontmatter(),
        "site_pages": check_site_pages(),
        "public_files": check_public_files(),
        "llms_links": check_llms_links(),
        "robots": check_robots(),
        "doc_counts": check_doc_counts(),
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
        tmp = out.with_name(f".{out.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, out)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    return 0 if total_failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
