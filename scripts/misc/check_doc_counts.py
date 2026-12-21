#!/usr/bin/env python3
"""Single source of truth for the numbers quoted across the docs.

The KB article count and the MCP tool count are stated in a dozen files
(README, USAGE, PRODUCT, site config, FAQ, board READMEs, social preview).
They drifted independently: the same repo claimed
178+, 180+, 183, 191 and 204 articles at various points, and 110 vs 115 tools.

This script derives the real numbers from the tree and fails on any document
that disagrees. Counting semantics come from `gen_vitepress_sidebar.py`
(`board_counts`), which the site itself uses — importing it keeps a single
implementation instead of a third copy of the rules.

Usage:
    python scripts/misc/check_doc_counts.py
    python scripts/misc/check_doc_counts.py --json
    python scripts/misc/check_doc_counts.py --fix
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARD_META, KB_BOARDS  # noqa: E402
from reverselab_core.toolchain import load_tool_registry  # noqa: E402

BOARDS = KB_BOARDS
BOARD_ALIASES = {board: [board, KB_BOARD_META[board]["name"]] for board in KB_BOARDS}

# 受管外部工具（ai-tool-registry.json）与 MCP server 注册的工具数分开统计：
# 站点 FAQ 说的是前者，MCP README 说的是后者，两者不是同一个数字。
REGISTRY = ROOT / "tools" / "ai-tool-registry.json"
MCP_PKG_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
MCP_TOOLS_DIR = MCP_PKG_ROOT / "reverselab_mcp" / "tools"


def _count_mcp_tools(tools_dir: Path) -> int:
    """Prefer AST-based effects.registered_tool_defs(); fall back to regex."""
    try:
        pkg_root = str(MCP_PKG_ROOT)
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)
        from reverselab_mcp.effects import registered_tool_defs

        return len(registered_tool_defs(tools_dir))
    except Exception:
        return sum(
            len(re.findall(r"^@_tool\(", path.read_text(encoding="utf-8"), re.M))
            for path in sorted(tools_dir.rglob("*.py"))
        )


def _load_sidebar_module():
    """导入 gen_vitepress_sidebar，复用它的计数口径。"""
    path = ROOT / "scripts" / "misc" / "gen_vitepress_sidebar.py"
    spec = importlib.util.spec_from_file_location("gen_vitepress_sidebar_counts", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _count_mcp_profiles() -> dict[str, int]:
    """Derive per-profile MCP tool counts from reverselab_mcp.registry.profile_summary()."""
    try:
        pkg_root = str(MCP_PKG_ROOT)
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)
        from reverselab_mcp.registry import profile_summary

        summary = profile_summary()
        return {
            name: int(meta["tool_count"])
            for name, meta in (summary.get("profiles") or {}).items()
            if isinstance(meta, dict) and "tool_count" in meta
        }
    except Exception:
        return {}


def real_counts() -> dict:
    sidebar = _load_sidebar_module()
    per_board = sidebar.board_counts()
    registry = (
        load_tool_registry(ROOT)
        if REGISTRY == ROOT / "tools" / "ai-tool-registry.json"
        else json.loads(REGISTRY.read_text(encoding="utf-8"))
    )
    mcp_tools = _count_mcp_tools(MCP_TOOLS_DIR)
    return {
        "per_board": per_board,
        "articles": sum(v["articles"] for v in per_board.values()),
        "registry_tools": len(registry.get("tools") or []),
        "mcp_tools": mcp_tools,
        "profiles": _count_mcp_profiles(),
    }


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def _read_raw(rel: str) -> str:
    with (ROOT / rel).open("r", encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def _write_raw(rel: str, text: str) -> None:
    with (ROOT / rel).open("w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _replace_groups(text: str, pattern: str, replacements: dict[int, int]) -> str:
    """Replace numbered regex capture groups in every match without touching surrounding text."""
    def _sub(m: re.Match[str]) -> str:
        full = m.group(0)
        base = m.start()
        pieces: list[str] = []
        cursor = 0
        for grp_idx in sorted(replacements):
            s = m.start(grp_idx) - base
            e = m.end(grp_idx) - base
            if s < 0 or e < 0:
                continue
            pieces.append(full[cursor:s])
            pieces.append(str(replacements[grp_idx]))
            cursor = e
        pieces.append(full[cursor:])
        return "".join(pieces)

    return re.sub(pattern, _sub, text)


def _claim(failures: list[str], rel: str, pattern: str, expected: int, label: str) -> None:
    """文档里的每一个匹配都必须等于 expected；至少匹配一次。"""
    text = _read(rel)
    matches = list(re.finditer(pattern, text))
    if not matches:
        failures.append(f"{rel}: no claim matched /{pattern}/ (expected {label}={expected})")
        return
    for m in matches:
        claimed = int(m.group(1))
        if claimed != expected:
            line = text[: m.start()].count("\n") + 1
            failures.append(
                f"{rel}:{line}: {label} says {claimed}, actual {expected} (matched {m.group(0)!r})"
            )


def check_global_article_counts(counts: dict, failures: list[str]) -> None:
    articles = counts["articles"]

    # 站点（部署源）
    _claim(failures, "site/index.md", r"(\d+) 篇文章", articles, "articles")
    _claim(failures, "site/en/index.md", r"(\d+) articles", articles, "articles")
    _claim(failures, "site/en/index.md", r"(\d+) executable knowledge-base articles", articles, "articles")
    _claim(failures, "site/faq.md", r"\*\*(\d+) 篇深度技术文章\*\*", articles, "articles")
    _claim(failures, "site/en/faq.md", r"\*\*(\d+) in-depth technical articles\*\*", articles, "articles")
    for pattern in (
        r"(\d+) 篇可执行知识库",
        r"(\d+) executable knowledge-base articles",
    ):
        _claim(failures, "site/.vitepress/config.mts", pattern, articles, "articles")

    # GitHub issue template & 仓库文档
    _claim(failures, ".github/ISSUE_TEMPLATE/config.yml", r"Browse all (\d+) KB articles", articles, "articles")
    _claim(failures, "README.md", r"\*\*(\d+) articles\*\*", articles, "articles")
    _claim(failures, "README.md", r"(\d+) articles, 5 boards", articles, "articles")
    _claim(failures, "README.zh.md", r"\*\*(\d+) 篇文章\*\*", articles, "articles")
    _claim(failures, "README.zh.md", r"(\d+) 篇文章，5 大板块", articles, "articles")
    _claim(failures, "USAGE.md", r"`kb/` \| (\d+) 篇可执行知识库", articles, "articles")
    _claim(failures, "PRODUCT.md", r"(\d+) 篇可执行知识库文章", articles, "articles")
    _claim(failures, "PRODUCT.md", r"(\d+) 篇文章的可发现性", articles, "articles")


def check_tool_counts(counts: dict, failures: list[str]) -> None:
    mcp_tools = counts["mcp_tools"]
    registry = counts["registry_tools"]

    _claim(failures, "site/mcp-tools.md", r"MCP 服务器另注册 (\d+) 个", mcp_tools, "mcp tools")
    _claim(
        failures,
        "site/en/mcp-tools.md",
        r"registers a separate set of (\d+) reverse_lab_tools",
        mcp_tools,
        "mcp tools",
    )
    _claim(failures, "site/mcp-tools.md", r"(\d+) 个受管外部工具", registry, "registry tools")
    _claim(failures, "site/en/mcp-tools.md", r"(\d+) managed external tools", registry, "registry tools")
    _claim(
        failures,
        "tools/skills/mcp/ReverseLabToolsMCP/README.md",
        r"`@_tool\(\)` 共 (\d+) 个",
        mcp_tools,
        "mcp tools",
    )
    _claim(failures, "docs/mcp-metadata-layer.md", r"的 (\d+) 个工具原本只广告", mcp_tools, "mcp tools")
    _claim(failures, ".github/ISSUE_TEMPLATE/config.yml", r"(\d+) MCP tools", mcp_tools, "mcp tools")
    _claim(failures, "AI-USAGE.md", r"全部 (\d+) 个工具", mcp_tools, "mcp tools")
    _claim(failures, "AI-USAGE.md", r"`all`（(\d+)）", mcp_tools, "mcp profile all")
    for profile_name, expected_count in (counts.get("profiles") or {}).items():
        if profile_name == "all":
            continue
        _claim(
            failures,
            "AI-USAGE.md",
            rf"`{re.escape(profile_name)}`（(\d+)）",
            int(expected_count),
            f"mcp profile {profile_name}",
        )
    _claim(failures, "scripts/misc/gen_social_preview.py", r"· (\d+) 个 MCP 工具", mcp_tools, "mcp tools")


def check_board_counts(counts: dict, failures: list[str]) -> None:
    """kb/ 各板块 README 与 kb/README.md 的「N 类 M 篇」必须等于实际。"""
    per_board = counts["per_board"]

    for board in BOARDS:
        expected_articles = per_board[board]["articles"]
        expected_categories = per_board[board]["categories"]

        # kb/<board>/README.md：标题「... M 篇」+ 正文「N 类、M 篇正文」
        rel = f"kb/{board}/README.md"
        if (ROOT / rel).is_file():
            text = _read(rel)
            # 标题行：「# ... — ... M 篇」（windows 的标题不带篇数）
            title = text.splitlines()[0] if text.splitlines() else ""
            title_match = re.search(r"(\d+) 篇\s*$", title)
            if title_match and int(title_match.group(1)) != expected_articles:
                failures.append(
                    f"{rel}: title says {title_match.group(1)} 篇, actual {expected_articles}"
                )
            # 正文行：「共 **N 类、M 篇正文**」
            body_match = re.search(r"共 \*\*(\d+) 类、(\d+) 篇正文\*\*", text)
            if body_match:
                if int(body_match.group(1)) != expected_categories:
                    failures.append(
                        f"{rel}: {board} 分类数 says {body_match.group(1)}, actual {expected_categories}"
                    )
                if int(body_match.group(2)) != expected_articles:
                    failures.append(
                        f"{rel}: {board} 篇数 says {body_match.group(2)}, actual {expected_articles}"
                    )

        # kb/README.md 表格行：「N 类 M 篇」
        kb_readme = _read("kb/README.md")
        row = re.search(
            r"\[" + re.escape(board) + r"\]\([^)]*\) \| (\d+) 类 (\d+) 篇",
            kb_readme,
        )
        if row:
            if int(row.group(1)) != expected_categories:
                failures.append(
                    f"kb/README.md: {board} 分类数 says {row.group(1)}, actual {expected_categories}"
                )
            if int(row.group(2)) != expected_articles:
                failures.append(
                    f"kb/README.md: {board} 篇数 says {row.group(2)}, actual {expected_articles}"
                )
        else:
            # windows 行没有分类列（平铺结构），只校验篇数
            row = re.search(r"\[" + re.escape(board) + r"\]\([^)]*\) \| (\d+) 篇", kb_readme)
            if row:
                if int(row.group(1)) != expected_articles:
                    failures.append(
                        f"kb/README.md: {board} 篇数 says {row.group(1)}, actual {expected_articles}"
                    )
            else:
                failures.append(f"kb/README.md: no count row for board {board}")

    # 站点 FAQ 的分板块行：「（N 分类 M 篇）」以及平铺板块「（M 篇）」
    for rel, pattern, flat_pattern in (
        ("site/faq.md", r"(\d+) 分类 (\d+) 篇", r"（(\d+) 篇）"),
        ("site/en/faq.md", r"(\d+) categories, (\d+) articles", r"\((\d+) articles?\)"),
    ):
        text = _read(rel)
        seen_boards: set[str] = set()
        for line in text.splitlines():
            if "**" not in line:
                continue
            for board, aliases in BOARD_ALIASES.items():
                if not any(f"**{alias}**" in line for alias in aliases):
                    continue
                expected_art = per_board[board]["articles"]
                expected_cat = per_board[board]["categories"]
                m = re.search(pattern, line)
                if m:
                    seen_boards.add(board)
                    claimed_cat, claimed_art = int(m.group(1)), int(m.group(2))
                    if claimed_art != expected_art:
                        failures.append(
                            f"{rel}: {board} 篇数 says {claimed_art}, actual {expected_art}"
                        )
                    if expected_cat and claimed_cat != expected_cat:
                        failures.append(
                            f"{rel}: {board} 分类数 says {claimed_cat}, actual {expected_cat}"
                        )
                elif expected_cat == 0:
                    seen_boards.add(board)
                    fm = re.search(flat_pattern, line)
                    if not fm:
                        failures.append(f"{rel}: {board} missing flat article count")
                    elif int(fm.group(1)) != expected_art:
                        failures.append(
                            f"{rel}: {board} 篇数 says {fm.group(1)}, actual {expected_art}"
                        )
        for missing_board in BOARDS:
            if missing_board not in seen_boards:
                failures.append(f"{rel}: no count claim matched for board {missing_board}")

    # README.md / README.zh.md 树状速览与 boards/*/README.md 口径校验
    for board in ("ctf-website", "apk-reverse", "pe-reverse", "general"):
        expected_art = per_board[board]["articles"]
        expected_cat = per_board[board]["categories"]
        _claim(
            failures,
            "README.md",
            rf"{re.escape(board)}/techniques/\s+(\d+) categories",
            expected_cat,
            f"{board} categories",
        )
        _claim(
            failures,
            "README.md",
            rf"{re.escape(board)}/techniques/\s+\d+ categories,\s+(\d+) articles",
            expected_art,
            f"{board} articles",
        )
        _claim(
            failures,
            "README.zh.md",
            rf"{re.escape(board)}/techniques/\s+(\d+) 类",
            expected_cat,
            f"{board} 分类数",
        )
        _claim(
            failures,
            "README.zh.md",
            rf"{re.escape(board)}/techniques/\s+\d+ 类\s+(\d+) 篇",
            expected_art,
            f"{board} 篇数",
        )

    _claim(
        failures,
        "boards/android/README.md",
        r"`kb/apk-reverse/`：(\d+) 篇",
        per_board["apk-reverse"]["articles"],
        "apk-reverse articles",
    )
    _claim(
        failures,
        "boards/android/AI-USAGE.md",
        r"(\d+) 个分类 \d+ 篇技术文件",
        per_board["apk-reverse"]["categories"],
        "apk-reverse categories",
    )
    _claim(
        failures,
        "boards/android/AI-USAGE.md",
        r"\d+ 个分类 (\d+) 篇技术文件",
        per_board["apk-reverse"]["articles"],
        "apk-reverse articles",
    )
    _claim(
        failures,
        "boards/windows/README.md",
        r"`kb/pe-reverse/`\]\([^)]*\)：(\d+) 篇",
        per_board["pe-reverse"]["articles"],
        "pe-reverse articles",
    )


def check_social_preview(counts: dict, failures: list[str]) -> None:
    _claim(
        failures,
        "scripts/misc/gen_social_preview.py",
        r"· (\d+) 篇文章 ·",
        counts["articles"],
        "articles",
    )


def _configure_stdio() -> None:
    """Force UTF-8 on pipes.

    Windows 的 PEP 528 只让真实控制台走 UTF-8；重定向/管道会回落 locale
    (cp936)，中文与 U+2014 破折号在按 UTF-8 解码的消费方（agent、CI）里变乱码。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def fix_doc_counts(counts: dict) -> list[str]:
    """根据 real_counts() 自动刷新所有受管文档中的手写计数，返回修改过的相对路径。"""
    articles = counts["articles"]
    mcp_tools = counts["mcp_tools"]
    registry = counts["registry_tools"]
    per_board = counts["per_board"]
    modified: list[str] = []

    def _apply_rules(rel: str, rules: list[tuple[str, dict[int, int]]]) -> None:
        target = ROOT / rel
        if not target.is_file():
            return
        original = _read_raw(rel)
        updated = original
        for pattern, repls in rules:
            updated = _replace_groups(updated, pattern, repls)
        if updated != original:
            _write_raw(rel, updated)
            modified.append(rel)

    _apply_rules("site/index.md", [(r"(\d+) 篇文章", {1: articles})])
    _apply_rules(
        "site/en/index.md",
        [
            (r"(\d+) articles", {1: articles}),
            (r"(\d+) executable knowledge-base articles", {1: articles}),
        ],
    )
    _apply_rules(
        ".github/ISSUE_TEMPLATE/config.yml",
        [
            (r"Browse all (\d+) KB articles", {1: articles}),
            (r"(\d+) MCP tools", {1: mcp_tools}),
        ],
    )
    _apply_rules(
        "site/.vitepress/config.mts",
        [
            (r"(\d+) 篇可执行知识库", {1: articles}),
            (r"(\d+) executable knowledge-base articles", {1: articles}),
        ],
    )
    _apply_rules(
        "site/mcp-tools.md",
        [
            (r"MCP 服务器另注册 (\d+) 个", {1: mcp_tools}),
            (r"(\d+) 个受管外部工具", {1: registry}),
        ],
    )
    _apply_rules(
        "site/en/mcp-tools.md",
        [
            (r"registers a separate set of (\d+) reverse_lab_tools", {1: mcp_tools}),
            (r"(\d+) managed external tools", {1: registry}),
        ],
    )
    _apply_rules("tools/skills/mcp/ReverseLabToolsMCP/README.md", [(r"`@_tool\(\)` 共 (\d+) 个", {1: mcp_tools})])
    _apply_rules("docs/mcp-metadata-layer.md", [(r"的 (\d+) 个工具原本只广告", {1: mcp_tools})])
    ai_usage_rules: list[tuple[str, dict[int, int]]] = [
        (r"全部 (\d+) 个工具", {1: mcp_tools}),
        (r"`all`（(\d+)）", {1: mcp_tools}),
    ]
    for profile_name, expected_count in (counts.get("profiles") or {}).items():
        if profile_name == "all":
            continue
        ai_usage_rules.append((rf"`{re.escape(profile_name)}`（(\d+)）", {1: int(expected_count)}))
    _apply_rules("AI-USAGE.md", ai_usage_rules)
    _apply_rules(
        "scripts/misc/gen_social_preview.py",
        [
            (r"· (\d+) 个 MCP 工具", {1: mcp_tools}),
            (r"· (\d+) 篇文章 ·", {1: articles}),
        ],
    )
    _apply_rules("USAGE.md", [(r"`kb/` \| (\d+) 篇可执行知识库", {1: articles})])
    _apply_rules(
        "PRODUCT.md",
        [
            (r"(\d+) 篇可执行知识库文章", {1: articles}),
            (r"(\d+) 篇文章的可发现性", {1: articles}),
        ],
    )

    readme_en_rules: list[tuple[str, dict[int, int]]] = [
        (r"\*\*(\d+) articles\*\*", {1: articles}),
        (r"(\d+) articles, 5 boards", {1: articles}),
    ]
    readme_zh_rules: list[tuple[str, dict[int, int]]] = [
        (r"\*\*(\d+) 篇文章\*\*", {1: articles}),
        (r"(\d+) 篇文章，5 大板块", {1: articles}),
    ]
    for board in ("ctf-website", "apk-reverse", "pe-reverse", "general"):
        exp_cat = per_board[board]["categories"]
        exp_art = per_board[board]["articles"]
        readme_en_rules.append(
            (rf"{re.escape(board)}/techniques/\s+(\d+) categories,\s+(\d+) articles", {1: exp_cat, 2: exp_art})
        )
        readme_zh_rules.append(
            (rf"{re.escape(board)}/techniques/\s+(\d+) 类\s+(\d+) 篇", {1: exp_cat, 2: exp_art})
        )
    _apply_rules("README.md", readme_en_rules)
    _apply_rules("README.zh.md", readme_zh_rules)

    _apply_rules("boards/android/README.md", [(r"`kb/apk-reverse/`：(\d+) 篇", {1: per_board["apk-reverse"]["articles"]})])
    _apply_rules(
        "boards/android/AI-USAGE.md",
        [
            (
                r"(\d+) 个分类 (\d+) 篇技术文件",
                {1: per_board["apk-reverse"]["categories"], 2: per_board["apk-reverse"]["articles"]},
            )
        ],
    )
    _apply_rules(
        "boards/windows/README.md",
        [(r"`kb/pe-reverse/`\]\([^)]*\)：(\d+) 篇", {1: per_board["pe-reverse"]["articles"]})],
    )

    # kb/<board>/README.md
    for board in BOARDS:
        rel = f"kb/{board}/README.md"
        target = ROOT / rel
        if not target.is_file():
            continue
        original = _read_raw(rel)
        exp_art = per_board[board]["articles"]
        exp_cat = per_board[board]["categories"]
        lines = original.splitlines(keepends=True)
        if lines:
            lines[0] = _replace_groups(lines[0], r"(\d+) 篇(\s*)$", {1: exp_art})
        updated = "".join(lines)
        updated = _replace_groups(updated, r"共 \*\*(\d+) 类、(\d+) 篇正文\*\*", {1: exp_cat, 2: exp_art})
        if updated != original:
            _write_raw(rel, updated)
            modified.append(rel)

    # kb/README.md
    kb_readme_rules: list[tuple[str, dict[int, int]]] = []
    for board in BOARDS:
        exp_art = per_board[board]["articles"]
        exp_cat = per_board[board]["categories"]
        kb_readme_rules.append(
            (r"\[" + re.escape(board) + r"\]\([^)]*\) \| (\d+) 类 (\d+) 篇", {1: exp_cat, 2: exp_art})
        )
        kb_readme_rules.append(
            (r"\[" + re.escape(board) + r"\]\([^)]*\) \| (\d+) 篇", {1: exp_art})
        )
    _apply_rules("kb/README.md", kb_readme_rules)

    # site/faq.md & site/en/faq.md
    for rel, global_pat, pattern, flat_pattern in (
        ("site/faq.md", r"\*\*(\d+) 篇深度技术文章\*\*", r"(\d+) 分类 (\d+) 篇", r"（(\d+) 篇）"),
        ("site/en/faq.md", r"\*\*(\d+) in-depth technical articles\*\*", r"(\d+) categories, (\d+) articles", r"\((\d+) articles?\)"),
    ):
        target = ROOT / rel
        if not target.is_file():
            continue
        original = _read_raw(rel)
        updated = _replace_groups(original, global_pat, {1: articles})
        new_lines: list[str] = []
        for line in updated.splitlines(keepends=True):
            if "**" in line:
                for board, aliases in BOARD_ALIASES.items():
                    if any(f"**{alias}**" in line for alias in aliases):
                        exp_art = per_board[board]["articles"]
                        exp_cat = per_board[board]["categories"]
                        if re.search(pattern, line):
                            line = _replace_groups(line, pattern, {1: exp_cat, 2: exp_art})
                        elif exp_cat == 0 and re.search(flat_pattern, line):
                            line = _replace_groups(line, flat_pattern, {1: exp_art})
            new_lines.append(line)
        updated = "".join(new_lines)
        if updated != original:
            _write_raw(rel, updated)
            modified.append(rel)

    return modified


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    parser.add_argument("--fix", action="store_true", help="update drifted hand-written counts in place")
    args = parser.parse_args()

    counts = real_counts()
    modified: list[str] = []
    if args.fix:
        modified = fix_doc_counts(counts)

    failures: list[str] = []
    check_global_article_counts(counts, failures)
    check_tool_counts(counts, failures)
    check_board_counts(counts, failures)
    check_social_preview(counts, failures)

    if args.json:
        payload: dict = {"counts": counts, "failures": failures}
        if args.fix:
            payload["modified"] = modified
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(
            f"articles={counts['articles']} "
            f"registry_tools={counts['registry_tools']} "
            f"mcp_tools={counts['mcp_tools']}"
        )
        for board, v in counts["per_board"].items():
            print(f"  {board}: {v['categories']} categories, {v['articles']} articles")
        if args.fix:
            print(f"Updated {len(modified)} file(s)" + (": " + ", ".join(modified) if modified else ""))
        print()
        if failures:
            print(f"DOC COUNT DRIFT — {len(failures)} issue(s)")
            for f in failures:
                print(f"  {f}")
        else:
            print("OK — every documented count matches the tree")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
