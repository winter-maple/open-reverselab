#!/usr/bin/env python3
"""
Generate VitePress sidebar + board data for the ReverseLab site.

Scans kb/<board>/techniques/<category>/*.md and emits:
  site/.vitepress/sidebar.ts      - sidebar tree per board (grouped by category)
  site/.vitepress/boards.json     - board metadata (name, counts, blurb, hue)

Run from the repository root:  python scripts/misc/gen_vitepress_sidebar.py
The site/ build expects these files to exist; re-run after kb/ changes.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MCP_PKG_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_PKG_ROOT))

from reverselab_core.boards import KB_BOARD_META, KB_BOARDS  # noqa: E402
from reverselab_core.toolchain import load_tool_registry  # noqa: E402

KB = ROOT / "kb"
OUT_DIR = ROOT / "site" / ".vitepress"

# Board order + display metadata. Blurbs are short one-liners for the homepage.
BOARDS: dict[str, dict] = {
    board: {k: v for k, v in KB_BOARD_META[board].items() if k != "llms_name"}
    for board in KB_BOARDS
}

CATEGORY_RE = re.compile(r"^(\d{2})-(.+)$")
FILE_RE = re.compile(r"^(\d{2})-?(.+)?\.md$")


def title_of(path: Path) -> str:
    """Best-effort title: frontmatter title, first # heading, else filename."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:2000]
    except OSError:
        return path.stem
    m = re.search(r"^title:\s*(.+)$", text, re.M)
    if m:
        return m.group(1).strip().strip("\"'")
    m = re.search(r"^#\s+(.+)$", text, re.M)
    if m:
        return m.group(1).strip()
    return path.stem


def sort_key(name: str) -> tuple[int, str]:
    m = FILE_RE.match(name)
    if m and m.group(1).isdigit():
        return (int(m.group(1)), m.group(2) or "")
    return (10_000, name)


# 落地页，不是文章：不计入篇数、也不作为导航项。
LANDING_STEMS = {"README", "attack-network"}


def article_files(directory: Path) -> list[Path]:
    """目录下（不含子目录）的文章 .md，按文件名排序。"""
    return sorted(
        (md for md in directory.glob("*.md") if md.stem not in LANDING_STEMS),
        key=lambda p: sort_key(p.name),
    )


def count_articles(directory: Path) -> int:
    """递归统计文章数：KB 允许二级分类（如 02-auth/jwt/）。

    旧实现只看一层 cat.glob("*.md")，导致
      - 二级分类整段丢失（ctf-website 的 10 篇 JWT 文章完全不在站点导航里）
      - 分类内的 README.md 被当成文章（标题显示为 "README"）并计入篇数
    """
    total = len(article_files(directory))
    for sub in directory.iterdir():
        if sub.is_dir():
            total += count_articles(sub)
    return total


def sidebar_items(directory: Path, rel_prefix: str) -> list[dict]:
    """该目录下的导航项：文章链接 + 递归的二级分类分组。"""
    items: list[dict] = [
        {"text": title_of(md), "link": f"{rel_prefix}/{md.name}"}
        for md in article_files(directory)
    ]
    for sub in sorted((d for d in directory.iterdir() if d.is_dir()), key=lambda p: p.name):
        sub_items = sidebar_items(sub, f"{rel_prefix}/{sub.name}")
        if not sub_items:
            continue
        sub_m = CATEGORY_RE.match(sub.name)
        label = sub_m.group(2) if sub_m else sub.name
        items.append(
            {
                "text": f"{label}（{count_articles(sub)}）",
                "collapsed": True,
                "items": sub_items,
            }
        )
    return items


def build_sidebar() -> dict[str, list]:
    """Return { '/kb/<board>/': [ { text, link, collapsed, items } ] }."""
    sidebar: dict[str, list] = {}
    for board, meta in BOARDS.items():
        techniques = KB / board / "techniques"
        groups: list[dict] = []
        bare_articles: list[dict] = []
        if techniques.is_dir():
            for cat in sorted(techniques.iterdir(), key=lambda p: p.name):
                if not cat.is_dir():
                    continue
                # recursive: 二级分类（如 02-auth/jwt/）作为嵌套分组，
                # README/attack-network 不再被当成文章
                items = sidebar_items(cat, f"/kb/{board}/techniques/{cat.name}")
                if not items:
                    continue
                cat_m = CATEGORY_RE.match(cat.name)
                label = cat_m.group(2) if cat_m else cat.name
                groups.append(
                    {
                        "text": f"{label}（{count_articles(cat)}）",
                        "collapsed": True,
                        "items": items,
                    }
                )
            # Articles sitting directly under techniques/ (no category dir),
            # e.g. kb/windows/techniques/*.md. README/attack-network are
            # landing pages, not articles.
            for md in article_files(techniques):
                bare_articles.append(
                    {
                        "text": title_of(md),
                        "link": f"/kb/{board}/techniques/{md.name}",
                    }
                )
        # Board README as the board landing page
        landing = f"/kb/{board}/README"
        root_items = [{"text": "板块总览", "link": landing}]
        # 只有确实存在 attack-network.md 的板块才加"攻击网"入口，避免将来新增无攻击网板块时生成死链。
        if (techniques / "attack-network.md").is_file():
            root_items.append({"text": "攻击网", "link": f"/kb/{board}/techniques/attack-network"})
        if bare_articles:
            root_items.append({"text": "板块文章", "items": bare_articles})
        sidebar[f"/kb/{board}/"] = [{"text": meta["name"], "items": root_items}, *groups]
    return sidebar


def board_counts() -> dict:
    """{ board: { articles, categories } } with real numbers.

    与 generate_llms_txt.py 的口径保持一致：排除 README/attack-network，
    并递归计入二级分类（如 02-auth/jwt/）。旧实现漏掉二级分类、又把分类
    README 当文章，导致 ctf-website 站点显示 113 而实际是 118。
    """
    out = {}
    for board in BOARDS:
        techniques = KB / board / "techniques"
        articles = 0
        categories = 0
        if techniques.is_dir():
            for cat in sorted(techniques.iterdir(), key=lambda p: p.name):
                if not cat.is_dir():
                    continue
                n = count_articles(cat)
                if n:
                    categories += 1
                    articles += n
            # bare articles under techniques/ root
            articles += len(article_files(techniques))
        # 分类数按一级分类目录计（含二级子目录的文章归入其一级分类）。
        # 此前 02-auth/jwt 被当作 02-auth 之外的第二个分类，README 写 26 类
        # 而站点显示 25，两边口径对不上。
        out[board] = {"articles": articles, "categories": categories}
    return out


def build_mcp_tools() -> list[dict]:
    """Group ai-tool-registry.json tools by board with full metadata for the tools page."""
    registry = load_tool_registry(ROOT)
    grouped: dict[str, list[dict]] = {}
    for tool in registry.get("tools") or []:
        board = str(tool.get("board") or "misc")
        grouped.setdefault(board, []).append(
            {
                "id": str(tool.get("id") or ""),
                "name": str(tool.get("name") or ""),
                "launch_mode": str(tool.get("launch_mode") or "cli"),
                "ai_callable": bool(tool.get("ai_callable")),
                "notes": str(tool.get("notes") or ""),
            }
        )
    return [
        {"board": board, "tools": sorted(ids, key=lambda t: t["id"])}
        for board, ids in grouped.items()
        if ids
    ]


def build_mcp_server_tools() -> list[dict]:
    """Extract all registered `reverse_lab_tools` MCP server tools without needing the mcp SDK."""
    from reverselab_mcp.artifact_edges import ARTIFACT_EDGES
    from reverselab_mcp.effects import annotation_flags, registered_tool_defs
    from reverselab_mcp.profiles import TOOL_PROFILES

    tools_dir = MCP_PKG_ROOT / "reverselab_mcp" / "tools"
    out_counts: dict[str, int] = {}
    in_counts: dict[str, int] = {}
    for edge in ARTIFACT_EDGES:
        out_counts[edge.from_tool] = out_counts.get(edge.from_tool, 0) + 1
        in_counts[edge.to_tool] = in_counts.get(edge.to_tool, 0) + 1

    items: list[dict] = []
    for tool_name, module_name, _fn_name, node in registered_tool_defs(tools_dir):
        doc = (ast.get_docstring(node) or "").strip()
        summary = next((line.strip() for line in doc.splitlines() if line.strip()), "")
        flags = annotation_flags(tool_name)
        profiles = sorted(TOOL_PROFILES.get(tool_name, frozenset()))
        ret = node.returns
        has_schema = isinstance(ret, ast.Name) and ret.id.endswith("Result")
        items.append(
            {
                "name": tool_name,
                "module": module_name.split(".")[0],
                "summary": summary,
                "profiles": profiles,
                "read_only": bool(flags["readOnlyHint"]),
                "destructive": bool(flags["destructiveHint"]),
                "open_world": bool(flags["openWorldHint"]),
                "has_schema": has_schema,
                "edges_in": in_counts.get(tool_name, 0),
                "edges_out": out_counts.get(tool_name, 0),
            }
        )
    return sorted(items, key=lambda item: (item["module"], item["name"]))


_GRAPH_STAGES: tuple[dict[str, str], ...] = (
    {"id": "intake", "label_zh": "样本接入与初筛", "label_en": "Intake & Triage"},
    {"id": "analysis", "label_zh": "静态 / 动态分析", "label_en": "Static & Dynamic Analysis"},
    {"id": "transform", "label_zh": "提取 / 求解 / 补丁", "label_en": "Extraction, Solving & Patching"},
    {"id": "outputs", "label_zh": "规则、视图与账本", "label_en": "Rules, Views & Case Ledger"},
)

_INTAKE_TOOLS = frozenset({"re_autopilot_run"})
_OUTPUT_MODULES = frozenset({"case_ledger", "yara_stub", "sigma_stub", "patch_reports", "analysis_notes", "workspace_crud"})
_OUTPUT_TOOLS = frozenset({"inspect_analysis_view", "case_attach_evidence", "make_yara_stub", "make_sigma_stub", "generate_patch_report", "workspace_read_text"})
_TRANSFORM_MODULES = frozenset({"ioc_extract", "crypto_unpack", "mutations", "rizin_write", "debug_scripts", "procmon_filters"})


def _classify_graph_stage(tool_name: str, module: str, edges_in: int, edges_out: int) -> str:
    if tool_name in _INTAKE_TOOLS:
        return "intake"
    if tool_name in _OUTPUT_TOOLS or module in _OUTPUT_MODULES or (edges_out == 0 and edges_in > 0):
        return "outputs"
    if edges_in == 0 and edges_out > 0:
        return "intake"
    if module in _TRANSFORM_MODULES:
        return "transform"
    return "analysis"


def build_mcp_tool_graph(server_tools: list[dict] | None = None) -> dict:
    """Export the wired MCP artifact-edge DAG for the interactive VitePress Tool Graph."""
    from reverselab_mcp.artifact_edges import ARTIFACT_EDGES

    tools = server_tools if server_tools is not None else build_mcp_server_tools()
    by_name = {item["name"]: item for item in tools}

    wired_names: set[str] = set()
    edges_out_list: list[dict] = []
    for edge in ARTIFACT_EDGES:
        wired_names.add(edge.from_tool)
        wired_names.add(edge.to_tool)
        edges_out_list.append(
            {
                "from": edge.from_tool,
                "from_key": edge.from_key,
                "to": edge.to_tool,
                "to_param": edge.to_param,
                "format": edge.format,
                "note": edge.note,
            }
        )

    stage_order = {s["id"]: idx for idx, s in enumerate(_GRAPH_STAGES)}
    nodes: list[dict] = []
    for name in sorted(wired_names):
        meta = by_name.get(name, {})
        module = str(meta.get("module") or "unknown")
        edges_in = int(meta.get("edges_in") or 0)
        edges_out = int(meta.get("edges_out") or 0)
        stage = _classify_graph_stage(name, module, edges_in, edges_out)
        nodes.append(
            {
                "id": name,
                "module": module,
                "stage": stage,
                "summary": str(meta.get("summary") or ""),
                "profiles": list(meta.get("profiles") or []),
                "read_only": bool(meta.get("read_only")),
                "destructive": bool(meta.get("destructive")),
                "open_world": bool(meta.get("open_world")),
                "edges_in": edges_in,
                "edges_out": edges_out,
            }
        )
    nodes.sort(key=lambda n: (stage_order.get(n["stage"], 99), -(n["edges_in"] + n["edges_out"]), n["id"]))
    return {
        "stages": list(_GRAPH_STAGES),
        "nodes": nodes,
        "edges": edges_out_list,
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sidebar = build_sidebar()

    ts_lines = ["// Auto-generated by scripts/misc/gen_vitepress_sidebar.py. Do not edit.", "// Regenerate with: python scripts/misc/gen_vitepress_sidebar.py", ""]
    ts_lines.append("export const sidebar: Record<string, any> = " + json.dumps(sidebar, ensure_ascii=False, indent=2) + ";")
    (OUT_DIR / "sidebar.ts").write_text("\n".join(ts_lines) + "\n", encoding="utf-8")

    counts = board_counts()
    boards_out = {}
    for board, meta in BOARDS.items():
        boards_out[board] = {**meta, **counts[board]}
    (OUT_DIR / "boards.json").write_text(
        json.dumps(boards_out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    (OUT_DIR / "mcp-tools.json").write_text(
        json.dumps(build_mcp_tools(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    server_tools = build_mcp_server_tools()
    (OUT_DIR / "mcp-server-tools.json").write_text(
        json.dumps(server_tools, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    tool_graph = build_mcp_tool_graph(server_tools)
    (OUT_DIR / "mcp-tool-graph.json").write_text(
        json.dumps(tool_graph, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    total_articles = sum(c["articles"] for c in counts.values())
    print(
        f"boards={len(BOARDS)} articles={total_articles} mcp_server_tools={len(server_tools)} "
        f"graph_nodes={len(tool_graph['nodes'])} graph_edges={len(tool_graph['edges'])} -> "
        f"{OUT_DIR / 'sidebar.ts'}, {OUT_DIR / 'boards.json'}, {OUT_DIR / 'mcp-tools.json'}, "
        f"{OUT_DIR / 'mcp-server-tools.json'}, {OUT_DIR / 'mcp-tool-graph.json'}"
    )


if __name__ == "__main__":
    main()
