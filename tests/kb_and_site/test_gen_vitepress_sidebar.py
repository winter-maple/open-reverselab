"""gen_vitepress_sidebar 回归测试。

覆盖修复的三个缺陷（都会影响已发布站点）：
  1. 只扫一层 cat.glob("*.md") → 二级分类整段丢失
     （ctf-website 的 10 篇 02-auth/jwt/* 完全不在站点导航里）
  2. 分类内的 README.md 被当成文章 → 导航出现标题为 "README" 的项、篇数虚高
  3. 无条件给每个板块加"攻击网"链接 → windows 没有 attack-network.md，生成死链
"""

from __future__ import annotations

from collections import Counter

from conftest import load_script_module


sidebar_gen = load_script_module("scripts/misc/gen_vitepress_sidebar.py", "gen_vitepress_sidebar_test")
llms_gen = load_script_module("scripts/misc/generate_llms_txt.py", "gen_llms_for_sidebar_test")

KB = sidebar_gen.KB


def _links(items) -> list[str]:
    """展平 sidebar 树，取出所有 link。"""
    out: list[str] = []
    for item in items:
        if "link" in item:
            out.append(item["link"])
        out.extend(_links(item.get("items") or []))
    return out


def test_board_counts_agree_with_docs_generator():
    """两个独立实现的篇数口径必须一致，否则站点首页与 kb/README.md 数字对不上。"""
    counts = sidebar_gen.board_counts()
    docs = Counter(a["board"] for a in llms_gen.collect_articles())

    assert set(counts) == set(docs)
    for board, entry in counts.items():
        assert entry["articles"] == docs[board], f"{board}: {entry['articles']} != {docs[board]}"


def test_nested_category_articles_are_included():
    """02-auth/jwt/ 是二级分类，整段 10 篇必须出现在导航里。"""
    auth = KB / "ctf-website" / "techniques" / "02-auth"
    links = _links(sidebar_gen.sidebar_items(auth, "/kb/ctf-website/techniques/02-auth"))

    jwt = [link for link in links if "/jwt/" in link]
    assert len(jwt) == 10
    assert "/kb/ctf-website/techniques/02-auth/jwt/01-alg-none.md" in jwt
    # 一级目录下自己的文章也要在
    assert "/kb/ctf-website/techniques/02-auth/oauth-sso.md" in links


def test_landing_pages_are_not_navigation_articles():
    """README / attack-network 是落地页，不能作为文章项出现。"""
    for board in sidebar_gen.BOARDS:
        techniques = KB / board / "techniques"
        for cat in techniques.iterdir():
            if not cat.is_dir():
                continue
            links = _links(sidebar_gen.sidebar_items(cat, f"/kb/{board}/techniques/{cat.name}"))
            assert not any(link.endswith("/README.md") for link in links), f"{board}/{cat.name}"
            assert not any("attack-network" in link for link in links), f"{board}/{cat.name}"


def test_attack_network_link_only_for_boards_that_have_it():
    sidebar = sidebar_gen.build_sidebar()

    for board in sidebar_gen.BOARDS:
        key = f"/kb/{board}/"
        assert key in sidebar, f"sidebar key must be a VitePress route prefix: {key}"
        links = _links(sidebar[key])
        has_page = (KB / board / "techniques" / "attack-network.md").is_file()
        assert any("attack-network" in link for link in links) is has_page, board


def test_windows_board_keeps_article_and_landing_page():
    sidebar = sidebar_gen.build_sidebar()
    links = _links(sidebar["/kb/windows/"])

    assert "/kb/windows/README" in links
    assert "/kb/windows/techniques/notepadpp-config-injection.md" in links
    assert any("attack-network" in link for link in links)


def test_every_sidebar_link_target_exists():
    """生成的每个链接都必须指向真实文件（死链会被发布到站点上）。"""
    sidebar = sidebar_gen.build_sidebar()

    for route_prefix, groups in sidebar.items():
        assert route_prefix.startswith("/kb/") and route_prefix.endswith("/"), route_prefix
        for link in _links(groups):
            rel = link.lstrip("/")
            if link.endswith("/README"):
                target = KB.parent / f"{rel}.md"
            elif link.endswith("/attack-network"):
                target = KB.parent / f"{rel}.md"
            else:
                target = KB.parent / rel
            assert target.is_file(), f"死链: {link} -> {target}"


def test_board_categories_count_top_level_only():
    """分类数按一级目录计：02-auth/jwt 归入 02-auth，不再额外算一类。

    站点首页与 kb/README.md 用的是同一个 categories 字段，口径不一致时
    ctf-website 会显示 26 类而文档写 25 类。
    """
    counts = sidebar_gen.board_counts()

    assert counts["ctf-website"]["categories"] == 25
    assert counts["apk-reverse"]["categories"] == 8
    assert counts["pe-reverse"]["categories"] == 10
    assert counts["general"]["categories"] == 11
    # windows 是平铺结构，没有分类目录
    assert counts["windows"]["categories"] == 0


def test_build_mcp_server_tools_exports_all_registered_tools():
    tools = sidebar_gen.build_mcp_server_tools()
    assert len(tools) == 144
    names = {t["name"] for t in tools}
    assert {"kb_router", "triage_pe", "android_app_baseline", "mcp_tool_graph", "triage_macho", "inspect_rust_binary", "inspect_firmware_image", "inspect_java_archive", "inspect_delivery_artifact", "inspect_script_artifact", "scan_sample_directory", "extract_obfuscated_strings", "diff_binary_artifacts", "inspect_il2cpp_metadata", "inspect_windows_dfir", "re_autopilot_run"} <= names
    for t in tools:
        assert t["profiles"], f"{t['name']} missing profiles"
        assert isinstance(t["read_only"], bool)
        assert isinstance(t["destructive"], bool)
        assert t["summary"], f"{t['name']} missing summary"


def test_build_mcp_tool_graph_exports_valid_dag_payload():
    graph = sidebar_gen.build_mcp_tool_graph()
    assert len(graph["stages"]) == 4
    node_ids = {n["id"] for n in graph["nodes"]}
    assert len(node_ids) >= 54
    assert len(graph["edges"]) >= 119
    assert {"re_autopilot_run", "triage_apk", "triage_elf", "triage_macho", "inspect_rust_binary", "inspect_firmware_image", "inspect_java_archive", "inspect_delivery_artifact", "inspect_script_artifact", "scan_sample_directory", "extract_obfuscated_strings", "diff_binary_artifacts", "inspect_il2cpp_metadata", "inspect_windows_dfir", "triage_pe", "inspect_analysis_view", "case_attach_evidence"} <= node_ids
    for edge in graph["edges"]:
        assert edge["from"] in node_ids
        assert edge["to"] in node_ids
        assert edge["from_key"]
        assert edge["to_param"]
