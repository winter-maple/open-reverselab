"""kb_router 回归测试。

覆盖六个已修复缺陷：
  B1 stdout 编码崩溃（Windows cp936 管道下打印对勾字符 U+2713 抛 UnicodeEncodeError，
     退出码 1，文件路径全丢）
  B2 board 硬编码（apk-reverse / pe-reverse / general 的索引搜不到，静默"无匹配"）
  B3 空 / 过短 query 退化成全库通配（"" 命中 75/75）
  B4 priority 打印但从不参与排序（死字段）
  B5 索引缺失 / 无命中 / 成功 全部退出码 0，下游无法区分
  B6 调用侧 python3 在本机是 Store stub（由 workflow 侧修复，见 CLI 链式调用测试）
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "ctf-website" / "kb_router.py"

kb_router = load_script_module("scripts/ctf-website/kb_router.py", "kb_router_test")


def run_cli(*args: str, env: dict | None = None):
    """跑真实子进程 —— B1 是 stdio 编码问题，只有真管道才复现得出。"""
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, **(env or {})},
        timeout=60,
    )


# ── 原始契约（改动前就存在，必须继续成立） ──


def test_kb_router_prioritizes_jwt_signal():
    entries = kb_router.load_index()
    results = kb_router.search("jwt bearer token in authorization header", entries)

    assert results
    assert results[0]["id"] == "jwt"
    assert "02-auth/jwt/00-overview.md" in results[0]["files"]


def test_kb_router_results_reference_existing_files():
    entries = kb_router.load_index()
    results = kb_router.search("sql injection", entries)

    assert results
    techniques_dir = Path(kb_router.TECHNIQUES_DIR)
    for rel_path in results[0]["files"]:
        assert (techniques_dir / rel_path).is_file()


def test_backward_compatible_module_constants():
    assert Path(kb_router.TECHNIQUES_DIR).is_dir()
    assert Path(kb_router.KB_INDEX).is_file()


# ── B1 stdout 编码崩溃 ──


def test_cli_does_not_crash_on_piped_stdout():
    """旧版在管道下 exit 1 且只在 stdout 留下 130 字符、零个文件路径。"""
    proc = run_cli("jwt")

    assert proc.returncode == 0, proc.stderr
    assert "UnicodeEncodeError" not in proc.stderr
    assert "kb/ctf-website/techniques/02-auth/jwt/00-overview.md" in proc.stdout


def test_cli_output_is_locale_independent():
    """即使父进程声明 ascii，脚本也必须正常输出而非崩溃。"""
    proc = run_cli("--board", "pe-reverse", "脱壳 VMP", env={"PYTHONIOENCODING": "ascii"})

    assert proc.returncode == 0, proc.stderr
    assert "05-crypto-unpack/02-vmp-virtualization-analysis.md" in proc.stdout


# ── B2 board 硬编码 ──


def test_all_boards_have_loadable_index():
    for board in kb_router.BOARDS:
        assert kb_router.load_index(board), f"{board} index is empty or unreadable"


def test_collect_reaches_non_default_boards():
    results, unavailable = kb_router.collect("脱壳", ["pe-reverse"])

    assert not unavailable
    assert results
    assert results[0]["board"] == "pe-reverse"
    assert results[0]["entry"]["id"] == "crypto-unpack"


def test_cli_board_flag_reaches_pe_reverse():
    """改动前这条命令输出 'No matches'，尽管索引里就有对应的 VMP 文档。"""
    proc = run_cli("--board", "pe-reverse", "脱壳 VMP")

    assert proc.returncode == 0, proc.stderr
    assert "05-crypto-unpack/02-vmp-virtualization-analysis.md" in proc.stdout


def test_cli_accepts_comma_separated_boards():
    proc = run_cli("--board", "apk-reverse,pe-reverse", "vmp")

    assert proc.returncode == 0, proc.stderr
    assert "boards=apk-reverse, pe-reverse" in proc.stdout


# ── B3 空 / 过短 query ──


@pytest.mark.parametrize("query", ["", "   ", "a"])
def test_degenerate_query_is_rejected(query):
    entries = kb_router.load_index()
    assert kb_router.search_scored(query, entries) == []


def test_empty_signal_field_cannot_match_everything():
    """'' in query 恒真 —— 空 signal 条目不得得分。"""
    entries = [{"id": "x", "priority": 10, "signals": [""], "files": [""]}]
    assert kb_router.search_scored("jwt", entries) == []


def test_cli_rejects_empty_query(capsys):
    assert kb_router.main([""]) == kb_router.EXIT_USAGE


def test_cli_rejects_short_query(capsys):
    assert kb_router.main(["a"]) == kb_router.EXIT_USAGE


# ── B4 priority 参与排序 ──


def test_priority_breaks_score_ties():
    entries = [
        {"id": "low", "priority": 7, "signals": ["same"], "files": []},
        {"id": "high", "priority": 10, "signals": ["same"], "files": []},
    ]

    ranked = [r["entry"]["id"] for r in kb_router.search_scored("same", entries)]

    assert ranked == ["high", "low"]


def test_higher_score_still_outranks_higher_priority():
    entries = [
        {"id": "weak", "priority": 10, "signals": ["weak"], "files": []},
        {"id": "strong", "priority": 7, "signals": ["strong", "strong two"], "files": []},
    ]

    ranked = [r["entry"]["id"] for r in kb_router.search_scored("strong strong two", entries)]

    assert ranked[0] == "strong"


def test_short_query_does_not_match_mid_word():
    """短查询的反向包含必须落在词边界上。

    "rag" 曾命中 "page cache poisoning" 里的子串，把 AI 安全问题路由到
    内核页缓存文章。正向包含（signal in query）不受此限制。
    """
    entries = [
        {"id": "kernel-page-cache", "priority": 9,
         "signals": ["page cache poisoning"], "files": []},
        {"id": "ai-security", "priority": 8,
         "signals": ["rag"], "files": []},
    ]

    ranked = [r["entry"]["id"] for r in kb_router.search_scored("rag", entries)]
    assert ranked == ["ai-security"]

    # 长查询仍可做子串反向匹配
    ranked = [r["entry"]["id"] for r in kb_router.search_scored("poisoning", entries)]
    assert "kernel-page-cache" in ranked


def test_signal_inside_long_query_still_matches():
    """signal 出现在 query 里是正向匹配，不受短查询限制。"""
    entries = [{"id": "jwt", "priority": 10, "signals": ["alg:none"], "files": []}]

    ranked = [r["entry"]["id"] for r in kb_router.search_scored("jwt alg:none bypass", entries)]
    assert ranked == ["jwt"]


# ── B5 退出码语义 ──


def test_exit_codes_are_distinguishable(capsys):
    assert kb_router.main(["jwt"]) == kb_router.EXIT_OK
    assert kb_router.main(["qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH
    assert kb_router.main(["--board", "nope", "jwt"]) == kb_router.EXIT_USAGE
    assert kb_router.main(["--list"]) == kb_router.EXIT_OK


def test_missing_index_exits_3(monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(kb_router.BOARDS, "ghost", str(tmp_path / "ghost" / "techniques"))

    assert kb_router.main(["--board", "ghost", "jwt"]) == kb_router.EXIT_INDEX
    assert "index unavailable" in capsys.readouterr().out


def test_corrupt_index_exits_3(monkeypatch, tmp_path, capsys):
    techniques = tmp_path / "broken" / "techniques"
    techniques.mkdir(parents=True)
    (techniques / "kb-index.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setitem(kb_router.BOARDS, "broken", str(techniques))

    assert kb_router.main(["--board", "broken", "jwt"]) == kb_router.EXIT_INDEX
    assert "index unavailable" in capsys.readouterr().out


def test_load_index_raises_instead_of_silently_returning_empty(monkeypatch, tmp_path):
    monkeypatch.setitem(kb_router.BOARDS, "ghost2", str(tmp_path / "nope"))

    with pytest.raises(kb_router.IndexUnavailable):
        kb_router.load_index("ghost2")


def test_one_broken_board_does_not_block_the_others(monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(kb_router.BOARDS, "ghost3", str(tmp_path / "nope"))

    assert kb_router.main(["--board", "ghost3,ctf-website", "jwt"]) == kb_router.EXIT_OK
    out = capsys.readouterr().out
    assert "board 'ghost3' skipped" in out
    assert "02-auth/jwt/00-overview.md" in out


# ── 参数路径上的静默假阴性（复核发现，N1/N2/N3） ──


@pytest.mark.parametrize("spec", [",", " ", ",,", " , "])
def test_board_spec_without_valid_names_is_usage_error(spec, capsys):
    """--board 只有分隔符时一个 board 都不会被搜，必须报用法错误。

    否则会打印 "No matches" 并以 1 退出 —— 与"信号确实无覆盖"无法区分。
    """
    assert kb_router.main(["--board", spec, "jwt"]) == kb_router.EXIT_USAGE
    assert "未指定有效板块" in capsys.readouterr().out


def test_all_conflicts_with_board(capsys):
    """--all 不得静默覆盖 --board，否则打错板块名永远暴露不出来。"""
    with pytest.raises(SystemExit) as exc:
        kb_router.main(["--all", "--board", "nope", "jwt"])

    assert exc.value.code == kb_router.EXIT_USAGE


def test_all_alone_still_works(capsys):
    assert kb_router.main(["--all", "jwt"]) == kb_router.EXIT_OK

    out = capsys.readouterr().out
    assert f"[boards={', '.join(kb_router.BOARDS)}]" in out
    assert "kb/ctf-website/techniques/02-auth/jwt/00-overview.md" in out


@pytest.mark.parametrize("value", ["0", "-5", "-1"])
def test_non_positive_top_is_usage_error(value, capsys):
    """静默钳到 1 会让 --top 0 与 --top -5 输出完全相同且都成功。"""
    assert kb_router.main(["--top", value, "jwt"]) == kb_router.EXIT_USAGE
    assert "--top 必须 >= 1" in capsys.readouterr().out


def test_top_above_cap_is_clamped_not_an_error(capsys):
    assert kb_router.main(["--top", str(kb_router.TOP_MAX + 500), "jwt"]) == kb_router.EXIT_OK

    out = capsys.readouterr().out
    assert "02-auth/jwt/00-overview.md" in out
    assert "error:" not in out


def test_partial_board_unavailable_with_no_match_reports_no_match(monkeypatch, tmp_path, capsys):
    """可用 board 确实无命中时，退出码应表达"无命中"(1)，而不是"索引不可用"(3)。

    被跳过的 board 仍需以警告形式可见，避免静默降级。
    """
    monkeypatch.setitem(kb_router.BOARDS, "ghost5", str(tmp_path / "nope"))

    assert kb_router.main(["--board", "ghost5,ctf-website", "qzxqzxqzxqzx"]) == (
        kb_router.EXIT_NO_MATCH
    )
    out = capsys.readouterr().out
    assert "board 'ghost5' skipped" in out


def test_broken_pipe_does_not_traceback():
    """下游提前关闭管道（`| head`）应静默退出，而不是抛 BrokenPipeError/OSError。

    必须用 `-u` 强制子进程无缓冲：否则 Windows 上子进程块缓冲 (8KB)，本例输出
    只有 ~3KB，会整体在进程退出时一次写出——那时管道句柄还没被父进程关闭，
    走不到出错路径，测试就变成空过（CI 上曾因此长期假绿）。
    Windows 写入已关闭管道抛的是 OSError(EINVAL)，不是 BrokenPipeError，
    所以两种异常都要拦住。
    """
    proc = subprocess.Popen(
        [sys.executable, "-u", str(CLI), "--all", "pack"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc.stdout.readline()
    proc.stdout.close()
    stderr = proc.stderr.read().decode("utf-8", "replace")
    proc.stderr.close()
    code = proc.wait(timeout=60)

    assert code == 0, stderr
    assert "BrokenPipeError" not in stderr
    assert "OSError" not in stderr
    assert "Traceback" not in stderr


def test_broken_pipe_immediate_close_does_not_traceback():
    """连第一行都不读、直接关管道（`cmd | head -0` 之类）同样不得抛栈。

    这是比 readline() 更严苛的路径：子进程可能对"从未被读取过的已关闭管道"
    写第一行。Windows 实测抛 EINVAL，必须与 EPIPE 同样静默处理。
    """
    proc = subprocess.Popen(
        [sys.executable, "-u", str(CLI), "--all", "pack"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc.stdout.close()
    stderr = proc.stderr.read().decode("utf-8", "replace")
    proc.stderr.close()
    code = proc.wait(timeout=60)

    assert code == 0, stderr
    assert "Traceback" not in stderr
    assert "OSError" not in stderr


# ── generate_llms_txt 的日期归一化 ──

def test_generated_date_normalization_ignores_the_date_only():
    """比对 --check 时必须忽略 "Generated: <date>"，否则跨天必然误报 STALE。"""
    gen = load_script_module("scripts/misc/generate_llms_txt.py", "gen_llms_test")

    older = "Generated: 2026-08-09\nbody line\n" * 3
    newer = "Generated: 2031-01-01\nbody line\n" * 3

    assert gen._comparable(older) == gen._comparable(newer)
    # 归一化只吃掉日期，真实内容差异必须仍然可见
    assert gen._comparable("Generated: 2026-08-09\nA\n") != gen._comparable(
        "Generated: 2026-08-09\nB\n"
    )


# ── frontmatter 块标量解析（空摘要回归） ──


def test_block_scalar_field_is_collected_not_returned_as_indicator():
    """`summary: >` 曾把指示符 `>` 当值返回，产出 191 条空摘要。

    单行分支若先命中，值就是字面量 ">"——truthy 但无语义，且 --check
    因两侧同坏而恒等通过，CI 抓不到。
    """
    gen = load_script_module("scripts/misc/generate_llms_txt.py", "gen_llms_block_test")

    text = (
        "---\n"
        "id: \"x/y\"\n"
        "title: \"标题\"\n"
        "summary: >\n"
        "  第一行内容。\n"
        "  第二行内容。\n"
        "keywords:\n"
        "  - a\n"
        "---\n"
        "\n# body\n"
    )
    val = gen._get_frontmatter_field(text, "summary")
    assert val == "第一行内容。 第二行内容。", repr(val)
    # 关键回归点：绝不能是块标量指示符本身
    assert val != ">"


def test_block_scalar_forms_and_fallbacks():
    """`>` / `|` / 带 +/- 的变体都要被识别；单行与缺失字段行为不变。"""
    gen = load_script_module("scripts/misc/generate_llms_txt.py", "gen_llms_block2_test")

    def fm(field_line: str, body_lines: list[str]) -> str:
        joined = "\n".join(f"  {b}" for b in body_lines)
        return f"---\nid: \"x\"\n{field_line}\n{joined}\nkeywords:\n  - a\n---\n"

    assert gen._get_frontmatter_field(fm("summary: >", ["A", "B"]), "summary") == "A B"
    assert gen._get_frontmatter_field(fm("summary: |", ["A", "B"]), "summary") == "A B"
    assert gen._get_frontmatter_field(fm("summary: >-", ["A", "B"]), "summary") == "A B"

    # 单行值（引号 / 裸值）保持原语义
    assert gen._get_frontmatter_field('---\nid: "x"\nsummary: "inline"\n---\n', "summary") == "inline"
    assert gen._get_frontmatter_field("---\nid: \"x\"\nsummary: bare\n---\n", "summary") == "bare"
    # 字段缺失
    assert gen._get_frontmatter_field('---\nid: "x"\n---\n', "summary") == ""
    # 无 frontmatter
    assert gen._get_frontmatter_field("# just body\n", "summary") == ""


def test_real_articles_have_nonempty_summaries():
    """对真实 KB 全量断言：任何一篇文章的 summary 都不得为空或指示符。

    这是把"空摘要"这类整体退化挡在 CI 里的守门测试——比抽样更能反映
    llms.txt / llms-full.txt 的实际质量。
    """
    gen = load_script_module("scripts/misc/generate_llms_txt.py", "gen_llms_real_test")

    articles = gen.collect_articles()
    assert articles, "KB 为空？"
    bad = [
        (a["board"], a["title"], repr(a["summary"])[:60])
        for a in articles
        if not a["summary"] or a["summary"].strip() in (">", "|", ">-", "|-")
    ]
    assert not bad, f"存在空/无效摘要: {bad[:5]}"


# ── 机器可读输出 ──


def test_json_output_is_pure_ascii_and_parsable():
    proc = run_cli("--json", "jwt")

    assert proc.returncode == 0, proc.stderr
    proc.stdout.encode("ascii")  # 任何编码的管道都能安全消费
    payload = json.loads(proc.stdout)
    assert payload["total"] >= 1
    assert payload["boards"] == ["ctf-website"]
    assert payload["results"][0]["files"][0]["exists"] is True


def test_json_no_match_still_emits_valid_json():
    proc = run_cli("--json", "qzxqzxqzxqzx")

    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["total"] == 0
    assert payload["results"] == []


def test_json_index_unavailable_still_emits_valid_json(monkeypatch, tmp_path, capsys):
    """传了 --json 就必须吐 JSON —— 否则机器消费方 json.loads() 会撞上错误文本。"""
    monkeypatch.setitem(kb_router.BOARDS, "ghost4", str(tmp_path / "nope"))

    assert kb_router.main(["--json", "--board", "ghost4", "jwt"]) == kb_router.EXIT_INDEX

    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 0
    assert "ghost4" in payload["unavailable"]


def test_list_reports_every_board(capsys):
    assert kb_router.main(["--list"]) == kb_router.EXIT_OK

    out = capsys.readouterr().out
    for board in kb_router.BOARDS:
        assert board in out


# ── 无命中提示的入口文档必须真实存在 ──


def test_entry_doc_resolves_to_an_existing_path_for_every_board():
    """硬写 attack-network.md 会给出不存在的路径（windows 板块没有该文件）。"""
    for board in kb_router.BOARDS:
        hint = kb_router._entry_doc(board)
        assert (ROOT / hint).exists(), f"{board} 的入口提示指向不存在的文件: {hint}"


def test_no_match_hint_prefers_attack_network_when_present(capsys):
    """windows 板块已补 attack-network.md，无命中时应指向它而不是 README。"""
    assert kb_router.main(["--board", "windows", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    out = capsys.readouterr().out
    assert "kb/windows/techniques/attack-network.md" in out


def test_no_match_hint_keeps_attack_network_when_present(capsys):
    assert kb_router.main(["--board", "ctf-website", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    assert "kb/ctf-website/techniques/attack-network.md" in capsys.readouterr().out


def test_no_match_hint_lists_every_searched_board(capsys):
    assert kb_router.main(["--all", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    out = capsys.readouterr().out
    for board in kb_router.BOARDS:
        assert f"kb/{board}/" in out


def test_planned_entry_surfaces_status(tmp_path, monkeypatch):
    """已登记但无正文的条目要标 status: planned。

    零文件命中必须能和「路由失败」区分开，否则 agent 会当成工具缺陷。
    用合成索引断言 —— 真实索引里的 planned 条目会随文章落地归零，
    不能拿它当固定夹具。
    """
    board_dir = tmp_path / "techniques"
    board_dir.mkdir()
    (board_dir / "kb-index.json").write_text(
        json.dumps({
            "version": "1.0",
            "entries": [
                {"id": "planned-topic", "signals": ["lora"], "files": [],
                 "priority": 8, "status": "planned"},
            ],
        }),
        encoding="utf-8",
    )
    monkeypatch.setitem(kb_router.BOARDS, "fixture", str(board_dir))

    results = kb_router.collect("lora", ["fixture"])[0]
    assert results
    entry = results[0]["entry"]
    assert entry["files"] == []
    assert entry.get("status") == "planned"

    # search_scored 也要保留 status，供 --json 输出使用
    scored = kb_router.search_scored("lora", [entry], "fixture")
    assert scored[0]["entry"].get("status") == "planned"


# ── CLI / MCP 打分一致性（防两份实现静默漂移） ──

MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"


def _mcp_web_ctf():
    if str(MCP_ROOT) not in sys.path:
        sys.path.insert(0, str(MCP_ROOT))
    from reverselab_mcp.tools import web_ctf

    return web_ctf


def test_cli_and_mcp_scoring_stay_in_parity():
    """CLI 与 MCP 各维护一份打分实现，本测试用全库 id/signal 做广谱比对。

    任一侧改了权重、排序或守卫而没同步，这里立刻失败。
    """
    web_ctf = _mcp_web_ctf()

    queries: set[tuple[str, str]] = set()
    for board in kb_router.BOARDS:
        for entry in kb_router.load_index(board):
            queries.add((board, entry.get("id", "")))
            for signal in entry.get("signals") or []:
                if isinstance(signal, str):
                    queries.add((board, signal))
        for degenerate in ("", "a", "   ", "qzxqzxqzxqzx"):
            queries.add((board, degenerate))

    mismatches = []
    for board, query in sorted(queries):
        cli_ids = [
            r["entry"]["id"]
            for r in kb_router.search_scored(query, kb_router.load_index(board), board)
        ][:10]
        mcp_ids = [item["id"] for item in web_ctf.kb_router(query, board)["top"]]
        if cli_ids != mcp_ids:
            mismatches.append((board, query, cli_ids[:3], mcp_ids[:3]))

    assert not mismatches, f"CLI/MCP 打分漂移: {mismatches[:5]}"
    assert len(queries) > 500, "查询集过小，起不到防漂移作用"


# ── MCP README 工具表与实现防漂移 ──

MCP_README = MCP_ROOT / "README.md"
MCP_TOOLS_DIR = MCP_ROOT / "reverselab_mcp" / "tools"


def _registered_tool_names() -> set[str]:
    """从 tools 包提取 @_tool() 注册的工具名（无需导入 mcp 依赖）。

    2026-10-13: 装饰器从 `@mcp.tool()` 改为 `@_tool()`，注解由
    `reverselab_mcp.effects` 按函数名派生。2026-10-24 并源后注册发生在
    各 tools 模块的实现函数上，扫描入口换成共享的 registered_tool_defs。
    """
    from reverselab_mcp.effects import registered_tool_defs

    return {tool for tool, _module, _func, _node in registered_tool_defs(MCP_TOOLS_DIR)}


def test_mcp_readme_lists_only_registered_tools():
    """README 里反引号包裹的 MCP 工具名必须真实存在。

    旧 README 列过 7 个根本不存在的工具（pe_info / toolbox_run / mcp_self_update …），
    文档与实现严重漂移且无人察觉。这里把"README 提到的工具名"全部对照注册表。
    """
    import re

    registered = _registered_tool_names()
    assert len(registered) >= 100, f"注册表提取异常，只找到 {len(registered)} 个"

    readme = MCP_README.read_text(encoding="utf-8")
    # 只认工具段里的 `name`；排除已知的非工具标识
    mentioned = set(re.findall(r"`([a-z][a-z0-9_]{2,})`", readme))
    non_tools = {
        "reverse_lab_tools", "mcp_json", "dry_run", "launch", "run", "true", "false",
        "uv", "pip", "json", "python", "bash",
    }
    prefixes = (
        "android_", "ghidra_", "rizin_", "toolbox_", "workspace_", "kb_", "ctf_",
        "mcp_", "procmon_", "sample_", "patch_", "pe_", "python_re_", "make_",
        "solve_", "carve_", "extract_", "postprocess_", "parse_", "generate_",
        "run_", "burp_", "import_", "list_", "move_", "delete_", "copy_",
        "rename_", "quarantine_", "refine_", "search_", "die_", "hash_", "http_",
        "triage_", "project_",
    )
    suspicious = {
        name
        for name in mentioned - registered - non_tools
        if name.startswith(prefixes)
    }
    assert not suspicious, f"README 引用了不存在的工具: {sorted(suspicious)}"


def test_mcp_readme_covers_most_registered_tools():
    """反向检查：README 至少要提到大多数已注册工具，否则说明表已废弃。"""
    registered = _registered_tool_names()
    readme = MCP_README.read_text(encoding="utf-8")

    missing = sorted(name for name in registered if name not in readme)
    # 允许少量遗漏（表是"主要工具"），但不得超过 15%
    assert len(missing) <= len(registered) * 0.15, (
        f"README 未覆盖 {len(missing)}/{len(registered)} 个已注册工具: {missing[:10]}"
    )


# ── P1-2: 短信号词边界、CJK 滑窗切词、MCP kb_* 修复 ──


@pytest.mark.parametrize(
    "query,forbidden_id",
    [
        ("apple", "prototype-pollution"),
        ("driver", "crypto"),
        ("javascript", "ioc"),
        ("email", "ai-security"),
        ("windows", "websocket"),
        ("oauth2", "http2"),
        ("google", "go-binary"),
    ],
)
def test_short_ascii_signals_do_not_false_match_inside_longer_words(query, forbidden_id):
    web_ctf = _mcp_web_ctf()
    res = web_ctf.kb_router(query)
    hit_ids = {item["id"] for item in res["top"]}
    assert forbidden_id not in hit_ids, (query, forbidden_id, res["top"])


def test_cjk_sliding_bigrams_capture_odd_offset_terms():
    assert "反调" in kb_router._cjk_subtokens("过反调试")
    assert "调试" in kb_router._cjk_subtokens("过反调试")
    assert "免杀" in kb_router._cjk_subtokens("做免杀的")


def test_mcp_kb_router_supports_comma_boards_and_surfaces_short_query_error():
    web_ctf = _mcp_web_ctf()
    multi = web_ctf.kb_router("vmp", board="apk-reverse,pe-reverse")
    assert multi["boards_searched"] == ["apk-reverse", "pe-reverse"]
    assert multi["total"] > 0

    bad = web_ctf.kb_router("a", board="ctf-website")
    assert bad["total"] == 0
    assert bad["top"] == []
    assert bad.get("error")


def test_mcp_kb_read_file_resolves_board_readme_and_checklists():
    web_ctf = _mcp_web_ctf()
    readme = web_ctf.kb_read_file("kb/ctf-website/README.md")
    assert "error" not in readme
    assert readme["path"].replace("\\", "/") == "kb/ctf-website/README.md"

    checklist = web_ctf.kb_read_file("kb/ctf-website/checklists/attack-matrix.md")
    assert "error" not in checklist
    assert checklist["path"].replace("\\", "/") == "kb/ctf-website/checklists/attack-matrix.md"


def test_mcp_kb_catalog_total_files_matches_category_sum():
    web_ctf = _mcp_web_ctf()
    cat = web_ctf.kb_catalog("ctf-website")["boards"]["ctf-website"]
    cat_sum = sum(c["file_count"] for c in cat["categories"].values())
    assert cat["total_files"] == cat_sum == 118
    assert cat["has_attack_network"] is True
