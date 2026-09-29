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

# GUI workbench 不保证存在：上游已用 desktop/ 取代并删除了 scripts/gui/。
# 缺失时不能让它把整个测试文件拖成收集失败，只跳过依赖它的两个用例。
GUI_SERVER_PATH = ROOT / "scripts" / "gui" / "reverselab_gui_server.py"
gui_server = (
    load_script_module("scripts/gui/reverselab_gui_server.py", "gui_server_test")
    if GUI_SERVER_PATH.is_file()
    else None
)
requires_gui = pytest.mark.skipif(
    gui_server is None, reason="GUI workbench 不存在（上游已用 desktop/ 取代 scripts/gui/）"
)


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


@requires_gui
def test_gui_server_decodes_cli_output_as_utf8():
    """GUI 走 subprocess 管道，必须按 UTF-8 解码，否则中文信号乱码。"""
    raw = gui_server.run_kb_router_raw("支付")

    assert raw["exit"] == 0, raw["stderr"]
    assert "12-payment" in raw["stdout"]
    assert "\ufffd" not in raw["stdout"]  # 无替换字符
    assert "支付" in raw["stdout"]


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
    """下游提前关闭管道（`| head`）应静默退出，而不是抛 BrokenPipeError。"""
    proc = subprocess.Popen(
        [sys.executable, str(CLI), "--all", "pack"],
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
    assert "Traceback" not in stderr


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


def test_no_match_hint_falls_back_to_board_readme(capsys):
    assert kb_router.main(["--board", "windows", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    out = capsys.readouterr().out
    assert "kb/windows/README.md" in out
    assert "attack-network" not in out


def test_no_match_hint_keeps_attack_network_when_present(capsys):
    assert kb_router.main(["--board", "ctf-website", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    assert "kb/ctf-website/techniques/attack-network.md" in capsys.readouterr().out


def test_no_match_hint_lists_every_searched_board(capsys):
    assert kb_router.main(["--all", "qzxqzxqzxqzx"]) == kb_router.EXIT_NO_MATCH

    out = capsys.readouterr().out
    for board in kb_router.BOARDS:
        assert f"kb/{board}/" in out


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


@requires_gui
def test_gui_route_signal_delegates_to_mcp_scoring():
    """GUI 不再自持打分实现；空 query 不得返回全库（旧实现会返回 75 条）。"""
    web_ctf = _mcp_web_ctf()

    assert gui_server.route_signal("") == []
    assert gui_server.route_signal("a") == []

    gui_items = gui_server.route_signal("jwt")
    mcp_items = web_ctf.kb_router("jwt", "ctf-website")["top"]

    assert [item["id"] for item in gui_items] == [item["id"] for item in mcp_items]
    # 前端契约：data-technique 必须是相对 techniques 的路径
    first = gui_items[0]["files"][0]
    assert first["path"] == "02-auth/jwt/00-overview.md"
    assert first["display"] == "kb/ctf-website/techniques/02-auth/jwt/00-overview.md"
    assert first["exists"] is True
