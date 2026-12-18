#!/usr/bin/env python3
"""
Knowledge Base Router — 按信号搜索相关技术文件。

Usage:
    python scripts/ctf-website/kb_router.py "jwt"
    python scripts/ctf-website/kb_router.py "sql injection"
    python scripts/ctf-website/kb_router.py --board pe-reverse "脱壳 VMP"
    python scripts/ctf-website/kb_router.py --board apk-reverse,pe-reverse "rc4"
    python scripts/ctf-website/kb_router.py --all "protobuf"
    python scripts/ctf-website/kb_router.py --list
    python scripts/ctf-website/kb_router.py --json "jwt"

Exit codes:
    0  有命中
    1  无命中
    2  用法 / 参数错误（含空 query、过短 query、未知 board）
    3  索引不可用（kb-index.json 缺失或损坏）

约定：传了 --json 时 stdout 恒为合法 JSON（含无命中与索引不可用两种失败），
语义只由退出码表达，机器消费方可以直接 json.loads()。

输出编码契约：非 tty（管道 / 重定向 / subprocess 捕获）下 stdout 是 UTF-8，
消费方必须按 UTF-8 解码；真控制台沿用原生编码。--json 恒为纯 ASCII，
任何编码下都能安全解析，不确定时优先用 --json。

Windows 说明：非 tty（管道 / 重定向 / agent 捕获）强制 UTF-8 输出，真控制台沿用原生编码；
两者都把编码错误降级为替换，不再抛 UnicodeEncodeError。--json 恒为纯 ASCII。
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import sys
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from reverselab_core.boards import (  # noqa: E402
    BOARD_ALIASES as _CORE_BOARD_ALIASES,
    DEFAULT_KB_BOARD as DEFAULT_BOARD,
    kb_board_dirs,
)
from reverselab_core.kb_search import (  # noqa: E402, F401
    MIN_QUERY_LEN,
    MIN_REVERSE_SUBSTRING_LEN,
    SCORE_FILE,
    SCORE_ID,
    SCORE_SIGNAL,
    SCORE_TOKEN_FILE,
    SCORE_TOKEN_ID,
    SCORE_TOKEN_SIGNAL,
    _KB_INDEX_CACHE,
    cjk_subtokens as _cjk_subtokens,
    has_cjk as _has_cjk,
    is_valid_query as _is_valid_query,
    load_index_cached,
    score_entry as _score_entry,
    search_entries,
    signal_matches as _signal_matches,
)

KB_ROOT = os.path.join(ROOT, "kb")
BOARDS: dict[str, str] = {
    board: str(path) for board, path in kb_board_dirs(Path(ROOT)).items()
}

# 向后兼容：旧调用方（tests/test_kb_router.py、GUI）直接引用这两个常量
TECHNIQUES_DIR = BOARDS[DEFAULT_BOARD]
KB_INDEX = os.path.join(TECHNIQUES_DIR, "kb-index.json")

TOP_DEFAULT = 10
TOP_MAX = 50

BOARD_ALIASES: dict[str, str] = {
    **{board: board for board in BOARDS},
    **_CORE_BOARD_ALIASES,
}
EXIT_OK = 0
EXIT_NO_MATCH = 1
EXIT_USAGE = 2
EXIT_INDEX = 3

OK_MARK = "[OK]"
MISS_MARK = "[--]"


class IndexUnavailable(RuntimeError):
    """kb-index.json 缺失或损坏。

    旧版这里静默 return []，调用方无法把它和"信号无命中"区分开；
    现在显式抛出，由 main() 映射成退出码 3。
    """


def _stream_is_tty(stream) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except Exception:
        return False


def _configure_stdio() -> None:
    """按消费方选择输出编码，并让编码错误永不致命。

    Windows 上 PEP 528 让真实控制台走 UTF-8，只有重定向/管道才回落 locale (cp936)
    —— 而管道恰好是 agent、GUI、workflow 捕获输出的场景。因此：
      - 非 tty（管道 / 重定向）→ 强制 UTF-8：消费方普遍按 UTF-8 解码，
        中文不再乱码，原本的对勾/叉号字符 (U+2713 / U+2717) 也不会再触发
        UnicodeEncodeError；
      - 真 tty → 保持原生编码（Windows 已是 UTF-8），只把编码错误降级为替换。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if _stream_is_tty(stream):
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _raise_broken_pipe(exc: OSError) -> None:
    """把"下游管道已关闭"的 OSError 归一化成 BrokenPipeError。

    POSIX 写入已关闭管道抛 EPIPE（即 BrokenPipeError）；Windows 抛的是
    EINVAL（errno 22, "Invalid argument"，实测 3.11/3.12/3.13 一致），
    不归一化就会在 `| head` 场景抛 traceback + 退出码 1。其它 errno 原样抛出。
    """
    if exc.errno in (errno.EPIPE, errno.EINVAL):
        raise BrokenPipeError(exc.errno, exc.strerror or "broken pipe") from exc
    raise exc


def _emit(text: str = "") -> None:
    """绝不因编码/管道问题抛出异常的 print。"""
    if sys.stdout is None:
        return
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            print(text.encode(enc, errors="replace").decode(enc, errors="replace"))
        except OSError as exc:
            _raise_broken_pipe(exc)
    except OSError as exc:
        _raise_broken_pipe(exc)


def index_path(board: str = DEFAULT_BOARD) -> str:
    if board not in BOARDS:
        raise ValueError(f"unknown board: {board!r} (expected one of {', '.join(BOARDS)})")
    return os.path.join(BOARDS[board], "kb-index.json")


def load_index(board: str = DEFAULT_BOARD):
    """读取指定 board 的索引条目（带 mtime/size 缓存）。"""
    path = index_path(board)
    entries, err = load_index_cached(Path(path))
    if err:
        raise IndexUnavailable(err)
    return entries


def search_scored(query: str, entries, board: str = DEFAULT_BOARD):
    """返回 [{"score", "priority", "entry", "board"}]，按 (score, priority) 降序。"""
    return search_entries(query, entries, board)


def search(query: str, entries, board: str = DEFAULT_BOARD):
    """向后兼容入口：返回 entry 列表（tests/test_kb_router.py 依赖这个形状）。"""
    return [r["entry"] for r in search_scored(query, entries, board)]


def collect(query: str, boards):
    """跨 board 收集结果。

    Returns:
        (results, unavailable): unavailable 是 {board: 原因}，单个 board 挂掉
        不会中断其它 board 的搜索。
    """
    results = []
    unavailable = {}
    for board in boards:
        try:
            entries = load_index(board)
        except (IndexUnavailable, ValueError) as exc:
            unavailable[board] = str(exc)
            continue
        results.extend(search_scored(query, entries, board))
    results.sort(key=lambda r: (-r["score"], -r["priority"]))
    return results, unavailable


def _display_path(board: str, rel: str) -> str:
    return f"kb/{board}/techniques/{rel}".replace("\\", "/")


def _entry_doc(board: str) -> str:
    """该板块的入口文档路径（供"无命中"提示使用）。

    优先 techniques/attack-network.md；缺失时回退到板块 README。
    """
    attack_network = os.path.join(BOARDS[board], "attack-network.md")
    if os.path.exists(attack_network):
        return f"kb/{board}/techniques/attack-network.md"
    board_readme = os.path.join(KB_ROOT, board, "README.md")
    if os.path.exists(board_readme):
        return f"kb/{board}/README.md"
    return f"kb/{board}/techniques/"


def _print_results(query, boards, results, unavailable, top, show_board):
    _emit(f"\nResults for '{query}' ({len(results)} found) [boards={', '.join(boards)}]:\n")

    for idx, item in enumerate(results[:top], 1):
        entry = item["entry"]
        tag = f" board={item['board']}" if show_board else ""
        _emit(
            f"  {idx}. [{entry.get('id', '')}]{tag} "
            f"priority={item['priority']} score={item['score']}"
        )
        signals = [s for s in (entry.get("signals") or []) if isinstance(s, str)]
        _emit(f"     Signals: {', '.join(signals[:5])}")
        files = [rel for rel in (entry.get("files") or []) if isinstance(rel, str)]
        if not files:
            # 空条目是「领域已登记但正文未写」，与「路由失败」不是一回事。
            # 不标出来，agent 会把零文件命中读成工具缺陷。
            _emit(f"     {MISS_MARK} (no article yet — entry marked "
                  f"{entry.get('status', 'planned')})")
        for rel in files:
            full = os.path.join(BOARDS[item["board"]], rel)
            mark = OK_MARK if os.path.exists(full) else MISS_MARK
            _emit(f"     {mark} {_display_path(item['board'], rel)}")
        _emit()

    if len(results) > top:
        _emit(f"  ... {len(results) - top} more (use --top to show more)")

    if unavailable:
        for board, reason in unavailable.items():
            _emit(f"  [warn] board '{board}' skipped: {reason}")


def _print_json(query, boards, results, unavailable, top):
    payload = {
        "query": query,
        "boards": list(boards),
        "unavailable": unavailable,
        "total": len(results),
        "shown": min(len(results), top),
        "results": [
            {
                "board": item["board"],
                "id": item["entry"].get("id", ""),
                "priority": item["priority"],
                "score": item["score"],
                "signals": [s for s in (item["entry"].get("signals") or []) if isinstance(s, str)],
                "status": item["entry"].get("status", ""),
                "files": [
                    {
                        "path": _display_path(item["board"], rel),
                        "exists": os.path.exists(os.path.join(BOARDS[item["board"]], rel)),
                    }
                    for rel in (item["entry"].get("files") or [])
                    if isinstance(rel, str)
                ],
            }
            for item in results[:top]
        ],
    }
    # ensure_ascii=True：JSON 输出恒为纯 ASCII，任何终端/管道编码下都合法
    _emit(json.dumps(payload, ensure_ascii=True, indent=2))


def _parse_boards(spec: str):
    raw_items = [b.strip() for b in spec.split(",") if b.strip()]
    boards: list[str] = []
    unknown: list[str] = []
    for item in raw_items:
        if item in BOARDS:
            resolved = item
        elif item.lower() in BOARD_ALIASES and BOARD_ALIASES[item.lower()] in BOARDS:
            resolved = BOARD_ALIASES[item.lower()]
        else:
            unknown.append(item)
            continue
        if resolved not in boards:
            boards.append(resolved)
    if unknown:
        raise ValueError(
            f"unknown board(s): {', '.join(unknown)}; expected one of {', '.join(BOARDS)}"
        )
    return boards


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="kb_router.py",
        description="Knowledge Base Router — 按信号搜索相关技术文件。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"可用板块: {', '.join(BOARDS)}\n默认板块: {DEFAULT_BOARD}",
    )
    parser.add_argument("query", nargs="*", help="攻击信号；多个词会拼成一个查询")
    # --all 与 --board 互斥：否则 --all 会静默覆盖 --board，
    # 打错板块名 + 带 --all 时会悄悄搜全库，非法名永远暴露不出来。
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--board", "-b", default=None,
        help=f"板块，逗号分隔可多选（默认 {DEFAULT_BOARD}）",
    )
    scope.add_argument("--all", "-a", action="store_true", help="搜索全部板块")
    parser.add_argument(
        "--top", "-n", type=int, default=TOP_DEFAULT,
        help=f"最多显示几条（默认 {TOP_DEFAULT}，上限 {TOP_MAX}，下限 1）",
    )
    parser.add_argument("--json", action="store_true", help="输出 JSON，供 GUI / workflow 消费")
    parser.add_argument("--list", action="store_true", help="列出所有板块及其索引条目数")
    return parser


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list:
        healthy = 0
        board_rows = []
        for board in BOARDS:
            try:
                count = len(load_index(board))
            except (IndexUnavailable, ValueError) as exc:
                board_rows.append({"board": board, "available": False, "entries": 0, "error": str(exc)})
                continue
            healthy += 1
            board_rows.append({"board": board, "available": True, "entries": count})
        if args.json:
            payload = {
                "default_board": DEFAULT_BOARD,
                "healthy": healthy,
                "total": len(board_rows),
                "boards": board_rows,
            }
            _emit(json.dumps(payload, ensure_ascii=True, indent=2))
        else:
            _emit("")
            for row in board_rows:
                if row["available"]:
                    _emit(f"  [OK]  {row['board']:<12} {row['entries']} entries")
                else:
                    _emit(f"  [--]  {row['board']:<12} UNAVAILABLE  {row['error']}")
            _emit("")
        return EXIT_OK if healthy else EXIT_INDEX

    if args.all:
        boards = list(BOARDS)
    elif args.board:
        try:
            boards = _parse_boards(args.board)
        except ValueError as exc:
            _emit(f"error: {exc}")
            return EXIT_USAGE
    else:
        boards = [DEFAULT_BOARD]

    # --board 可能是纯分隔符（如 "," 或 " "），_parse_boards 会丢空段得到空列表。
    # 此时一个 board 都不会被搜，若继续走下去就会打印"No matches"并以 1 退出 ——
    # 正是本次要消灭的静默假阴性，必须报用法错误。
    if not boards:
        _emit(f"error: --board 未指定有效板块（收到 {args.board!r}）。")
        _emit(f"可用板块: {', '.join(BOARDS)}；多个用逗号分隔，如 --board apk-reverse,pe-reverse。")
        return EXIT_USAGE

    query = " ".join(args.query).strip()
    if not query:
        _emit("error: 缺少信号参数。")
        _emit('usage: python scripts/ctf-website/kb_router.py [--board BOARD] "<signal>"')
        _emit(f"提示：先用 --list 查看可用板块（{', '.join(BOARDS)}）。")
        return EXIT_USAGE
    if not _is_valid_query(query.lower()):
        _emit(f"error: 信号过短（{query!r}）。")
        _emit(f"少于 {MIN_QUERY_LEN} 个 ASCII 字符会被当作子串通配命中全库，请给出更有区分度的信号。")
        return EXIT_USAGE
    # 下限报错而不是静默钳到 1：否则 --top 0 与 --top -5 输出完全相同且都成功，
    # 非法输入无法被发现。上限 TOP_MAX 是显示上限，按 help 文档静默截断。
    if args.top < 1:
        _emit(f"error: --top 必须 >= 1（收到 {args.top}）。")
        return EXIT_USAGE

    top = min(args.top, TOP_MAX)
    results, unavailable = collect(query, boards)

    if not results:
        if boards and len(unavailable) == len(boards):
            # 契约：只要传了 --json，stdout 就必须是合法 JSON，
            # 语义由退出码承载；否则机器消费方 json.loads() 会撞上错误文本。
            if args.json:
                _print_json(query, boards, results, unavailable, top)
            else:
                for board, reason in unavailable.items():
                    _emit(f"error: board '{board}' index unavailable: {reason}")
            return EXIT_INDEX
        if args.json:
            _print_json(query, boards, results, unavailable, top)
        else:
            _emit(f"\nNo matches for '{query}'.")
            # 入口文档按板块动态探测：优先 techniques/attack-network.md，缺失则回退到板块 README。
            hints = [_entry_doc(b) for b in boards if b not in unavailable]
            if len(hints) == 1:
                _emit(f"Try broader keywords, or check {hints[0]}")
            elif hints:
                _emit("Try broader keywords, or check the board entry docs:")
                for hint in hints:
                    _emit(f"  - {hint}")
            for board, reason in unavailable.items():
                _emit(f"  [warn] board '{board}' skipped: {reason}")
        return EXIT_NO_MATCH

    if args.json:
        _print_json(query, boards, results, unavailable, top)
    else:
        _print_results(query, boards, results, unavailable, top, show_board=len(boards) > 1)
    return EXIT_OK


def _run_cli() -> int:
    """CLI 入口：stdio 配置只发生在这里。

    放在 main() 外面是有意的 —— main() 可以被同进程代码/测试直接调用，
    不该顺手改掉调用方的全局 sys.stdout / sys.stderr。
    """
    _configure_stdio()
    try:
        return main()
    except BrokenPipeError:
        # 下游提前关闭管道（如 `| head`）：静默退出而不是抛 traceback。
        # 把 stdout 换成 devnull，避免解释器关闭阶段再次 flush 失败。
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass
        return EXIT_OK
    except OSError as exc:
        # Windows 上写入已关闭管道抛 EINVAL 而非 EPIPE，可能从 _emit 之外的
        # 路径（解释器 flush 前的手工写）冒出来；同样按"管道已断"静默处理。
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(_run_cli())
