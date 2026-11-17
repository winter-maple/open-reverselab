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
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))

KB_ROOT = os.path.join(ROOT, "kb")
# 板块清单必须与以下两处保持一致（有 parity 测试与 test_all_boards_have_loadable_index 守着）：
#   - tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/tools/web_ctf.py 的 KB_ROOTS
#   - scripts/misc/generate_llms_txt.py 的 BOARDS（文档生成器）
BOARDS = {
    "ctf-website": os.path.join(KB_ROOT, "ctf-website", "techniques"),
    "apk-reverse": os.path.join(KB_ROOT, "apk-reverse", "techniques"),
    "pe-reverse": os.path.join(KB_ROOT, "pe-reverse", "techniques"),
    "general": os.path.join(KB_ROOT, "general", "techniques"),
    "windows": os.path.join(KB_ROOT, "windows", "techniques"),
}
DEFAULT_BOARD = "ctf-website"

# 向后兼容：旧调用方（tests/test_kb_router.py、GUI）直接引用这两个常量
TECHNIQUES_DIR = BOARDS[DEFAULT_BOARD]
KB_INDEX = os.path.join(TECHNIQUES_DIR, "kb-index.json")

# 打分权重与排序规则必须与 MCP 的 _search_kb 一致：那里是同一套规则的
# 另一份实现（GUI 已改为委托 MCP）。改任何一处都要同步另一处，
# tests/test_kb_router.py::test_cli_and_mcp_scoring_stay_in_parity 会拦住漂移。
SCORE_SIGNAL = 10
SCORE_ID = 5
SCORE_FILE = 3
SCORE_TOKEN_SIGNAL = 3
SCORE_TOKEN_ID = 2
SCORE_TOKEN_FILE = 1
# 低于这个长度视为无效信号：否则 query in signal 恒真，"" 会命中全库
MIN_QUERY_LEN = 2
TOP_DEFAULT = 10
TOP_MAX = 50

# 反向包含（query in signal）只在查询足够长时才成立。否则 "rag" 会命中
# "page cache poisoning" 里的子串，"ai" 会命中 "domain" —— 短查询在这条
# 方向上等于通配符。正向包含（signal in query）不受影响。
MIN_REVERSE_SUBSTRING_LEN = 5

_WORD_RE = re.compile(r"[a-z0-9_]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.\-:\u4e00-\u9fff]+")
_KB_INDEX_CACHE: dict[str, tuple[int, int, list]] = {}

BOARD_ALIASES: dict[str, str] = {
    "ctf-website": "ctf-website",
    "web": "ctf-website",
    "ctf": "ctf-website",
    "apk-reverse": "apk-reverse",
    "android": "apk-reverse",
    "apk": "apk-reverse",
    "pe-reverse": "pe-reverse",
    "pe": "pe-reverse",
    "general": "general",
    "windows": "windows",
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
    if not os.path.exists(path):
        raise IndexUnavailable(f"kb-index.json not found at {path}")
    try:
        st = os.stat(path)
        cached = _KB_INDEX_CACHE.get(path)
        if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise IndexUnavailable(f"cannot read {path}: {exc}") from exc
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise IndexUnavailable(f"malformed kb-index.json at {path}: 'entries' is not a list")
    _KB_INDEX_CACHE[path] = (st.st_mtime_ns, st.st_size, entries)
    return entries


def _has_cjk(text: str) -> bool:
    return bool(_CJK_RE.search(text))


def _is_valid_query(query_lower: str) -> bool:
    return len(query_lower) >= MIN_QUERY_LEN or (len(query_lower) == 1 and _has_cjk(query_lower))


def _cjk_subtokens(text: str) -> list[str]:
    out: list[str] = []
    for run in _CJK_RUN_RE.findall(text):
        if len(run) >= 4:
            for i in range(0, len(run) - 1, 2):
                out.append(run[i : i + 2])
            if len(run) % 2 == 1:
                out.append(run[-2:])
        elif len(run) == 3:
            out.extend([run[:2], run[1:]])
    return list(dict.fromkeys(out))


def _signal_matches(query_lower: str, sig_lower: str) -> bool:
    """信号与查询的双向匹配规则。

    正向：signal 出现在 query 里（例如 query="jwt alg:none" 含 signal="alg:none"）。
    反向：query 出现在 signal 里 —— ASCII 短查询要求落在词边界上（否则 "rag" 会命中
    "page cache poisoning" 的子串）；中文词天然紧凑（1-4 字已是完整术语，如"壳"/"加密"/"反调试"），
    包含即视为命中。
    """
    if not sig_lower or not query_lower:
        return False
    if sig_lower in query_lower:
        return True
    if query_lower not in sig_lower:
        return False
    if len(query_lower) >= MIN_REVERSE_SUBSTRING_LEN or _has_cjk(query_lower):
        return True
    # 短查询：要求它是 signal 里的完整词，不是词的一部分
    return query_lower in _WORD_RE.findall(sig_lower)


def _score_entry(query_lower: str, entry: dict) -> int:
    """按 id / signals / files 打分，多词查询或复合中文词未直接命中整串时回退到分词打分。"""
    score = 0
    entry_id = entry.get("id", "")
    if isinstance(entry_id, str) and entry_id and query_lower in entry_id.lower():
        score += SCORE_ID
    for sig in entry.get("signals") or []:
        if not isinstance(sig, str) or not sig:
            continue
        if _signal_matches(query_lower, sig.lower()):
            score += SCORE_SIGNAL
    for rel in entry.get("files") or []:
        if isinstance(rel, str) and rel and query_lower in rel.lower():
            score += SCORE_FILE

    if score == 0:
        tokens: list[str] = []
        if " " in query_lower:
            tokens = [t for t in _QUERY_TOKEN_RE.findall(query_lower) if _is_valid_query(t)]
        elif _has_cjk(query_lower) and len(query_lower) >= 3:
            tokens = _cjk_subtokens(query_lower)
        if len(tokens) >= 2:
            for tok in dict.fromkeys(tokens):
                if isinstance(entry_id, str) and entry_id:
                    id_low = entry_id.lower()
                    if tok in _WORD_RE.findall(id_low) or (len(tok) >= MIN_REVERSE_SUBSTRING_LEN and tok in id_low):
                        score += SCORE_TOKEN_ID
                if any(
                    isinstance(sig, str) and sig and _signal_matches(tok, sig.lower())
                    for sig in (entry.get("signals") or [])
                ):
                    score += SCORE_TOKEN_SIGNAL
                if (len(tok) >= MIN_REVERSE_SUBSTRING_LEN or _has_cjk(tok)) and any(
                    isinstance(rel, str) and rel and tok in rel.lower()
                    for rel in (entry.get("files") or [])
                ):
                    score += SCORE_TOKEN_FILE
    return score

def search_scored(query: str, entries, board: str = DEFAULT_BOARD):
    """返回 [{"score", "priority", "entry", "board"}]，按 (score, priority) 降序。

    priority 现在真正参与排序：旧版把它打印出来却只用 score 排序，导致展示的
    priority 看起来像排序键，实际是死字段。
    """
    if not isinstance(query, str):
        return []
    query_lower = query.strip().lower()
    if not _is_valid_query(query_lower):
        return []
    results = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        score = _score_entry(query_lower, entry)
        if score > 0:
            results.append(
                {
                    "score": score,
                    "priority": entry.get("priority", 0) or 0,
                    "entry": entry,
                    "board": board,
                }
            )
    results.sort(key=lambda r: (-r["score"], -r["priority"]))
    return results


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

    优先 techniques/attack-network.md；没有就回退到板块 README。
    目前 windows 板块没有 attack-network.md，硬写那个路径会指向不存在的文件。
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
        _emit("")
        for board in BOARDS:
            try:
                count = len(load_index(board))
            except (IndexUnavailable, ValueError) as exc:
                _emit(f"  [--]  {board:<12} UNAVAILABLE  {exc}")
                continue
            healthy += 1
            _emit(f"  [OK]  {board:<12} {count} entries")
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
            # 入口文档按板块解析：不能硬写 attack-network.md —— windows 板块没有这个
            # 文件（它只有一篇顶层文章 + 板块 README），硬写会给出不存在的路径。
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
