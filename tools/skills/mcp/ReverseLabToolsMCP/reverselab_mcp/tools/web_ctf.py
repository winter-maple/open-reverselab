"""
Web CTF tools for ReverseLabToolsMCP.

HTTP probing, knowledge base routing, CVE lookup, CTF tool execution.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from ..config import ALLOWED_ROOTS, REVERSE_ROOT, SCRIPTS_DIR
from ..errors import ToolError
from ..paths import ensure_child_path, ensure_under
from ..registry import _tool
from ..schemas import KbRouterResult

# ── KB roots for all boards ──
# 板块清单必须与 scripts/ctf-website/kb_router.py 的 BOARDS 及
# scripts/misc/generate_llms_txt.py 的 BOARDS 保持一致（有 parity 测试守着）。
KB_ROOTS = {
    "ctf-website": REVERSE_ROOT / "kb" / "ctf-website" / "techniques",
    "apk-reverse": REVERSE_ROOT / "kb" / "apk-reverse" / "techniques",
    "pe-reverse": REVERSE_ROOT / "kb" / "pe-reverse" / "techniques",
    "general": REVERSE_ROOT / "kb" / "general" / "techniques",
    "windows": REVERSE_ROOT / "kb" / "windows" / "techniques",
}

KB_INDEX = REVERSE_ROOT / "kb" / "ctf-website" / "techniques" / "kb-index.json"
TECHNIQUES_DIR = REVERSE_ROOT / "kb" / "ctf-website" / "techniques"

# Two naming schemes coexist in this repo: boards/ and tools/ai-tool-registry.json
# use `android` / `windows`, while kb/ and every router call use `apk-reverse` /
# `pe-reverse`. An agent that carries a board name across tools used to get an
# empty result with no explanation, which reads as "the KB has nothing" rather
# than "you passed the wrong name".
BOARD_ALIASES = {
    "android": "apk-reverse",
    "apk": "apk-reverse",
    "apk_reverse": "apk-reverse",
    "pe": "pe-reverse",
    "pe_reverse": "pe-reverse",
    "web": "ctf-website",
    "ctf": "ctf-website",
    "ctf_website": "ctf-website",
}

# Articles that sit directly under techniques/ (the windows board) belong to no
# category. Deriving one from the path would hand back a filename as a category.
ROOT_CATEGORY = "(root)"


def _resolve_board(board: str) -> str:
    """Map a caller-supplied board name onto a KB root, or raise ToolError."""
    if not board:
        return ""
    key = board.strip().lower()
    key = BOARD_ALIASES.get(key, key)
    if key not in KB_ROOTS:
        raise ToolError(
            f"unknown board: {board!r}; expected one of "
            f"{', '.join(KB_ROOTS)} (aliases accepted: {', '.join(sorted(BOARD_ALIASES))})"
        )
    return key

KB_ROUTER = SCRIPTS_DIR / "ctf-website" / "kb_router.py"
CTF_AUTOPILOT = SCRIPTS_DIR / "ctf-website" / "ctf_autopilot.py"
CTF_TOOLS_DIR = REVERSE_ROOT / "tools" / "ctf-website"
CTF_EXPORTS_DIR = REVERSE_ROOT / "exports" / "ctf-website"
BIN_DIR = REVERSE_ROOT / "tools" / "bin"
BURP_DIR = CTF_TOOLS_DIR / "burp"


# ── HTTP Probe ──

@_tool()
def http_probe(url: str, timeout: int = 15) -> dict[str, Any]:
    """对目标 URL 发起 GET 探测，收集 header/body/cookie/指纹。"""
    scheme = url.split("://", 1)[0].strip().lower() if "://" in url else ""
    if scheme not in {"http", "https"}:
        return {
            "url": url,
            "error": f"unsupported URL scheme: {scheme or '(none)'}; http and https only",
        }
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "ReverseLab/1.0",
            "Accept": "text/html,application/json,*/*",
        })
        resp = urllib.request.urlopen(req, timeout=timeout)

        body = resp.read(8192).decode("utf-8", errors="replace")
        headers = dict(resp.headers)

        return {
            "url": url,
            "status": resp.status,
            "headers": headers,
            "body_preview": body[:2048],
            "server": headers.get("Server", ""),
            "content_type": headers.get("Content-Type", ""),
            "cookies": headers.get("Set-Cookie", ""),
            "redirect_url": resp.url if resp.url != url else "",
        }
    except urllib.error.HTTPError as e:
        return {
            "url": url,
            "status": e.code,
            "headers": dict(e.headers),
            "body_preview": e.read(8192).decode("utf-8", errors="replace")[:2048],
            "error": str(e),
        }
    except Exception as e:
        return {"url": url, "error": str(e)}


# ── KB Router (all boards) ──

# 打分权重：与 scripts/ctf-website/kb_router.py 保持一致（有 parity 测试守着）。
SCORE_SIGNAL = 10
SCORE_ID = 5
SCORE_FILE = 3
SCORE_TOKEN_SIGNAL = 3
SCORE_TOKEN_ID = 2
SCORE_TOKEN_FILE = 1

# 低于此长度视为无效信号：否则 query in signal 恒真，"" 会命中全库。
MIN_QUERY_LEN = 2

# 反向包含（query in signal）只在查询足够长时成立，否则 "rag" 会命中
# "page cache poisoning" 里的子串。与 scripts/ctf-website/kb_router.py 的
# MIN_REVERSE_SUBSTRING_LEN 保持一致。
MIN_REVERSE_SUBSTRING_LEN = 5
_WORD_RE = re.compile(r"[a-z0-9_]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.\-:\u4e00-\u9fff]+")
_KB_INDEX_CACHE: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}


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
    """信号与查询的匹配规则，必须与 kb_router._signal_matches 一致。"""
    if not sig_lower or not query_lower:
        return False
    if sig_lower in query_lower:
        return True
    if query_lower not in sig_lower:
        return False
    if len(query_lower) >= MIN_REVERSE_SUBSTRING_LEN or _has_cjk(query_lower):
        return True
    return query_lower in _WORD_RE.findall(sig_lower)


def _score_kb_entry(query_lower: str, entry: dict[str, Any]) -> int:
    score = 0
    entry_id = entry.get("id", "")
    if isinstance(entry_id, str) and entry_id and query_lower in entry_id.lower():
        score += SCORE_ID
    for sig in entry.get("signals") or []:
        if not isinstance(sig, str) or not sig:
            continue
        if _signal_matches(query_lower, sig.lower()):
            score += SCORE_SIGNAL
    for f in entry.get("files") or []:
        if isinstance(f, str) and f and query_lower in f.lower():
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
                    isinstance(f, str) and f and tok in f.lower()
                    for f in (entry.get("files") or [])
                ):
                    score += SCORE_TOKEN_FILE
    return score


def _load_kb_entries_cached(index_path: Path) -> tuple[list[dict[str, Any]], str]:
    if not index_path.exists():
        return [], f"kb-index.json not found at {index_path}"
    try:
        st = index_path.stat()
        key = str(index_path)
        cached = _KB_INDEX_CACHE.get(key)
        if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2], ""
        with open(index_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"cannot read {index_path}: {exc}"

    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return [], f"malformed kb-index.json at {index_path}"
    _KB_INDEX_CACHE[str(index_path)] = (st.st_mtime_ns, st.st_size, entries)
    return entries, ""


def _search_kb(query: str, board: str) -> tuple[list[dict], str]:
    """Search a single KB board's index."""
    techniques_dir = KB_ROOTS[board]
    index_path = techniques_dir / "kb-index.json"
    entries, err = _load_kb_entries_cached(index_path)
    if err:
        return [], err

    query_lower = query.strip().lower()
    if not _is_valid_query(query_lower):
        return [], ""

    results: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        score = _score_kb_entry(query_lower, entry)
        if score > 0:
            results.append({
                "board": board,
                "id": entry["id"],
                "priority": entry.get("priority", 0) or 0,
                "score": score,
                "status": entry.get("status", ""),
                "signals": [s for s in (entry.get("signals") or []) if isinstance(s, str)][:8],
                "files": [
                    (techniques_dir / f).as_posix()
                    for f in entry.get("files") or []
                    if isinstance(f, str)
                ],
            })

    # priority 参与排序：旧实现把它带在结果里却只按 score 排，等于展示了一个假排序键。
    results.sort(key=lambda r: (-r["score"], -r["priority"]))
    return results, ""


@_tool()
def kb_router(query: str, board: str = "") -> KbRouterResult:
    """按攻击信号搜索知识库（支持所有板块），返回匹配的技术文件和路径。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows，不传则全部搜索。"""
    resolved = _resolve_board(board)
    boards = [resolved] if resolved else list(KB_ROOTS.keys())
    all_results: list[dict] = []
    unavailable: dict[str, str] = {}
    for b in boards:
        if b in KB_ROOTS:
            results, reason = _search_kb(query, b)
            if reason:
                unavailable[b] = reason
            all_results.extend(results)

    # Sort across boards by (score, priority)
    all_results.sort(key=lambda r: (-r["score"], -r["priority"]))

    # Group by board for clarity
    by_board = {}
    for r in all_results[:15]:
        by_board.setdefault(r["board"], []).append(r)

    return {
        "query": query,
        "boards_searched": boards,
        "unavailable": unavailable,
        "total": len(all_results),
        "by_board": by_board,
        "top": all_results[:10],
    }


def _extract_mcp_mapping_tail(content: str, consumed: int) -> str:
    if consumed >= len(content):
        return ""
    m = re.search(r"(?m)^#{2,3}\s+.*MCP\s*工具映射.*$", content)
    if not m or m.start() < consumed:
        return ""
    return content[m.start() : m.start() + 4096].strip()


@_tool()
def kb_read_file(
    technique_path: str,
    board: str = "",
    offset: int = 0,
    max_chars: int = 16384,
) -> dict[str, Any]:
    """读取知识库技术文件内容（支持 offset/max_chars 分段续读，截断时自动附带文末 MCP 工具映射表）。自动检测板块或通过 board 参数指定。"""
    norm = technique_path.replace("\\", "/").strip()
    if norm.startswith("kb/"):
        parts = norm.split("/")
        if len(parts) >= 4 and parts[2] == "techniques":
            detected_board = _resolve_board(parts[1])
            if detected_board:
                board = board or detected_board
                technique_path = "/".join(parts[3:])
        elif len(parts) >= 3:
            detected_board = _resolve_board(parts[1])
            if detected_board:
                board = board or detected_board
                technique_path = "/".join(parts[2:])
        else:
            technique_path = "/".join(parts[1:])

    resolved_board = _resolve_board(board)
    # Auto-detect board from path if not specified. ensure_under raises
    # ToolError (a RuntimeError), not ValueError — catching the wrong type here
    # used to abort on the first board and made auto-detection dead code.
    if not resolved_board:
        for b, root in KB_ROOTS.items():
            candidate = (root / technique_path).resolve()
            try:
                ensure_under(candidate, [root], "technique path")
            except ToolError:
                continue
            if candidate.is_file():
                resolved_board = b
                break

    if not resolved_board:
        return {
            "error": f"Cannot resolve board for '{technique_path}'. "
            f"Specify board: {', '.join(KB_ROOTS.keys())}"
        }

    board = resolved_board
    resolved = (KB_ROOTS[board] / technique_path).resolve()
    ensure_under(resolved, [KB_ROOTS[board]], "technique path")

    if not resolved.exists():
        return {"error": f"file not found: {resolved}"}
    if not resolved.is_file():
        return {"error": f"not a file: {resolved}"}

    content = resolved.read_text(encoding="utf-8", errors="replace")
    total = len(content)
    start = max(0, int(offset))
    limit = max(1, min(int(max_chars), 65536))
    window = content[start : start + limit]
    consumed = start + len(window)
    truncated = consumed < total
    out: dict[str, Any] = {
        "board": board,
        "path": str(resolved.relative_to(REVERSE_ROOT)),
        "size": total,
        "lines": content.count("\n"),
        "offset": start,
        "returned_chars": len(window),
        "content": window,
        "truncated": truncated,
        "next_offset": consumed if truncated else None,
    }
    if truncated:
        mcp_tail = _extract_mcp_mapping_tail(content, consumed)
        if mcp_tail:
            out["mcp_mapping_section"] = mcp_tail
    return out


@_tool()
def kb_catalog(board: str = "") -> dict[str, Any]:
    """列出知识库所有板块、分类、条目数和文件数。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows，不传则列出全部板块。"""
    resolved = _resolve_board(board)
    boards = [resolved] if resolved else list(KB_ROOTS.keys())
    all_catalogs: dict[str, Any] = {}

    for b in boards:
        if b not in KB_ROOTS:
            continue
        index_path = KB_ROOTS[b] / "kb-index.json"
        if not index_path.exists():
            all_catalogs[b] = {"error": "kb-index.json not found"}
            continue

        with open(index_path, encoding="utf-8") as f:
            data = json.load(f)

        entries = data.get("entries", [])
        categories: dict[str, dict[str, Any]] = {}
        planned: list[str] = []
        for entry in entries:
            files = [f for f in entry.get("files", []) if isinstance(f, str)]
            if not files:
                # A planned entry (topic registered, article not written yet)
                # has no path to derive a category from. Listing it under a
                # fake category would be worse than naming the gap.
                planned.append(entry.get("id", ""))
                continue
            for f_path in files:
                # Top-level articles (windows board) have no category
                # directory; `split("/")[0]` would yield the filename itself.
                # attack-network.md is a navigation map, not a technique article.
                if "/" not in f_path and f_path == "attack-network.md":
                    continue
                cat = f_path.split("/")[0] if "/" in f_path else ROOT_CATEGORY
                categories.setdefault(cat, {"files": set(), "entry_ids": []})
                categories[cat]["files"].add(f_path)
                if entry["id"] not in categories[cat]["entry_ids"]:
                    categories[cat]["entry_ids"].append(entry["id"])

        all_catalogs[b] = {
            "version": data.get("version", ""),
            "techniques_dir": str(KB_ROOTS[b].relative_to(REVERSE_ROOT)),
            "total_entries": len(entries),
            "total_files": sum(
                len([f for f in e.get("files", []) if isinstance(f, str)]) for e in entries
            ),
            "planned_entries": planned,
            "categories": {
                cat: {
                    "entry_count": len(info["entry_ids"]),
                    "file_count": len(info["files"]),
                    "entries": info["entry_ids"],
                }
                for cat, info in sorted(categories.items())
            },
        }

    return {"boards": all_catalogs}

@_tool(audit=True)
def ctf_new_challenge(name: str, url: str = "") -> dict[str, Any]:
    """创建新的 CTF 题目 case 目录，从模板初始化。"""
    safe_name = _safe_case_name(name)
    try:
        case_dir = ensure_child_path(REVERSE_ROOT / "cases", safe_name, label="case dir")
    except Exception as e:
        return {"error": str(e)}
    template_dir = REVERSE_ROOT / "templates" / "cases"

    if case_dir.exists():
        return {"error": f"case already exists: {case_dir}"}

    case_dir.mkdir(parents=True)

    if template_dir.exists():
        for f in template_dir.iterdir():
            if f.is_file():
                (case_dir / f.name).write_text(
                    f.read_text(encoding="utf-8", errors="replace"),
                    encoding="utf-8",
                )

    # Write links.md
    links = case_dir / "links.md"
    links.write_text(
        f"# {safe_name} Links\n\n"
        f"## URL\n{url}\n\n"
        f"## Board\nctf-website\n\n"
        f"## Quick Links\n"
        f"- Exports: `exports/ctf-website/{safe_name}/`\n"
        f"- Notes: `notes/ctf-website/{safe_name}/`\n"
        f"- Reports: `reports/ctf-website/{safe_name}/`\n",
        encoding="utf-8",
    )

    return {
        "case": str(case_dir.relative_to(REVERSE_ROOT)),
        "url": url,
        "links": str(links.relative_to(REVERSE_ROOT)),
    }


def _resolve_manifest_file(manifest_path: str) -> Path:
    if not manifest_path:
        raise ValueError("manifest_path is required")
    resolved = Path(manifest_path).expanduser()
    if not resolved.is_absolute():
        resolved = REVERSE_ROOT / resolved
    resolved = resolved.resolve(strict=True)
    ensure_under(resolved, ALLOWED_ROOTS, "manifest path")
    if not resolved.is_file():
        raise ValueError(f"not a file: {resolved}")
    if resolved.name != "ai_manifest.json":
        raise ValueError(f"expected ai_manifest.json, got: {resolved}")
    return resolved


@_tool()
def ctf_autopilot_round(
    manifest_path: str,
    max_actions: int = 4,
    execute: bool = False,
    allow_network_cve: bool = False,
    timeout: int = 600,
) -> dict[str, Any]:
    """读取 Web CTF ai_manifest.json，执行一轮带 checkpoint 的 autopilot 计划/allowlist 动作。"""
    if not CTF_AUTOPILOT.exists():
        return {"error": f"ctf_autopilot.py not found: {CTF_AUTOPILOT}"}
    try:
        resolved = _resolve_manifest_file(manifest_path)
    except Exception as e:
        return {"error": str(e)}

    cmd = [
        sys.executable,
        str(CTF_AUTOPILOT),
        str(resolved),
        "--max-actions",
        str(max_actions),
        "--command-timeout",
        str(timeout),
    ]
    if execute:
        cmd.append("--execute")
    if allow_network_cve:
        cmd.append("--allow-network-cve")

    try:
        result = subprocess.run(
            cmd,
            cwd=str(REVERSE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,  # 子进程不能继承 MCP stdio 管道: 交互式工具(sqlmap "Press Enter")会阻塞到超时
            timeout=max(timeout + 30, 60),
        )
    except subprocess.TimeoutExpired:
        return {"error": f"timeout after {timeout}s", "manifest": str(resolved)}

    try:
        payload: dict[str, Any] = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {
            "stdout": result.stdout[-8192:],
            "stderr": result.stderr[-4096:],
        }
    payload.update(
        {
            "exit_code": result.returncode,
            "stderr": result.stderr[-4096:],
        }
    )
    return payload


# ── CTF Tool Runner ──

_CTF_TOOL_MAP: dict[str, dict[str, Path]] = {
    "sqlmap": {
        "script": CTF_TOOLS_DIR / "sqlmap" / "sqlmap.py",
        "wrapper": BIN_DIR / "sqlmap.bat",
    },
    "dirsearch": {
        "script": CTF_TOOLS_DIR / "dirsearch" / "dirsearch.py",
        "wrapper": BIN_DIR / "dirsearch.bat",
    },
    "jwt_tool": {
        "script": CTF_TOOLS_DIR / "jwt_tool" / "jwt_tool.py",
        "wrapper": BIN_DIR / "jwt_tool.bat",
    },
    "tplmap": {
        "script": CTF_TOOLS_DIR / "tplmap" / "tplmap.py",
        "wrapper": BIN_DIR / "tplmap.bat",
    },
}


def _split_args(args: str) -> list[str]:
    """Split a user-supplied command line while preserving Windows backslashes and escaped quotes."""
    if not args:
        return []
    if "\\" in args:
        args = re.sub(r'\\(?!")', r"\\\\", args)
    return shlex.split(args, posix=True)


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(REVERSE_ROOT))
    except ValueError:
        return str(path)


def _install_cmd() -> str:
    if os.name == "nt":
        return ".\\scripts\\misc\\install_tools.ps1 -CTF"
    return "Install the native CLI tool on PATH, or run scripts/misc/bootstrap.sh for core wrappers."


def _wrapper_candidates(wrapper_path: Path) -> list[Path]:
    if os.name == "nt" or wrapper_path.suffix.lower() not in {".bat", ".cmd"}:
        return [wrapper_path]
    return [wrapper_path.with_suffix(""), wrapper_path.with_suffix(".sh")]


# cmd.exe metacharacters. subprocess on Windows quotes argv per MSVCRT rules,
# which do NOT escape these — they land on the command line verbatim. Only
# relevant on the `cmd /c wrapper.bat` fallback path; the direct
# `[python, script.py, *args]` path passes args as real argv and is unaffected.
_CMD_METACHARS = set('&|^<>()%!\n\r\x00')


def _reject_cmd_metachars(arg_list: list[str]) -> str | None:
    for arg in arg_list:
        bad = sorted({ch for ch in arg if ch in _CMD_METACHARS})
        if bad:
            rendered = " ".join(repr(ch) for ch in bad)
            return f"argument {arg!r} contains cmd.exe metacharacter(s) {rendered}"
    return None


def _tool_command(tool: str) -> tuple[list[str] | None, dict]:
    entry = _CTF_TOOL_MAP[tool]
    script_path = entry["script"]
    wrapper_path = entry["wrapper"]
    if script_path.exists():
        return [sys.executable, str(script_path)], {}
    for candidate in _wrapper_candidates(wrapper_path):
        if candidate.exists():
            if candidate.suffix.lower() in {".bat", ".cmd"}:
                return [os.environ.get("COMSPEC", "cmd.exe"), "/c", str(candidate)], {
                    "warning": f"{tool} source script is missing; using wrapper fallback",
                    "via_cmd": True,
                }
            argv = [str(candidate)] if os.access(candidate, os.X_OK) else [os.environ.get("SHELL", "sh"), str(candidate)]
            return argv, {
                "warning": f"{tool} source script is missing; using POSIX wrapper fallback"
            }
    return None, {
        "error": f"{tool} not installed at {script_path}. "
        f"Run: {_install_cmd()}"
    }


@_tool()
def run_ctf_tool(tool: str, args: str, timeout: int = 120) -> dict[str, Any]:
    """运行 CTF 工具。tool: sqlmap/dirsearch/jwt_tool/tplmap。args: 命令行参数。

**执行第三方安全工具**，args 按 shell 词法切分后作为真实 argv 传给目标脚本
（Windows 上走 cmd 回退分支时会拒绝含 cmd 元字符的参数）。
工具会对**调用方指定的目标**发起真实网络请求 —— sqlmap 的注入探测、dirsearch 的目录爆破
都是主动扫描流量。只对 lab 内网 / 自建靶机使用。timeout 默认 120s，到时终止子进程。
stdout/stderr 原样返回，可能很大（受全局响应上限裁剪）。"""
    if tool not in _CTF_TOOL_MAP:
        available = ", ".join(_CTF_TOOL_MAP)
        return {"error": f"unknown tool: {tool}. Available: {available}"}

    base_cmd, meta = _tool_command(tool)
    if base_cmd is None:
        return meta

    try:
        arg_list = _split_args(args)
    except ValueError as e:
        return {"tool": tool, "args": args, "error": f"cannot parse args: {e}"}

    if meta.get("via_cmd"):
        rejection = _reject_cmd_metachars(arg_list)
        if rejection:
            return {
                "tool": tool,
                "args": args,
                "error": f"refusing to run through cmd.exe: {rejection}. "
                f"Install the tool source under {CTF_TOOLS_DIR} or run it directly.",
            }

    cmd = base_cmd + arg_list
    env = os.environ.copy()
    env["PATH"] = str(BIN_DIR) + os.pathsep + str(CTF_TOOLS_DIR / "bin") + os.pathsep + env.get("PATH", "")
    try:
        result = subprocess.run(
            cmd,
            cwd=str(REVERSE_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,  # 同上: 给 EOF 而不是继承 MCP 管道
            timeout=timeout,
        )
        return {
            "tool": tool,
            "args": args,
            "exit_code": result.returncode,
            "stdout": result.stdout[-8192:],
            "stderr": result.stderr[-2048:],
            **meta,
        }
    except subprocess.TimeoutExpired:
        return {"tool": tool, "args": args, "error": f"timeout after {timeout}s"}
    except Exception as e:
        return {"tool": tool, "args": args, "error": str(e)}


@_tool()
def ctf_tool_status() -> dict[str, Any]:
    """检查 CTF 工具安装状态。"""
    status = {}
    for name, entry in _CTF_TOOL_MAP.items():
        status[name] = {
            "script": str(entry["script"].relative_to(REVERSE_ROOT)),
            "wrapper": str(entry["wrapper"].relative_to(REVERSE_ROOT)),
            "wrapper_candidates": [
                str(candidate.relative_to(REVERSE_ROOT))
                for candidate in _wrapper_candidates(entry["wrapper"])
            ],
            "installed": entry["script"].exists(),
            "wrapper_installed": any(candidate.exists() for candidate in _wrapper_candidates(entry["wrapper"])),
        }
    status["burp"] = burp_status()
    return {"tools": status, "install_cmd": _install_cmd()}


def _safe_case_name(case_name: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in (case_name or "default"))
    return safe.strip("._") or "default"


@_tool(audit=True)
def ctf_save_request(raw_request: str, case_name: str = "default", filename: str = "request.txt") -> dict[str, Any]:
    """保存 raw HTTP request 到 exports/ctf-website/<case>/requests，供 Burp Repeater/Intruder 或 sqlmap -r 使用。"""
    if not raw_request.strip():
        return {"error": "raw_request is required"}
    safe_filename = Path(filename or "request.txt").name
    if not safe_filename.lower().endswith(".txt"):
        safe_filename += ".txt"
    request_dir = (CTF_EXPORTS_DIR / _safe_case_name(case_name) / "requests").resolve()
    try:
        ensure_under(request_dir, [CTF_EXPORTS_DIR], "request output dir")
    except Exception as e:
        return {"error": str(e)}
    request_dir.mkdir(parents=True, exist_ok=True)
    request_path = request_dir / safe_filename
    request_path.write_text(raw_request.replace("\r\n", "\n").replace("\n", "\r\n"), encoding="utf-8")
    return {
        "path": _display_path(request_path),
        "sqlmap_args": f'-r "{request_path}" --batch',
        "burp_note": "Import or paste this raw request into Burp Repeater/Intruder.",
    }


@_tool()
def run_sqlmap_request(request_path: str, extra_args: str = "--batch", timeout: int = 300) -> dict[str, Any]:
    """用 sqlmap -r 运行已保存的 raw HTTP request。"""
    try:
        resolved = Path(request_path).expanduser()
        if not resolved.is_absolute():
            resolved = REVERSE_ROOT / resolved
        resolved = resolved.resolve(strict=True)
        ensure_under(resolved, [REVERSE_ROOT], "request path")
    except Exception as e:
        return {"error": str(e)}
    args = f'-r "{resolved}" {extra_args}'.strip()
    return run_ctf_tool("sqlmap", args, timeout)


def _find_burp_jars() -> list[Path]:
    jars: list[Path] = []
    for pattern in ("burpsuite*.jar", "burp*.jar"):
        jars.extend(p for p in BURP_DIR.glob(pattern) if p.is_file())
    return sorted(set(jars), key=lambda p: (p.stat().st_mtime, p.name), reverse=True)


@_tool()
def burp_status() -> dict[str, Any]:
    """检查 Burp Suite JAR、wrapper 和默认代理状态；不启动 GUI。"""
    jars = _find_burp_jars()
    wrapper = BIN_DIR / "burp.bat"
    return {
        "installed": bool(jars),
        "wrapper_installed": wrapper.exists(),
        "wrapper": _display_path(wrapper),
        "jars": [
            {
                "path": _display_path(jar),
                "size": jar.stat().st_size,
            }
            for jar in jars
        ],
        "proxy": "http://127.0.0.1:8080",
        "install_note": "Download Burp Community/Professional JAR from PortSwigger into tools/ctf-website/burp/.",
    }


@_tool()
def burp_launch(extra_args: str = "", launch: bool = False) -> dict[str, Any]:
    """生成或可选启动 Burp Suite。默认 launch=False，只返回命令，不弹 GUI。"""
    jars = _find_burp_jars()
    if not jars:
        return {
            "error": f"Burp Suite JAR not found under {BURP_DIR}. "
            "Download from PortSwigger and place burpsuite*.jar there."
        }
    try:
        arg_list = _split_args(extra_args)
    except ValueError as e:
        return {"error": f"cannot parse extra_args: {e}"}
    cmd = ["java", "-jar", str(jars[0]), *arg_list]
    response: dict[str, Any] = {
        "jar": str(jars[0].relative_to(REVERSE_ROOT)),
        "command": cmd,
        "proxy": "http://127.0.0.1:8080",
        "launched": False,
    }
    if launch:
        proc = subprocess.Popen(
            cmd,
            cwd=str(REVERSE_ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        response.update({"launched": True, "pid": proc.pid})
    return response
