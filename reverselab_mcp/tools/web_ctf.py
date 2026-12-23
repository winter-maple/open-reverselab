"""
Web CTF tools for ReverseLabToolsMCP.

HTTP probing, knowledge base routing, CVE lookup, CTF tool execution.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from reverselab_core.http_safety import (
    SafeRedirectHandler as _SafeRedirectHandler,
    validate_http_url as _validate_http_url,
)
from reverselab_core.manifest import (
    resolve_manifest_path as _core_resolve_manifest_path,
)
from reverselab_core.shell_safety import (
    windows_cmd_unsafe_reason as _windows_cmd_unsafe_reason,
)

from ..config import ALLOWED_ROOTS, REVERSE_ROOT, SCRIPTS_DIR
from ..errors import ToolError
from ..kb_index import (  # noqa: F401 - compatibility re-exports for tests
    BOARD_ALIASES,
    MIN_QUERY_LEN,
    MIN_REVERSE_SUBSTRING_LEN,
    ROOT_CATEGORY,
    SCORE_FILE,
    SCORE_ID,
    SCORE_SIGNAL,
    SCORE_TOKEN_FILE,
    SCORE_TOKEN_ID,
    SCORE_TOKEN_SIGNAL,
    build_kb_roots,
    cjk_subtokens as _cjk_subtokens,
    extract_mcp_mapping_tail as _extract_mcp_mapping_tail,
    has_cjk as _has_cjk,
    is_valid_query as _is_valid_query,
    load_kb_entries_cached as _load_kb_entries_cached,
    load_kb_meta_cached as _load_kb_meta_cached,
    resolve_board,
    resolve_boards,
    score_kb_entry as _score_kb_entry,
    search_kb_board,
    signal_matches as _signal_matches,
)
from ..paths import (
    anchor_path,
    ensure_child_path,
    ensure_under,
    ensure_under as _paths_ensure_under,
    is_root_itself,
    resolve_existing_under,
)
from ..registry import _tool
from ..runner import (
    CMD_METACHARS,
    launch as _runner_launch,
    reject_cmd_metachars as _runner_reject_cmd_metachars,
    run as _runner_run,
)
from ..schemas import KbRouterResult
from ..utils import slug

# ── KB roots for all boards ──
KB_ROOTS = build_kb_roots(REVERSE_ROOT)

KB_INDEX = KB_ROOTS["ctf-website"] / "kb-index.json"
TECHNIQUES_DIR = KB_ROOTS["ctf-website"]


def _resolve_board(board: str) -> str:
    """Map a caller-supplied board name onto a KB root, or raise ToolError."""
    return resolve_board(board, KB_ROOTS)

CTF_AUTOPILOT = SCRIPTS_DIR / "ctf-website" / "ctf_autopilot.py"
CTF_TOOLS_DIR = REVERSE_ROOT / "tools" / "ctf-website"
CTF_EXPORTS_DIR = REVERSE_ROOT / "exports" / "ctf-website"
BIN_DIR = REVERSE_ROOT / "tools" / "bin"
BURP_DIR = CTF_TOOLS_DIR / "burp"


# ── HTTP Probe ──


@_tool()
def http_probe(url: str, timeout: int = 15) -> dict[str, Any]:
    """对目标 URL 发起 GET 探测，收集 header/body/cookie/指纹。"""
    url_err = _validate_http_url(url)
    if url_err:
        return {
            "url": url,
            "error": url_err,
        }
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "ReverseLab/1.0",
            "Accept": "text/html,application/json,*/*",
        })
        opener = urllib.request.build_opener(_SafeRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(8192).decode("utf-8", errors="replace")
            headers = dict(resp.headers.items())
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            return {
                "url": url,
                "status": resp.status,
                "headers": headers,
                "body_preview": body[:2048],
                "server": resp.headers.get("Server", ""),
                "content_type": resp.headers.get("Content-Type", ""),
                "cookies": "; ".join(set_cookies),
                "set_cookies": set_cookies,
                "redirect_url": resp.url if resp.url != url else "",
            }
    except urllib.error.HTTPError as e:
        try:
            body_preview = e.read(8192).decode("utf-8", errors="replace")[:2048]
        finally:
            e.close()
        return {
            "url": url,
            "status": e.code,
            "headers": dict(e.headers.items()) if e.headers else {},
            "body_preview": body_preview,
            "error": str(e),
        }
    except Exception as e:
        return {"url": url, "error": str(e)}


# ── KB Router (all boards) ──


def _search_kb(query: str, board: str) -> tuple[list[dict], str]:
    """Search a single KB board's index."""
    return search_kb_board(query, board, KB_ROOTS[board])


@_tool()
def kb_router(query: str, board: str = "") -> KbRouterResult:
    """按攻击信号搜索知识库（支持单板块、逗号分隔多板块或全板块），返回匹配的技术文件和路径。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows（支持逗号多选与别名），不传则全部搜索。"""
    boards = resolve_boards(board, KB_ROOTS)
    query_norm = query.strip().lower() if isinstance(query, str) else ""
    if not _is_valid_query(query_norm):
        return {
            "query": query,
            "boards_searched": boards,
            "unavailable": {},
            "total": 0,
            "by_board": {},
            "top": [],
            "error": (
                f"query too short or empty: {query!r}; provide at least "
                f"{MIN_QUERY_LEN} ASCII characters or 1 CJK character"
            ),
        }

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


@_tool()
def kb_read_file(
    technique_path: str,
    board: str = "",
    offset: int = 0,
    max_chars: int = 16384,
) -> dict[str, Any]:
    """读取知识库技术文件内容（支持 offset/max_chars 分段续读，截断时自动附带文末 MCP 工具映射表）。自动检测板块或通过 board 参数指定；也支持读取板块根下 README.md / checklists/ / payloads/。"""
    norm = technique_path.replace("\\", "/").strip()
    board_level_rel = ""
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
                board_level_rel = "/".join(parts[2:])
                technique_path = board_level_rel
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
    if board_level_rel:
        # Caller explicitly passed `kb/<board>/<path>` (not under `techniques/`),
        # e.g. `kb/ctf-website/README.md` or `kb/ctf-website/checklists/attack-matrix.md`.
        board_root = (REVERSE_ROOT / "kb" / board).resolve()
        resolved = (board_root / board_level_rel).resolve()
        ensure_under(resolved, [board_root], "kb path")
    else:
        resolved = (KB_ROOTS[board] / technique_path).resolve()
        ensure_under(resolved, [KB_ROOTS[board]], "technique path")

    if not resolved.exists():
        return {"error": f"file not found: {resolved}"}
    if not resolved.is_file():
        return {"error": f"not a file: {resolved}"}

    content = resolved.read_text(encoding="utf-8", errors="replace")
    total = len(content)
    start = max(0, offset)
    limit = max(1, min(max_chars, 65536))
    window = content[start : start + limit]
    consumed = start + len(window)
    truncated = consumed < total
    out: dict[str, Any] = {
        "board": board,
        "path": _display_path(resolved),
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
    """列出知识库所有板块、分类、条目数和文件数。board 可选: ctf-website|apk-reverse|pe-reverse|general|windows（支持逗号多选与别名），不传则列出全部板块。"""
    boards = resolve_boards(board, KB_ROOTS)
    all_catalogs: dict[str, Any] = {}

    for b in boards:
        if b not in KB_ROOTS:
            continue
        index_path = KB_ROOTS[b] / "kb-index.json"
        version, entries, err = _load_kb_meta_cached(index_path)
        if err:
            all_catalogs[b] = {"error": err}
            continue

        categories: dict[str, dict[str, Any]] = {}
        planned: list[str] = []
        article_files: set[str] = set()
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
                article_files.add(f_path)
                cat = f_path.split("/")[0] if "/" in f_path else ROOT_CATEGORY
                categories.setdefault(cat, {"files": set(), "entry_ids": []})
                categories[cat]["files"].add(f_path)
                if entry["id"] not in categories[cat]["entry_ids"]:
                    categories[cat]["entry_ids"].append(entry["id"])

        all_catalogs[b] = {
            "version": version,
            "techniques_dir": _display_path(KB_ROOTS[b]),
            "has_attack_network": (KB_ROOTS[b] / "attack-network.md").is_file(),
            "total_entries": len(entries),
            "total_files": len(article_files),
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
        "case": _display_path(case_dir),
        "url": url,
        "links": _display_path(links),
    }


_CTF_AUTOPILOT_MIN_ACTIONS = 1
_CTF_AUTOPILOT_MAX_ACTIONS = 20
_CTF_AUTOPILOT_MIN_TIMEOUT = 1
_CTF_AUTOPILOT_MAX_TIMEOUT = 600


def _resolve_manifest_file(manifest_path: str) -> Path:
    if not manifest_path or not manifest_path.strip():
        raise ValueError("manifest_path is required")
    try:
        resolved = _core_resolve_manifest_path(manifest_path, REVERSE_ROOT)
    except ValueError as exc:
        if "outside workspace root" not in str(exc):
            raise
        anchored = anchor_path(manifest_path)
        preliminary = ensure_under(anchored, ALLOWED_ROOTS, "manifest path")
        if preliminary.name != "ai_manifest.json":
            raise ValueError(f"expected ai_manifest.json, got: {preliminary}") from exc
        if ensure_under is _paths_ensure_under:
            resolved = resolve_existing_under(manifest_path, ALLOWED_ROOTS, "manifest path")
        else:
            try:
                resolved = anchored.resolve(strict=True)
            except FileNotFoundError as fnf:
                raise ToolError(f"manifest path does not exist: {manifest_path}") from fnf
            resolved = ensure_under(resolved, ALLOWED_ROOTS, "manifest path")
    else:
        resolved = ensure_under(resolved, ALLOWED_ROOTS, "manifest path")
    if resolved.name != "ai_manifest.json":
        raise ValueError(f"expected ai_manifest.json, got: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"not a file: {resolved}")
    return resolved


@_tool(audit=True)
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

    clamped_actions = max(_CTF_AUTOPILOT_MIN_ACTIONS, min(max_actions, _CTF_AUTOPILOT_MAX_ACTIONS))
    clamped_timeout = max(_CTF_AUTOPILOT_MIN_TIMEOUT, min(timeout, _CTF_AUTOPILOT_MAX_TIMEOUT))

    cmd = [
        sys.executable,
        str(CTF_AUTOPILOT),
        str(resolved),
        "--max-actions",
        str(clamped_actions),
        "--command-timeout",
        str(clamped_timeout),
    ]
    if execute:
        cmd.append("--execute")
    if allow_network_cve:
        cmd.append("--allow-network-cve")

    try:
        exit_code, stdout, stderr = _runner_run(cmd, timeout=max(clamped_timeout + 30, 60))
    except subprocess.TimeoutExpired:
        return {"error": f"timeout after {clamped_timeout}s", "manifest": str(resolved)}

    try:
        payload: dict[str, Any] = json.loads(stdout)
    except json.JSONDecodeError:
        payload = {
            "stdout": stdout[-8192:],
            "stderr": stderr[-4096:],
        }
    payload.update(
        {
            "returncode": exit_code,
            "exit_code": exit_code,
            "stderr": stderr[-4096:],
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


# cmd.exe metacharacters shared with runner.py (keep `_CMD_METACHARS` /
# `_reject_cmd_metachars` module symbols for boundary tests and callers).
_CMD_METACHARS = CMD_METACHARS


def _reject_cmd_metachars(arg_list: list[str]) -> str | None:
    return _runner_reject_cmd_metachars(arg_list)


def _posix_sh_exe() -> str:
    """Return explicit POSIX sh rather than user's login $SHELL (which may be fish/csh/nologin)."""
    if Path("/bin/sh").exists():
        return "/bin/sh"
    return shutil.which("sh") or "/bin/sh"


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
            argv = [str(candidate)] if os.access(candidate, os.X_OK) else [_posix_sh_exe(), str(candidate)]
            return argv, {
                "warning": f"{tool} source script is missing; using POSIX wrapper fallback"
            }
    return None, {
        "error": f"{tool} not installed at {script_path}. "
        f"Run: {_install_cmd()}"
    }


def _run_ctf_tool_argv(tool: str, arg_list: list[str], args_display: str, timeout: int = 120) -> dict[str, Any]:
    if tool not in _CTF_TOOL_MAP:
        available = ", ".join(_CTF_TOOL_MAP)
        return {"error": f"unknown tool: {tool}. Available: {available}"}

    base_cmd, meta = _tool_command(tool)
    if base_cmd is None:
        return meta

    cmd = base_cmd + arg_list
    env = os.environ.copy()
    env["PATH"] = str(BIN_DIR) + os.pathsep + str(CTF_TOOLS_DIR / "bin") + os.pathsep + env.get("PATH", "")

    if meta.get("via_cmd"):
        check_targets = arg_list
        if len(base_cmd) >= 3 and base_cmd[1].strip().lower() in {"/c", "/k"}:
            check_targets = [*base_cmd[2:], *arg_list]
        rejection = _reject_cmd_metachars(check_targets)
        if rejection:
            return {
                "tool": tool,
                "args": args_display,
                "error": f"refusing to run through cmd.exe: {rejection}. "
                f"Install the tool source under {CTF_TOOLS_DIR} or run it directly.",
            }
    else:
        unsafe = _windows_cmd_unsafe_reason(cmd, search_path=env["PATH"])
        if unsafe is not None:
            _kind, rejection = unsafe
            return {
                "tool": tool,
                "args": args_display,
                "error": f"refusing to run through cmd.exe: {rejection}. "
                f"Install the tool source under {CTF_TOOLS_DIR} or run it directly.",
            }
    try:
        exit_code, stdout, stderr = _runner_run(cmd, timeout=max(1, timeout), env=env)
        return {
            "tool": tool,
            "args": args_display,
            "returncode": exit_code,
            "exit_code": exit_code,
            "stdout": stdout[-8192:],
            "stderr": stderr[-2048:],
            **meta,
        }
    except subprocess.TimeoutExpired:
        return {"tool": tool, "args": args_display, "error": f"timeout after {timeout}s"}
    except Exception as e:
        return {"tool": tool, "args": args_display, "error": str(e)}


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

    try:
        arg_list = _split_args(args)
    except ValueError as e:
        return {"tool": tool, "args": args, "error": f"cannot parse args: {e}"}

    return _run_ctf_tool_argv(tool, arg_list, args, timeout=timeout)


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
    leaf = Path(filename or "request.txt").name
    safe_filename = slug(leaf)
    if not safe_filename.lower().endswith(".txt"):
        safe_filename += ".txt"
    request_dir = (CTF_EXPORTS_DIR / _safe_case_name(case_name) / "requests").resolve()
    try:
        ensure_under(request_dir, [CTF_EXPORTS_DIR], "request output dir")
        request_path = ensure_under(request_dir / safe_filename, [CTF_EXPORTS_DIR], "request output path")
    except Exception as e:
        return {"error": str(e)}
    request_dir.mkdir(parents=True, exist_ok=True)
    request_path.write_text(raw_request.replace("\r\n", "\n").replace("\n", "\r\n"), encoding="utf-8")
    return {
        "path": _display_path(request_path),
        "sqlmap_args": f'-r "{request_path}" --batch',
        "burp_note": "Import or paste this raw request into Burp Repeater/Intruder.",
    }


@_tool(audit=True)
def run_sqlmap_request(request_path: str, extra_args: str = "--batch", timeout: int = 300) -> dict[str, Any]:
    """用 sqlmap -r 运行已保存的 raw HTTP request。"""
    try:
        anchored = anchor_path(request_path)
        ensure_under(anchored, ALLOWED_ROOTS, "request path")
        resolved = anchored.resolve(strict=True)
        ensure_under(resolved, ALLOWED_ROOTS, "request path")
    except Exception as e:
        return {"error": str(e)}
    try:
        extra_arg_list = _split_args(extra_args)
    except ValueError as e:
        return {"tool": "sqlmap", "args": extra_args, "error": f"cannot parse extra_args: {e}"}
    args_display = f'-r "{resolved}" {extra_args}'.strip()
    return _run_ctf_tool_argv("sqlmap", ["-r", str(resolved), *extra_arg_list], args_display, timeout=timeout)


def _find_burp_jars() -> list[Path]:
    jars: list[Path] = []
    for pattern in ("burpsuite*.jar", "burp*.jar"):
        jars.extend(p for p in BURP_DIR.glob(pattern) if p.is_file())
    return sorted(set(jars), key=lambda p: (p.stat().st_mtime, p.name), reverse=True)


@_tool()
def burp_status() -> dict[str, Any]:
    """检查 Burp Suite JAR、wrapper 和默认代理状态；不启动 GUI。"""
    jars = _find_burp_jars()
    wrapper_candidates = _wrapper_candidates(BIN_DIR / "burp.bat")
    wrapper = next((cand for cand in wrapper_candidates if cand.exists()), wrapper_candidates[0])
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


_BURP_NO_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-h",
        "--help",
        "-v",
        "--version",
        "--diagnostics",
        "--disable-extensions",
        "--disable-auto-update",
        "--unpause-spider-and-scanner",
        "--use-defaults",
    }
)
_BURP_PATH_FLAGS: frozenset[str] = frozenset(
    {
        "--project-file",
        "--config-file",
        "--user-config-file",
    }
)


def _validate_burp_extra_args(arg_list: list[str]) -> list[str]:
    validated: list[str] = []
    idx = 0
    while idx < len(arg_list):
        arg = arg_list[idx]
        stripped = arg.strip()
        if not stripped:
            idx += 1
            continue
        flag_low = stripped.lower()
        if flag_low in _BURP_NO_VALUE_FLAGS:
            validated.append(stripped)
            idx += 1
            continue
        if "=" in stripped:
            flag, raw_val = stripped.split("=", 1)
            key = flag.strip().lower()
            if key in _BURP_PATH_FLAGS:
                val = raw_val.strip()
                if not val:
                    raise ToolError(f"Burp flag {flag!r} requires a path value")
                resolved = ensure_under(anchor_path(val), ALLOWED_ROOTS, f"burp {key}")
                if is_root_itself(resolved, ALLOWED_ROOTS):
                    raise ToolError(f"refusing to pass workspace root itself to Burp {key}: {resolved}")
                validated.append(f"{key}={resolved}")
                idx += 1
                continue
            raise ToolError(f"refusing forbidden Burp extra_args flag {arg!r}")
        if flag_low in _BURP_PATH_FLAGS:
            if idx + 1 >= len(arg_list) or not arg_list[idx + 1].strip():
                raise ToolError(f"Burp flag {stripped!r} requires a path value")
            val = arg_list[idx + 1].strip()
            resolved = ensure_under(anchor_path(val), ALLOWED_ROOTS, f"burp {flag_low}")
            if is_root_itself(resolved, ALLOWED_ROOTS):
                raise ToolError(f"refusing to pass workspace root itself to Burp {flag_low}: {resolved}")
            validated.extend([flag_low, str(resolved)])
            idx += 2
            continue
        raise ToolError(
            f"refusing forbidden Burp extra_args argument {arg!r}; "
            "allowed flags: --help, --version, --diagnostics, --disable-extensions, "
            "--disable-auto-update, --unpause-spider-and-scanner, --use-defaults, "
            "--project-file, --config-file, --user-config-file (paths must stay inside allowed roots)"
        )
    return validated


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
    try:
        arg_list = _validate_burp_extra_args(arg_list)
    except ToolError as e:
        return {"error": str(e)}
    cmd = ["java", "-jar", str(jars[0]), *arg_list]
    response: dict[str, Any] = {
        "jar": _display_path(jars[0]),
        "command": cmd,
        "proxy": "http://127.0.0.1:8080",
        "launched": False,
    }
    if launch:
        pid = _runner_launch(cmd, visible=True, cwd=REVERSE_ROOT)
        response.update({"launched": True, "pid": pid})
    return response
