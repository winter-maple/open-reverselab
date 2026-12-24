#!/usr/bin/env python3
"""
ReverseLab AI tool router.

Purpose:
- Give agents one stable entrypoint to remember tools across CTF/Android/Windows/Misc.
- Avoid accidental GUI popups: GUI tools are denied unless --allow-gui is explicit.
- Do not log broad command usage by default. Reusable discoveries are recorded with ai_finding.py.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_MISC_DIR = str(Path(__file__).resolve().parent)
if _MISC_DIR not in sys.path:
    sys.path.insert(0, _MISC_DIR)

import ai_finding  # noqa: E402
from reverselab_core.shell_safety import (  # noqa: E402, F401
    CMD_METACHARS as _CMD_METACHARS,
    reject_cmd_metachars as _reject_cmd_metachars,
    windows_cmd_unsafe_reason as _windows_cmd_unsafe_reason,
)
from reverselab_core.toolchain import (  # noqa: E402
    find_tool_entry,
    load_tool_registry,
    resolve_registry_path,
)

REGISTRY = ROOT / "tools" / "ai-tool-registry.json"
PLAYBOOK = ROOT / "tools" / "ai-tool-playbook.json"
FINDINGS = ROOT / "kb" / "ai-findings" / "findings.jsonl"
SHORT_TECH_TERMS = frozenset({"pe", "go", "js", "so", "c2", "ad", "vm", "io", "db", "ip"})


def extract_query_terms(text: str) -> list[str]:
    """Extract search terms, keeping 2+ char CJK words and key 2-letter tech tokens (pe/go/js)."""
    terms: list[str] = []
    seen: set[str] = set()
    for token in re.findall(r"[a-z0-9_+#.-]+|[\u4e00-\u9fff]{2,}", text.lower()):
        if token in seen:
            continue
        if any("\u4e00" <= ch <= "\u9fff" for ch in token):
            if len(token) >= 2:
                seen.add(token)
                terms.append(token)
        elif len(token) >= 3 or token in SHORT_TECH_TERMS:
            seen.add(token)
            terms.append(token)
    return terms


def load_findings_safe(path: Path | None = None) -> list[dict[str, Any]]:
    target = path if path is not None else FINDINGS
    if not target.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def registry_tools() -> list[dict[str, Any]]:
    if REGISTRY == ROOT / "tools" / "ai-tool-registry.json":
        return load_tool_registry(ROOT).get("tools", [])
    return load_json(REGISTRY).get("tools", [])


def tool_by_id(tool_id: str) -> dict[str, Any]:
    if REGISTRY == ROOT / "tools" / "ai-tool-registry.json":
        hit = find_tool_entry(tool_id, ROOT)
        if hit is not None:
            return hit
        raise SystemExit(f"tool not found: {tool_id}")
    for tool in registry_tools():
        if tool.get("id") == tool_id:
            return tool
    raise SystemExit(f"tool not found: {tool_id}")


def one_line(text: str, limit: int = 500) -> str:
    safe_limit = int(limit)
    if safe_limit <= 0:
        return ""
    text = " ".join((text or "").replace("\r", "\n").split())
    if len(text) <= safe_limit:
        return text
    if safe_limit <= 3:
        return text[:safe_limit]
    return text[: safe_limit - 3] + "..."


def _normalize_registry_path(value: str) -> str:
    """Registry JSON is shared with Windows, so normalize separators at runtime."""
    return value.replace("\\", "/")


def _repo_path(value: str) -> Path:
    return resolve_registry_path(value, ROOT)


def _posix_wrapper_candidates(command_path: Path) -> list[Path]:
    if command_path.suffix.lower() not in {".bat", ".cmd"}:
        return [command_path]
    stem = command_path.with_suffix("")
    return [stem, command_path.with_suffix(".sh")]


def _is_windows() -> bool:
    return os.name == "nt"


def _argv_for_executable(
    command_path: Path,
    extra_args: list[str],
    *,
    search_path: str | None = None,
) -> list[str]:
    command = str(command_path)
    suffix = command_path.suffix.lower()
    if not command_path.is_absolute() and command_path.parts in {("python",), ("python3",)}:
        command = shutil.which(command, path=search_path) or sys.executable
    elif suffix in {".bat", ".cmd"}:
        if _is_windows():
            rejection = _reject_cmd_metachars([command, *extra_args])
            if rejection:
                raise SystemExit(f"refusing to run .bat/.cmd through cmd.exe: {rejection}")
            return [os.environ.get("COMSPEC", "cmd.exe"), "/c", command, *extra_args]
        for candidate in _posix_wrapper_candidates(command_path):
            if candidate.exists():
                if os.access(candidate, os.X_OK):
                    return [str(candidate), *extra_args]
                return [os.environ.get("SHELL", "sh"), str(candidate), *extra_args]
        path_tool = shutil.which(command_path.stem, path=search_path)
        if path_tool:
            return [path_tool, *extra_args]
        # Let subprocess surface a clear FileNotFoundError for the original tool.
        return [str(command_path), *extra_args]
    argv = [command, *extra_args]
    if _is_windows():
        unsafe = (
            _windows_cmd_unsafe_reason(argv, search_path=search_path)
            if search_path is not None
            else _windows_cmd_unsafe_reason(argv)
        )
        if unsafe is not None:
            _kind, rejection = unsafe
            raise SystemExit(f"refusing to run command through cmd.exe: {rejection}")
    return argv


def _bound_script_args(tool: dict[str, Any]) -> list[str]:
    raw_script = str(tool.get("script") or "").strip()
    if not raw_script:
        return []
    script_path = _repo_path(raw_script).resolve()
    root_resolved = ROOT.resolve()
    if not script_path.is_relative_to(root_resolved) or script_path == root_resolved:
        raise SystemExit(f"refusing to run script outside repository root: {raw_script!r}")
    return [str(script_path)]


def cmd_for(
    tool: dict[str, Any],
    extra_args: list[str],
    *,
    search_path: str | None = None,
) -> list[str]:
    command = str(tool["command"])
    command_path = _repo_path(command)
    bound = _bound_script_args(tool)
    return _argv_for_executable(command_path, [*bound, *extra_args], search_path=search_path)


def list_tools(args: argparse.Namespace) -> int:
    tools = registry_tools()
    if args.board:
        tools = [t for t in tools if t.get("board") == args.board]
    if args.callable:
        tools = [t for t in tools if t.get("ai_callable")]
    for t in tools:
        print(f"{t.get('id')}\t{t.get('board')}\t{t.get('launch_mode')}\tai={t.get('ai_callable')}\t{t.get('name')}")
    return 0


def find_tools(args: argparse.Namespace) -> int:
    terms = [x.lower() for x in args.query]
    results: list[dict[str, Any]] = []
    for t in registry_tools():
        hay = json.dumps(t, ensure_ascii=False).lower()
        if all(term in hay for term in terms):
            results.append(t)
    for t in results:
        print(f"{t.get('id')}\t{t.get('board')}\t{t.get('launch_mode')}\tai={t.get('ai_callable')}\t{t.get('name')}")
    return 0 if results else 1


def plan_tools(args: argparse.Namespace) -> int:
    playbook = load_json(PLAYBOOK)
    task = " ".join(args.task).lower()
    plans = []
    for rule in playbook.get("rules", []):
        keywords = [k.lower() for k in rule.get("keywords", [])]
        score = sum(1 for k in keywords if k in task)
        if score:
            plans.append((score, rule))
    plans.sort(key=lambda x: (-x[0], x[1].get("id", "")))
    related_findings = []
    terms = extract_query_terms(task)
    for item in load_findings_safe(FINDINGS):
        if item.get("status") == "superseded":
            continue
        hay = json.dumps(item, ensure_ascii=False).lower()
        score = sum(1 for term in terms if term in hay)
        if score:
            related_findings.append((score, item))
    related_findings.sort(key=lambda x: (x[0], x[1].get("time", "")), reverse=True)

    safe_limit = max(0, int(args.limit))
    safe_findings_limit = max(0, int(args.findings_limit))
    payload = {
        "task": " ".join(args.task),
        "matches": [
            {
                "id": r.get("id"),
                "score": s,
                "when": r.get("when"),
                "tools": r.get("tools"),
                "method": r.get("method"),
                "evidence": r.get("evidence"),
            }
            for s, r in plans[:safe_limit]
        ],
        "related_findings": [
            {
                "score": s,
                "time": f.get("time"),
                "board": f.get("board"),
                "kind": f.get("kind"),
                "title": f.get("title"),
                "reuse": f.get("reuse"),
                "tools": f.get("tools"),
                "keywords": f.get("keywords"),
            }
            for s, f in related_findings[:safe_findings_limit]
        ],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["matches"] else 1


def run_tool(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        raise SystemExit("--timeout must be > 0")
    tool = tool_by_id(args.tool_id)
    mode = tool.get("launch_mode")
    if mode == "gui" and not args.allow_gui:
        raise SystemExit(f"refusing to launch GUI tool without --allow-gui: {args.tool_id}")
    if not tool.get("ai_callable") and not args.force:
        raise SystemExit(f"tool is not marked ai_callable; use --force only if you know why: {args.tool_id}")
    if mode == "file_probe":
        raise SystemExit(f"file_probe tool is not runnable through ai_tool.py: {args.tool_id}")

    env = os.environ.copy()
    env["PATH"] = str(ROOT / "tools" / "bin") + os.pathsep + str(ROOT / "tools" / "ctf-website" / "bin") + os.pathsep + env.get("PATH", "")
    extra_args = list(args.tool_args)
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    argv = cmd_for(tool, extra_args, search_path=env["PATH"])
    start = datetime.now()
    proc = subprocess.run(
        argv,
        cwd=str(ROOT),
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=args.timeout,
        shell=False,
    )
    elapsed = (datetime.now() - start).total_seconds()
    out = proc.stdout or ""
    err = proc.stderr or ""
    sys.stdout.write(out)
    sys.stderr.write(err)
    if args.record_finding:
        finding = {
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "kind": "tool-observation",
            "board": tool.get("board"),
            "title": args.record_finding,
            "trigger": "ai_tool.py run",
            "finding": f"{args.tool_id} exited with code {proc.returncode}",
            "tools": [args.tool_id],
            "evidence": {
                "argv": argv,
                "exit": proc.returncode,
                "elapsed_sec": round(elapsed, 3),
                "stdout_preview": one_line(out),
                "stderr_preview": one_line(err),
            },
            "reuse": "Review this observation before repeating the same tool path.",
            "confidence": "medium",
        }
        ai_finding.save_finding(finding, findings_path=FINDINGS, redact=True)
    return proc.returncode


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="ReverseLab AI tool router")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="List registered tools")
    p.add_argument("--board")
    p.add_argument("--callable", action="store_true")
    p.set_defaults(func=list_tools)

    p = sub.add_parser("find", help="Find tools by keyword")
    p.add_argument("query", nargs="+")
    p.set_defaults(func=find_tools)

    p = sub.add_parser("plan", help="Suggest tools for a task using playbook rules")
    p.add_argument("task", nargs="+")
    p.add_argument("--limit", type=int, default=5)
    p.add_argument("--findings-limit", type=int, default=5)
    p.set_defaults(func=plan_tools)

    p = sub.add_parser("run", help="Run an AI-callable CLI tool")
    p.add_argument("tool_id")
    p.add_argument("tool_args", nargs=argparse.REMAINDER)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--allow-gui", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--record-finding", default="", help="Optional title: persist this run as a reusable finding")
    p.set_defaults(func=run_tool)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
