#!/usr/bin/env python3
"""
Record and search practical AI findings for ReverseLab.

This is not a broad command log. Use it only when real work yields a reusable
discovery, pitfall, tool-routing rule, exploit-chain insight, or verified tactic.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any
from collections import Counter


ROOT = Path(__file__).resolve().parents[2]
KB_DIR = ROOT / "kb" / "ai-findings"
FINDINGS = KB_DIR / "findings.jsonl"
INDEX_MD = KB_DIR / "README.md"
PLAYBOOK = ROOT / "tools" / "ai-tool-playbook.json"


def load_findings() -> list[dict[str, Any]]:
    """读取全部 findings，跳过坏行。

    这是手写 JSONL：漏个引号、编辑器截断、并发追加交错都可能留下半行。
    旧实现直接 `json.loads`，一行坏掉整个知识库就再也读不出来 —— 而且
    `render_index()` 也走这里，会连带把索引写坏。
    """
    if not FINDINGS.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in FINDINGS.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_all_findings(rows: list[dict[str, Any]]) -> None:
    _atomic_write_text(
        FINDINGS,
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
    )
    render_index()


_REDACT_FIELD_NAMES_RE = (
    r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret"
    r"|token|secret|password|passwd|auth|cookie|authorization)"
)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Bearer / Basic / Token headers
    (re.compile(r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <REDACTED>"),
    # Common API keys / tokens (sk-, ghp_, gho_, github_pat_, AKIA, AIza, xox[baprs]-)
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,})\b"), "<REDACTED_KEY>"),
    # Quoted key=value / JSON "key": "value" secrets (matched quote delimiters)
    (
        re.compile(
            rf"""(?i)(['"]?\b{_REDACT_FIELD_NAMES_RE}\b['"]?\s*[:=]\s*")((?:\\.|[^"\\\r\n]){{6,}})(")"""
        ),
        r"\1<REDACTED>\3",
    ),
    (
        re.compile(
            rf"""(?i)(['"]?\b{_REDACT_FIELD_NAMES_RE}\b['"]?\s*[:=]\s*')((?:\\.|[^'\\\r\n]){{6,}})(')"""
        ),
        r"\1<REDACTED>\3",
    ),
    # Unquoted inline key=value secrets
    (re.compile(rf"(?i)(\b{_REDACT_FIELD_NAMES_RE}\s*[:=]\s*)([^\s,;\"']{{6,}})"), r"\1<REDACTED>"),
    # URL embedded credentials user:pass@host (covers '/' inside passwords/domain usernames)
    (re.compile(r"(://)([^\s,;\"'<>]+)@"), r"\1***:***@"),
    # Windows (\, \\, /) and POSIX home directory paths (built without literal user-path strings so release checks stay clean)
    (
        re.compile(
            r"(?i)[A-Z]:(?:\\\\|\\|/)"
            + "Users"
            + r"(?:\\\\|\\|/)[^\\/\s\"']+|/"
            + "Users"
            + r"/[^/\s\"']+|/"
            + "home"
            + r"/[^/\s\"']+"
        ),
        "<USER_HOME>",
    ),
)


def redact_text(text: str) -> str:
    """Strip secrets, credentials, and personal home paths from text before persisting findings."""
    cleaned = text
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def redact_value(value: Any) -> Any:
    """Recursively redact sensitive strings inside a finding payload."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    return value


def save_finding(item: dict[str, Any], *, findings_path: Path | None = None, redact: bool = True) -> dict[str, Any]:
    """Append a finding to JSONL and refresh the markdown index."""
    record = redact_value(item) if redact else dict(item)
    record.setdefault("id", str(uuid.uuid4()))
    target = findings_path if findings_path is not None else FINDINGS
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    if findings_path is None or findings_path == FINDINGS:
        render_index()
    return record


def render_index() -> None:
    rows = load_findings()
    lines = [
        "# AI Findings",
        "",
        "这里不是命令流水账；只记录实战中可复用的发现、坑点、打法、工具选择经验。",
        "",
        "## Record rule",
        "",
        "当出现以下情况，AI 必须记录 finding：",
        "",
        "- 发现一个可复用攻击路径、分析路径、工具组合或排障方法。",
        "- 某工具在特定环境下失败/弹窗/阻塞，并找到稳定替代或 safe probe。",
        "- 某类目标的指纹能稳定触发某个 CVE/漏洞链/逆向流程。",
        "- 一条路径被证据排除，能避免以后重复踩坑。",
        "",
        "## Latest findings",
        "",
        "| Time | Board | Kind | Title | Keywords | Confidence |",
        "|---|---|---|---|---|---|",
    ]
    def _cell(val: Any) -> str:
        return " ".join(str(val or "").replace("\r", "\n").splitlines()).replace("|", "/")

    for r in sorted(rows, key=lambda x: x.get("time", ""), reverse=True)[:80]:
        kws = ", ".join(_cell(k) for k in (r.get("keywords") or []) if k is not None)
        title = str(r.get("title") or "")
        if r.get("status") == "superseded":
            title = "[SUPERSEDED] " + title
        lines.append(
            f"| {_cell(r.get('time'))} | {_cell(r.get('board'))} | {_cell(r.get('kind'))} | {_cell(title)} | {kws} | {_cell(r.get('confidence'))} |"
        )
    lines += [
        "",
        "## Commands",
        "",
        "```powershell",
        "python scripts\\misc\\ai_finding.py add --board ctf-website --kind tactic --title \"...\" --trigger \"...\" --finding \"...\" --evidence \"...\" --reuse \"...\" --keyword k1 --keyword k2",
        "python scripts\\misc\\ai_finding.py search cve geoserver chain",
        "python scripts\\misc\\ai_finding.py list --board ctf-website",
        "python scripts\\misc\\ai_finding.py review --min-count 2",
        "python scripts\\misc\\ai_finding.py promote geoserver cve --apply",
        "python scripts\\misc\\ai_finding.py supersede <old-finding-id> --by <new-finding-id-or-rule> --reason \"...\"",
        "```",
        "",
    ]
    _atomic_write_text(INDEX_MD, "\n".join(lines))


def add(args: argparse.Namespace) -> int:
    item = {
        "id": str(uuid.uuid4()),
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "board": args.board,
        "kind": args.kind,
        "title": args.title,
        "trigger": args.trigger,
        "finding": args.finding,
        "evidence": args.evidence,
        "reuse": args.reuse,
        "tools": args.tool or [],
        "scripts": args.script or [],
        "keywords": args.keyword or [],
        "case": args.case,
        "confidence": args.confidence,
    }
    saved = save_finding(item, redact=True)
    print(json.dumps(saved, ensure_ascii=False, indent=2))
    return 0


def matches(row: dict[str, Any], terms: list[str]) -> bool:
    hay = json.dumps(row, ensure_ascii=False).lower()
    return all(t.lower() in hay for t in terms)


def search(args: argparse.Namespace) -> int:
    safe_limit = max(0, int(args.limit))
    rows = [r for r in load_findings() if matches(r, args.terms)]
    if not args.all:
        rows = [r for r in rows if r.get("status") != "superseded"]
    rows.sort(key=lambda x: x.get("time", ""), reverse=True)
    for r in rows[:safe_limit]:
        print(f"[{r.get('time')}] {r.get('board')} / {r.get('kind')} / {r.get('title')}")
        print(f"  trigger: {r.get('trigger')}")
        print(f"  finding: {r.get('finding')}")
        print(f"  reuse:   {r.get('reuse')}")
        if r.get("tools"):
            print(f"  tools:   {', '.join(r.get('tools'))}")
        if r.get("keywords"):
            print(f"  keys:    {', '.join(r.get('keywords'))}")
        print()
    return 0 if rows else 1


def list_cmd(args: argparse.Namespace) -> int:
    safe_limit = max(0, int(args.limit))
    rows = load_findings()
    if args.board:
        rows = [r for r in rows if r.get("board") == args.board]
    if not args.all:
        rows = [r for r in rows if r.get("status") != "superseded"]
    rows.sort(key=lambda x: x.get("time", ""), reverse=True)
    for r in rows[:safe_limit]:
        print(f"{r.get('time')}\t{r.get('board')}\t{r.get('kind')}\t{r.get('title')}")
    return 0


def supersede(args: argparse.Namespace) -> int:
    rows = load_findings()
    changed = False
    redacted_meta = redact_value({"by": args.by, "reason": args.reason})
    for r in rows:
        if r.get("id") == args.finding_id or r.get("title") == args.finding_id:
            r["status"] = "superseded"
            r["superseded_by"] = redacted_meta["by"]
            r["superseded_reason"] = redacted_meta["reason"]
            changed = True
    if not changed:
        raise SystemExit(f"finding not found: {args.finding_id}")
    write_all_findings(rows)
    print(json.dumps({"status": "ok", "superseded": args.finding_id, "by": redacted_meta["by"]}, ensure_ascii=False, indent=2))
    return 0


def promote(args: argparse.Namespace) -> int:
    """Print playbook-rule draft for matching findings; human/AI can paste into ai-tool-playbook.json."""
    rows = [r for r in load_findings() if matches(r, args.terms)]
    if not getattr(args, "all", False):
        rows = [r for r in rows if r.get("status") != "superseded"]
    if not rows:
        return 1
    keywords = sorted({k for r in rows for k in (r.get("keywords") or [])})
    tools = sorted({t for r in rows for t in (r.get("tools") or [])})
    draft = {
        "id": re.sub(r"[^a-z0-9]+", "-", "-".join(args.terms).lower()).strip("-") or "finding-derived-rule",
        "keywords": keywords or args.terms,
        "when": rows[0].get("trigger"),
        "tools": tools,
        "method": rows[0].get("reuse"),
        "evidence": rows[0].get("evidence"),
        "derived_from_findings": [r.get("id") for r in rows[:10]],
    }
    if args.apply:
        playbook = json.loads(PLAYBOOK.read_text(encoding="utf-8"))
        rules = playbook.setdefault("rules", [])
        existing = next((i for i, r in enumerate(rules) if r.get("id") == draft["id"]), None)
        if existing is None:
            rules.append(draft)
            action = "added"
        else:
            rules[existing] = draft
            action = "replaced"
        _atomic_write_text(PLAYBOOK, json.dumps(playbook, ensure_ascii=False, indent=2) + "\n")
        print(json.dumps({"action": action, "playbook": str(PLAYBOOK), "rule": draft}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(draft, ensure_ascii=False, indent=2))
    return 0


def review(args: argparse.Namespace) -> int:
    safe_limit = max(0, int(args.limit))
    rows = load_findings()
    if args.board:
        rows = [r for r in rows if r.get("board") == args.board]
    keyword_counts = Counter(k for r in rows for k in (r.get("keywords") or []))
    tool_counts = Counter(t for r in rows for t in (r.get("tools") or []))
    kind_counts = Counter(r.get("kind") for r in rows)
    payload = {
        "finding_count": len(rows),
        "board": args.board or "",
        "top_keywords": keyword_counts.most_common(safe_limit),
        "top_tools": tool_counts.most_common(safe_limit),
        "kinds": kind_counts.most_common(),
        "promotion_candidates": [
            {
                "keyword": key,
                "count": count,
                "command": f"python scripts\\misc\\ai_finding.py promote {key}",
            }
            for key, count in keyword_counts.most_common(safe_limit)
            if count >= args.min_count
        ],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("add")
    p.add_argument("--board", required=True)
    p.add_argument("--kind", default="tactic", choices=["tactic", "pitfall", "tool-rule", "dead-end", "cve-chain", "reversing-flow"])
    p.add_argument("--title", required=True)
    p.add_argument("--trigger", required=True)
    p.add_argument("--finding", required=True)
    p.add_argument("--evidence", required=True)
    p.add_argument("--reuse", required=True)
    p.add_argument("--tool", action="append")
    p.add_argument("--script", action="append")
    p.add_argument("--keyword", action="append")
    p.add_argument("--case", default="")
    p.add_argument("--confidence", default="medium", choices=["low", "medium", "high"])
    p.set_defaults(func=add)

    p = sub.add_parser("search")
    p.add_argument("terms", nargs="+")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--all", action="store_true", help="Include superseded findings")
    p.set_defaults(func=search)

    p = sub.add_parser("list")
    p.add_argument("--board")
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--all", action="store_true", help="Include superseded findings")
    p.set_defaults(func=list_cmd)

    p = sub.add_parser("supersede")
    p.add_argument("finding_id", help="Finding id or exact title to supersede")
    p.add_argument("--by", required=True, help="New finding id/title/rule that supersedes it")
    p.add_argument("--reason", default="")
    p.set_defaults(func=supersede)

    p = sub.add_parser("promote")
    p.add_argument("terms", nargs="+")
    p.add_argument("--apply", action="store_true", help="Append/replace the generated rule in tools/ai-tool-playbook.json")
    p.add_argument("--all", action="store_true", help="Include superseded findings")
    p.set_defaults(func=promote)

    p = sub.add_parser("review")
    p.add_argument("--board")
    p.add_argument("--limit", type=int, default=12)
    p.add_argument("--min-count", type=int, default=2)
    p.set_defaults(func=review)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
