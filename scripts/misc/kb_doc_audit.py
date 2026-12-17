#!/usr/bin/env python3
"""Audit ReverseLab technique documents for structure, frontmatter integrity, MCP mappings, and broken local links."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MCP_PKG_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_PKG_ROOT))

from reverselab_core.boards import kb_board_dirs  # noqa: E402

try:
    import yaml  # type: ignore[import-untyped]
except ModuleNotFoundError:
    yaml = None

ROOTS = tuple(kb_board_dirs(ROOT).values())
REQUIRED_FRONTMATTER_KEYS = (
    "id",
    "title",
    "title_en",
    "summary",
    "summary_en",
    "board",
    "category",
    "signals",
    "keywords",
    "difficulty",
    "tags",
    "language",
    "last_updated",
)
# Optional external MCP servers documented in KB alongside ReverseLabToolsMCP
OPTIONAL_EXTERNAL_MCP_TOOLS = frozenset({"jshook", "playwright"})

FLOW_RE = re.compile(r"^#{2,3}\s+.*(?:攻击链|攻击网|分析链|调用链|工作流|流程|管线|attack chain|workflow)", re.I | re.M)
EVIDENCE_RE = re.compile(r"^#{2,3}\s+.*(?:证据|验证|确认标准|判定标准|evidence)", re.I | re.M)
MCP_RE = re.compile(r"^#{2,3}\s+.*MCP\s*工具映射", re.I | re.M)
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")
IDENT_RE = re.compile(r"\b([a-z][a-z0-9_]+)\b")
STYLE_PHRASES = (
    "脱敏",
    "修复验证",
    "修复建议",
    "低风险验证",
    "低风险探测",
    "保守探测",
    "安全约束",
    "是否安全",
    "授权测试",
    "仅限授权",
    "只读探针",
    "只读枚举",
    "原始样本只读保留",
    "从干净基线最小化复现",
    "从全新 session/重置状态最小化重放",
    "从全新浏览器 profile/session 最小化重放",
    "审计脚本",
    "审计清单",
    "白盒审计",
    "全面审计",
    "完整审计",
)


def _load_registered_mcp_tools() -> frozenset[str]:
    try:
        from reverselab_mcp.effects import registered_tool_defs

        tools_dir = MCP_PKG_ROOT / "reverselab_mcp" / "tools"
        return frozenset(tool for tool, _mod, _fn, _node in registered_tool_defs(tools_dir))
    except Exception:
        return frozenset()


def technique_files() -> list[Path]:
    files: list[Path] = []
    for root in ROOTS:
        if root.exists():
            files.extend(
                p for p in root.rglob("*.md")
                if p.name.lower() != "readme.md" and p.name != "attack-network.md"
            )
    return sorted(files)


def attack_network_files() -> list[Path]:
    return sorted(
        root / "attack-network.md"
        for root in ROOTS
        if (root / "attack-network.md").is_file()
    )


def local_link_errors(path: Path, text: str) -> list[str]:
    errors: list[str] = []
    prose = re.sub(r"```.*?```", "", text, flags=re.S)
    prose = re.sub(r"`[^`\n]+`", "", prose)
    for raw in LINK_RE.findall(prose):
        target = raw.strip().split(maxsplit=1)[0].strip("<>")
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "data:")):
            continue
        target = target.split("#", 1)[0]
        if any(marker in target for marker in ("<", ">", "{", "}")):
            continue
        resolved = (path.parent / target).resolve()
        if not resolved.exists():
            errors.append(f"broken-link:{target}")
    return errors


def _strip_frontmatter(text: str) -> str:
    """剥离 YAML frontmatter，返回正文。"""
    t = text.lstrip()
    if t.startswith("---"):
        end = t.find("---", 3)
        if end != -1:
            return t[end + 3:].lstrip()
    return text


def _has_frontmatter(text: str) -> bool:
    """检查是否有 YAML frontmatter。"""
    return text.lstrip().startswith("---")


def _parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    t = text.lstrip()
    if not t.startswith("---"):
        return None, []
    end = t.find("---", 3)
    if end == -1:
        return None, ["malformed-frontmatter"]
    fm_raw = t[3:end]
    if yaml is not None:
        try:
            parsed = yaml.safe_load(fm_raw)
        except Exception:
            return None, ["malformed-frontmatter"]
        if not isinstance(parsed, dict):
            return None, ["malformed-frontmatter"]
        missing = [f"fm-missing:{k}" for k in REQUIRED_FRONTMATTER_KEYS if k not in parsed]
        return parsed, missing
    missing = [f"fm-missing:{k}" for k in REQUIRED_FRONTMATTER_KEYS if f"{k}:" not in fm_raw]
    return None, missing


def _check_frontmatter(text: str) -> list[str]:
    """检查 frontmatter 完整性（必填字段是否存在）。"""
    _parsed, errors = _parse_frontmatter(text)
    return errors


def audit(
    path: Path,
    *,
    known_ids: frozenset[str] | None = None,
    registered_mcp: frozenset[str] | None = None,
) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    failures: list[str] = []

    fm: dict[str, Any] | None = None
    if _has_frontmatter(text):
        fm, fm_errors = _parse_frontmatter(text)
        failures.extend(fm_errors)

    body = _strip_frontmatter(text)
    if not body.startswith("# "):
        failures.append("missing-h1")
    if len(body.strip()) < 800:
        failures.append("too-short")
    if "```" not in body:
        failures.append("missing-runnable-example")
    if not FLOW_RE.search(body):
        failures.append("missing-workflow")
    if not EVIDENCE_RE.search(body):
        failures.append("missing-evidence")
    mcp_match = MCP_RE.search(body)
    if not mcp_match:
        failures.append("missing-mcp-map")
    for phrase in STYLE_PHRASES:
        if phrase in body:
            failures.append(f"style-phrase:{phrase}")
    failures.extend(local_link_errors(path, body))

    if fm is not None:
        if known_ids is not None:
            for rel_id in fm.get("related_articles") or []:
                if isinstance(rel_id, str) and rel_id not in known_ids:
                    failures.append(f"broken-related-id:{rel_id}")
        if registered_mcp:
            fm_tools = [str(t) for t in (fm.get("mcp_tools") or []) if isinstance(t, str)]
            for tool in fm_tools:
                if tool not in registered_mcp and tool not in OPTIONAL_EXTERNAL_MCP_TOOLS:
                    failures.append(f"unknown-mcp-tool:{tool}")
            if mcp_match:
                tail = body[mcp_match.start():]
                body_tools = {
                    tok
                    for span in BACKTICK_SPAN_RE.findall(tail)
                    for tok in IDENT_RE.findall(span)
                    if tok in registered_mcp
                }
                for missing_tool in sorted(body_tools - set(fm_tools)):
                    failures.append(f"mcp-fm-drift:{missing_tool}")

    return failures


def _collect_all_ids(files: list[Path]) -> frozenset[str]:
    ids: set[str] = set()
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        fm, _ = _parse_frontmatter(text)
        if fm and isinstance(fm.get("id"), str) and fm["id"].strip():
            ids.add(fm["id"].strip())
    return frozenset(ids)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", dest="json_path", help="write the full audit report")
    args = parser.parse_args()

    files = technique_files()
    known_ids = _collect_all_ids(files) if yaml is not None else None
    registered_mcp = _load_registered_mcp_tools()

    results = {
        path.relative_to(ROOT).as_posix(): audit(
            path, known_ids=known_ids, registered_mcp=registered_mcp
        )
        for path in files
    }
    for an_path in attack_network_files():
        an_errors = local_link_errors(an_path, an_path.read_text(encoding="utf-8", errors="replace"))
        if an_errors:
            results[an_path.relative_to(ROOT).as_posix()] = an_errors

    failures = {path: items for path, items in results.items() if items}
    counts = Counter(item.split(":", 1)[0] for items in failures.values() for item in items)
    report = {
        "documents": len(files),
        "passed": len(files) - sum(1 for k in failures if not k.endswith("attack-network.md")),
        "failed": len(failures),
        "failure_counts": dict(sorted(counts.items())),
        "failures": failures,
    }
    print(json.dumps({k: report[k] for k in ("documents", "passed", "failed", "failure_counts")},
                     ensure_ascii=False, indent=2))
    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
