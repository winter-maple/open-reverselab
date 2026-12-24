#!/usr/bin/env python3
"""Audit ReverseLab technique documents for structure, frontmatter integrity, MCP mappings, and broken local links."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MCP_PKG_ROOT = ROOT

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
NEXT_HEADING_RE = re.compile(r"^#{2,3}\s+", re.M)
FRONTMATTER_RE = re.compile(
    r"\A\ufeff?[ \t]*\n*---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)",
    re.S,
)
FRONTMATTER_START_RE = re.compile(r"\A\ufeff?[ \t]*\n*---[ \t]*(?:\r?\n|\Z)")
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")
IDENT_RE = re.compile(r"\b([a-z][a-z0-9_]+)\b")
SINGLE_SNAKE_IDENT_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")
MCP_COL_HEADER_RE = re.compile(r"(?:MCP|工具)", re.I)
NON_MCP_TOOL_SPAN_RE = re.compile(r"(?:[/\\.]|\s|--|\.(?:py|ps1|sh|js|mjs|json|exe)\b)")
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
    from reverselab_mcp.effects import registered_tool_defs

    tools_dir = MCP_PKG_ROOT / "reverselab_mcp" / "tools"
    if not tools_dir.is_dir():
        raise FileNotFoundError(f"MCP tools directory not found: {tools_dir}")
    tools = frozenset(tool for tool, _mod, _fn, _node in registered_tool_defs(tools_dir))
    if not tools:
        raise RuntimeError(f"no registered MCP tools discovered under {tools_dir}")
    return tools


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
        parts = raw.strip().split(maxsplit=1)
        if not parts:
            continue
        target = parts[0].strip("<>")
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "data:")):
            continue
        target = target.split("#", 1)[0].split("?", 1)[0]
        if not target or any(marker in target for marker in ("<", ">", "{", "}")):
            continue
        try:
            resolved = (path.parent / target).resolve()
        except (OSError, ValueError):
            errors.append(f"broken-link:{target}")
            continue
        if not resolved.exists():
            errors.append(f"broken-link:{target}")
    return errors


def _strip_frontmatter(text: str) -> str:
    """剥离行首锚定 YAML frontmatter，返回正文。"""
    match = FRONTMATTER_RE.match(text)
    if match:
        return text[match.end():].lstrip()
    return text


def _has_frontmatter(text: str) -> bool:
    """检查文档是否以行首 `---` 开头。"""
    return bool(FRONTMATTER_START_RE.match(text))


def _parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    if not _has_frontmatter(text):
        return None, []
    match = FRONTMATTER_RE.match(text)
    if not match:
        return None, ["malformed-frontmatter"]
    fm_raw = match.group(1)
    if yaml is not None:
        try:
            parsed = yaml.safe_load(fm_raw)
        except Exception:
            return None, ["malformed-frontmatter"]
        if not isinstance(parsed, dict):
            return None, ["malformed-frontmatter"]
        missing = [f"fm-missing:{k}" for k in REQUIRED_FRONTMATTER_KEYS if k not in parsed]
        return parsed, missing
    missing = [f"fm-missing:{k}" for k in REQUIRED_FRONTMATTER_KEYS if not re.search(rf"^{re.escape(k)}:", fm_raw, re.M)]
    return None, [*missing, "pyyaml-unavailable"]


def _extract_mcp_section(body: str, mcp_match: re.Match[str]) -> str:
    """截取 `## MCP 工具映射` 到下一个同级标题（或文末）之间的内容。"""
    after = body[mcp_match.end():]
    nxt = NEXT_HEADING_RE.search(after)
    end = mcp_match.end() + (nxt.start() if nxt else len(after))
    return body[mcp_match.start():end]


def _extract_unknown_table_mcp_tools(
    section: str,
    *,
    registered_mcp: frozenset[str],
) -> list[str]:
    """检测 MCP 工具映射表“工具”列中拼错或未注册的 snake_case 工具名。"""
    unknown: set[str] = set()
    tool_col_idx: int | None = None
    in_table = False

    for raw_line in section.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            tool_col_idx = None
            in_table = False
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(c) <= set("-: ") for c in cells):
            continue
        if not in_table:
            in_table = True
            tool_col_idx = None
            for idx, header in enumerate(cells):
                if "MCP" in header.upper():
                    tool_col_idx = idx
                    break
            if tool_col_idx is None:
                for idx, header in enumerate(cells):
                    if MCP_COL_HEADER_RE.search(header):
                        tool_col_idx = idx
                        break
            continue
        if tool_col_idx is None or tool_col_idx >= len(cells):
            continue
        cell = cells[tool_col_idx]
        for span in BACKTICK_SPAN_RE.findall(cell):
            token = span.strip()
            if not token or NON_MCP_TOOL_SPAN_RE.search(token):
                continue
            if SINGLE_SNAKE_IDENT_RE.match(token):
                if token not in registered_mcp and token not in OPTIONAL_EXTERNAL_MCP_TOOLS:
                    unknown.add(token)
    return sorted(unknown)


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
            raw_related = fm.get("related_articles")
            if raw_related is not None and not isinstance(raw_related, list):
                failures.append("fm-invalid-type:related_articles")
            else:
                for rel_id in raw_related or []:
                    if isinstance(rel_id, str) and rel_id not in known_ids:
                        failures.append(f"broken-related-id:{rel_id}")
        if registered_mcp:
            known_mcp = registered_mcp | OPTIONAL_EXTERNAL_MCP_TOOLS
            raw_mcp_tools = fm.get("mcp_tools")
            if raw_mcp_tools is not None and not isinstance(raw_mcp_tools, list):
                failures.append("fm-invalid-type:mcp_tools")
                fm_tools: list[str] = []
            else:
                fm_tools = [str(t) for t in (raw_mcp_tools or []) if isinstance(t, str)]
            fm_tool_set = set(fm_tools)
            for tool in fm_tools:
                if tool not in known_mcp:
                    failures.append(f"unknown-mcp-tool:{tool}")
            if mcp_match:
                section = _extract_mcp_section(body, mcp_match)
                body_tools = {
                    tok
                    for span in BACKTICK_SPAN_RE.findall(section)
                    for tok in IDENT_RE.findall(span)
                    if tok in known_mcp
                }
                for missing_in_fm in sorted(body_tools - fm_tool_set):
                    failures.append(f"mcp-fm-drift:{missing_in_fm}")
                for missing_in_body in sorted(fm_tool_set - body_tools):
                    failures.append(f"mcp-body-drift:{missing_in_body}")
                for unknown_table_tool in _extract_unknown_table_mcp_tools(
                    section, registered_mcp=registered_mcp
                ):
                    failures.append(f"unknown-body-mcp-tool:{unknown_table_tool}")

    return failures


def _collect_all_ids(files: list[Path]) -> frozenset[str]:
    ids: set[str] = set()
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        fm, _ = _parse_frontmatter(text)
        if fm and isinstance(fm.get("id"), str) and fm["id"].strip():
            ids.add(fm["id"].strip())
    return frozenset(ids)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", dest="json_path", help="write the full audit report")
    parser.add_argument(
        "--allow-missing-mcp",
        action="store_true",
        help="explicitly allow skipping MCP drift audits if reverselab_mcp cannot be imported",
    )
    args = parser.parse_args(argv)

    if yaml is None:
        print(
            "WARNING: PyYAML is not installed; frontmatter semantic checks cannot be skipped cleanly "
            "(each article with frontmatter will report `pyyaml-unavailable`).",
            file=sys.stderr,
        )

    files = technique_files()
    known_ids = _collect_all_ids(files) if yaml is not None else None
    mcp_load_error: str | None = None
    try:
        registered_mcp = _load_registered_mcp_tools()
    except Exception as exc:
        if args.allow_missing_mcp:
            print(
                f"WARNING: skipping MCP drift checks (--allow-missing-mcp): {exc}",
                file=sys.stderr,
            )
            registered_mcp = frozenset()
        else:
            mcp_load_error = f"mcp-registry-unavailable:{type(exc).__name__}: {exc}"
            print(
                f"ERROR: failed to load registered MCP tools ({exc}); "
                "pass --allow-missing-mcp to explicitly bypass MCP drift checks.",
                file=sys.stderr,
            )
            registered_mcp = frozenset()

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
    if mcp_load_error is not None:
        results["<mcp-registry>"] = [mcp_load_error]

    failures = {path: items for path, items in results.items() if items}
    counts = Counter(item.split(":", 1)[0] for items in failures.values() for item in items)
    report = {
        "documents": len(files),
        "passed": len(files)
        - sum(
            1
            for k in failures
            if not k.endswith("attack-network.md") and k != "<mcp-registry>"
        ),
        "failed": len(failures),
        "failure_counts": dict(sorted(counts.items())),
        "failures": failures,
    }
    print(json.dumps({k: report[k] for k in ("documents", "passed", "failed", "failure_counts")},
                     ensure_ascii=False, indent=2))
    if args.json_path:
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(f".{out.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, out)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
