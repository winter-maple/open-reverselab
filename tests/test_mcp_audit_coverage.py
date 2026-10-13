"""The response-size ceiling and the audit trail must have no exceptions.

2026-10-12 review: `project_skills_status` bypassed `_safe_call` (and therefore
`clip_response`), and file-producing tools wrote no audit records — only
destructive ones did.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
ENTRY = MCP_ROOT / "reverse_lab_tools_mcp.py"
sys.path.insert(0, str(MCP_ROOT))


def _load_entry():
    """入口脚本 import mcp.server.fastmcp，该依赖只装在项目 uv 环境里。
    只有需要真正 import 的用例才走这里；AST 类用例不依赖它。"""
    pytest.importorskip("mcp.server.fastmcp", reason="mcp SDK not installed in this interpreter")
    import reverse_lab_tools_mcp as entry

    return entry


def _entry_source() -> str:
    return ENTRY.read_text(encoding="utf-8")


def _is_tool_decorator(node: ast.expr) -> bool:
    """识别工具注册装饰器。

    2026-10-13: 从 `@mcp.tool()` 改成 `@_tool()` —— 注解改由
    `reverselab_mcp.effects` 按函数名派生。两个写法都认，避免扫描逻辑
    与注册写法绑死（tests/test_mcp_tool_effects.py 另有一条键集合相等的
    主闸门）。
    """
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "tool":
        return True
    return isinstance(func, ast.Name) and func.id == "_tool"


def _tool_functions() -> list[ast.FunctionDef]:
    tree = ast.parse(_entry_source())
    found = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        if any(_is_tool_decorator(d) for d in node.decorator_list):
            found.append(node)
    return found


def test_every_registered_tool_goes_through_safe_call():
    """clip_response lives in _safe_call; a tool that returns directly is an
    unbounded write to the MCP stdio pipe."""
    offenders = []
    for func in _tool_functions():
        body = ast.dump(ast.Module(body=func.body, type_ignores=[]))
        if "_safe_call" not in body:
            offenders.append(func.name)

    assert not offenders, f"tools bypassing _safe_call: {offenders}"


def test_tool_count_matches_readme_claim():
    count = len(_tool_functions())
    readme = (MCP_ROOT / "README.md").read_text(encoding="utf-8")

    assert count > 0
    assert str(count) in readme, f"README does not mention the actual tool count ({count})"


def test_file_producing_tools_request_audit():
    """Tools that write artifacts must pass audit=True so the trail covers
    'what was generated', not just 'what was destroyed'."""
    expected = {
        "triage_pe",
        "ghidra_headless_analyze",
        "extract_iocs_from_summary",
        "make_yara_stub",
        "make_sigma_stub",
        "triage_to_notes",
        "carve_payloads_from_dump",
        "extract_frida_buffers",
        "sample_full_workup",
        "sample_autopilot_round",
        "make_x64dbg_breakpoint_script",
        "make_procmon_filters",
        "make_pe_crypto_unpack_plan",
        "make_crypto_replay_scaffold",
        "solve_crypto_from_evidence",
        "postprocess_frida_crypto_result",
        "parse_android_crypto_unpack_result",
        "generate_patch_report",
        "refine_ioc_sources",
        "ctf_new_challenge",
        "ctf_save_request",
    }
    by_name = {f.name: f for f in _tool_functions()}

    missing = []
    for name in sorted(expected):
        func = by_name.get(name)
        if func is None:
            missing.append(f"{name} (tool not found)")
            continue
        dumped = ast.dump(ast.Module(body=func.body, type_ignores=[]))
        if "audit=True" not in dumped and "'audit'" not in dumped:
            missing.append(name)

    assert not missing, f"file-producing tools without audit=True: {missing}"


def test_audit_helper_records_artifacts_and_never_raises(tmp_path, monkeypatch):
    sys.path.insert(0, str(MCP_ROOT))
    entry = _load_entry()
    from reverselab_mcp import audit

    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_LOG", log)

    def sample_tool(sample_path: str) -> dict:
        return {"output_path": "exports/x.json", "count": 3}

    entry._audit_tool_call(sample_tool, ("a.exe",), {}, {"output_path": "exports/x.json"}, "ok")

    record = json.loads(log.read_text(encoding="utf-8").strip())
    assert record["action"] == "sample_tool"
    assert record["status"] == "ok"
    assert record["artifacts"]["output_path"] == "exports/x.json"


def test_audit_helper_swallows_failures(monkeypatch):
    """An audit write failure must not turn a successful analysis into an error."""
    sys.path.insert(0, str(MCP_ROOT))
    entry = _load_entry()

    def boom(_record):
        raise OSError("disk full")

    monkeypatch.setattr(entry, "append_audit", boom)

    def sample_tool() -> dict:
        return {}

    # 不应抛出
    entry._audit_tool_call(sample_tool, (), {}, {}, "ok")


def test_safe_call_audits_errors_too(tmp_path, monkeypatch):
    sys.path.insert(0, str(MCP_ROOT))
    entry = _load_entry()
    from reverselab_mcp import audit

    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_LOG", log)

    def failing_tool() -> dict:
        raise RuntimeError("nope")

    response = entry._safe_call(failing_tool, audit=True)

    assert "error" in response
    record = json.loads(log.read_text(encoding="utf-8").strip())
    assert record["status"] == "error"
    assert "nope" in record["error"]
