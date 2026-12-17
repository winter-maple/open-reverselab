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
TOOLS_DIR = MCP_ROOT / "reverselab_mcp" / "tools"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.effects import EFFECTS, registered_tool_defs  # noqa: E402

TOOL_DEFS = registered_tool_defs(TOOLS_DIR)

AUDIT_REQUIRED_EFFECTS = ("writes_filesystem", "destroys_device_state", "may_discard_data")

# Strictly non-growing legacy allowlist for tools declaring writes_filesystem /
# destroys_device_state / may_discard_data that do not yet pass @_tool(audit=True).
# Any newly added write/destructive tool without audit=True fails CI immediately;
# whenever an allowlisted tool gains audit=True or is removed, tighten this list.
EXPLICIT_UNAUDITED_ALLOWLIST: frozenset[str] = frozenset(
    {
        # Tools writing domain-specific audit records directly via append_audit()
        "copy_sample",
        "copy_sample_to_patches",
        "delete_generated_artifact",
        "delete_sample",
        "import_sample",
        "move_sample",
        "patch_bytes",
        "patch_pattern",
        "patch_pe_bytes",
        "quarantine_sample",
        "rename_sample",
        "rizin_assemble_patch",
        "rizin_write_bytes",
        "workspace_copy_artifact",
        "workspace_delete_artifact",
        "workspace_move_artifact",
        "workspace_write_text",
        # Tracked legacy unaudited tools (must never grow)
        "android_app_baseline",
        "android_capture_screenshot",
        "android_clear_logcat",
        "android_crypto_unpack_recipe",
        "android_force_stop",
        "android_frida_ensure_server",
        "android_frida_run_script",
        "android_http_observation_recipe",
        "android_install_apk",
        "android_logcat_dump",
        "android_package_fs_recipe",
        "android_package_info",
        "android_pull_artifact_recipe",
        "android_pull_file",
        "android_pull_package_apk",
        "android_push_file",
        "android_runtime_file_watch_recipe",
        "android_uninstall_package",
        "mcp_update_audit",
        "procmon_export_csv",
        "procmon_start_capture",
        "python_re_tool_install",
    }
)


def _tool_audit_flags(node: ast.FunctionDef) -> list[object]:
    flags: list[object] = []
    for dec in node.decorator_list:
        if not (isinstance(dec, ast.Call) and getattr(dec.func, "id", "") == "_tool"):
            continue
        for kw in dec.keywords:
            if kw.arg == "audit":
                flags.append(kw.value.value if isinstance(kw.value, ast.Constant) else None)
    return flags


def _has_audit_true(node: ast.FunctionDef) -> bool:
    return any(flag is True for flag in _tool_audit_flags(node))


def _load_registry():
    """registry import mcp.server.fastmcp，该依赖只装在项目 uv 环境里。
    只有需要真正 import 的用例才走这里；AST 类用例不依赖它。"""
    pytest.importorskip("mcp.server.fastmcp", reason="mcp SDK not installed in this interpreter")
    from reverselab_mcp import registry

    return registry


def _is_tool_decorator(node: ast.expr) -> bool:
    """识别工具注册装饰器。

    2026-10-13: 从 `@mcp.tool()` 改成 `@_tool()` —— 注解改由
    `reverselab_mcp.effects` 按函数名派生。两个写法都认，避免扫描逻辑
    与注册写法绑死（tests/test_mcp_tool_effects.py 另有一条键集合相等的
    主闸门）。2026-10-24 并源后注册发生在 tools 模块上。
    """
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "tool":
        return True
    return isinstance(func, ast.Name) and func.id == "_tool"


def _tool_functions() -> list[ast.FunctionDef]:
    return [node for _tool_name, _module, _func, node in TOOL_DEFS]


def test_every_registered_tool_goes_through_safe_call():
    """clip_response lives in the _safe_call wrapper that registry._tool applies;
    a tool registered any other way is an unbounded write to the MCP stdio pipe.

    行为级验证：一个经 @_tool 注册的抛异常实现，必须以错误信封返回而不是
    把异常抛给协议层；同时装饰器返回原函数，模块内互调仍是裸实现。
    """
    registry = _load_registry()

    @registry._tool(name="_probe_safe_call_regression")
    def _probe_safe_call() -> dict:
        raise RuntimeError("boom-probe")

    # 装饰器返回原函数 —— 模块级名字不经过错误投影
    with pytest.raises(RuntimeError):
        _probe_safe_call()

    # build_mcp() 落账时给 FastMCP 的就是这个 _safe_wrapper 产物
    reg = next(r for r in registry._REGISTRATIONS if r.tool_name == "_probe_safe_call_regression")
    result = registry._safe_wrapper(reg)()
    assert isinstance(result, dict) and result.get("error"), (
        "注册路径绕过了 _safe_call：异常没有被投影成错误信封"
    )

    server = registry.build_mcp()
    tool_obj = server._tool_manager.get_tool("_probe_safe_call_regression")
    assert tool_obj is not None, "注册路径坏了：@_tool 记录的项没有被 build_mcp 落账"


def test_tool_count_matches_readme_claim():
    count = len(_tool_functions())
    readme = (MCP_ROOT / "README.md").read_text(encoding="utf-8")

    assert count > 0
    assert str(count) in readme, f"README does not mention the actual tool count ({count})"


def test_audit_flag_extractor_rejects_audit_false():
    """@_tool(audit=False) 绝不能因 audit_flags 非空而误判为已开启审计。"""
    tree = ast.parse(
        "@_tool(audit=True)\ndef ok(): pass\n"
        "@_tool(audit=False)\ndef explicitly_false(): pass\n"
        "@_tool(audit=1)\ndef non_bool(): pass\n"
        "@_tool()\ndef omitted(): pass\n"
    )
    funcs = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert _has_audit_true(funcs["ok"]) is True
    assert _has_audit_true(funcs["explicitly_false"]) is False
    assert _has_audit_true(funcs["non_bool"]) is False
    assert _has_audit_true(funcs["omitted"]) is False


def test_file_producing_tools_request_audit():
    """Every tool declaring writes_filesystem / destroys_device_state / may_discard_data
    in EFFECTS must pass @_tool(audit=True), unless explicitly grandfathered in the
    strictly non-growing EXPLICIT_UNAUDITED_ALLOWLIST."""
    by_name = {tool_name: node for tool_name, _mod, _fn, node in TOOL_DEFS}
    required_tools = {
        name
        for name, eff in EFFECTS.items()
        if any(eff.get(flag) for flag in AUDIT_REQUIRED_EFFECTS)
    }

    # New IDA-first static backends must be dynamically covered and strictly audited.
    for static_tool in ("ida_headless_analyze", "static_headless_analyze", "ghidra_headless_analyze"):
        assert static_tool in required_tools
        assert static_tool not in EXPLICIT_UNAUDITED_ALLOWLIST

    missing_from_ast = sorted(required_tools - set(by_name))
    assert not missing_from_ast, f"EFFECTS mutating tools missing from AST: {missing_from_ast}"

    audited = {name for name in required_tools if _has_audit_true(by_name[name])}
    unaudited = required_tools - audited

    unexpected_unaudited = sorted(unaudited - EXPLICIT_UNAUDITED_ALLOWLIST)
    assert not unexpected_unaudited, (
        f"mutating/file-writing tools without @_tool(audit=True): {unexpected_unaudited}"
    )

    stale_allowlist = sorted(EXPLICIT_UNAUDITED_ALLOWLIST - unaudited)
    assert not stale_allowlist, (
        "EXPLICIT_UNAUDITED_ALLOWLIST has stale/now-audited entries; tighten it: "
        f"{stale_allowlist}"
    )


def test_audit_helper_records_artifacts_and_never_raises(tmp_path, monkeypatch):
    registry = _load_registry()
    from reverselab_mcp import audit

    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_LOG", log)

    def sample_tool(sample_path: str) -> dict:
        return {"output_path": "exports/x.json", "count": 3}

    registry._audit_tool_call(sample_tool, ("a.exe",), {}, {"output_path": "exports/x.json"}, "ok")

    record = json.loads(log.read_text(encoding="utf-8").strip())
    assert record["action"] == "sample_tool"
    assert record["status"] == "ok"
    assert record["artifacts"]["output_path"] == "exports/x.json"


def test_audit_helper_swallows_failures(monkeypatch):
    """An audit write failure must not turn a successful analysis into an error."""
    registry = _load_registry()

    def boom(_record):
        raise OSError("disk full")

    monkeypatch.setattr(registry, "append_audit", boom)

    def sample_tool() -> dict:
        return {}

    # 不应抛出
    registry._audit_tool_call(sample_tool, (), {}, {}, "ok")


def test_safe_call_audits_errors_too(tmp_path, monkeypatch):
    registry = _load_registry()
    from reverselab_mcp import audit

    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_LOG", log)

    def failing_tool() -> dict:
        raise RuntimeError("nope")

    response = registry._safe_call(failing_tool, audit=True)

    assert "error" in response
    record = json.loads(log.read_text(encoding="utf-8").strip())
    assert record["status"] == "error"
    assert "nope" in record["error"]
