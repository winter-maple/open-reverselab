"""工具间的产物接线必须真实存在。

`reverselab_mcp/artifact_edges.py` 声明「A 产出的某个键可以喂给 B 的某个参数」。
接线图是给 agent 看的 —— 它决定 agent 会不会把两个工具串起来，以及串的时候
填哪个字段名。

所以每条边都要经得起三重校验：

  1. `from_tool` / `to_tool` 真的注册了
  2. `from_tool` 的返回类型（或实现）里真的有 `from_key`
  3. `to_tool` 的参数列表里真的有 `to_param`

第 2、3 条是关键 —— 手写接线图最容易出的错就是字段名记混
（`json_path` 写成 `ioc_json_path`，`result_json_path` 写成 `result_path`）。
"""

from __future__ import annotations

import ast

import pytest
from functools import lru_cache
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "reverselab_mcp" / "tools"
PKG = ROOT / "reverselab_mcp"

from reverselab_mcp.effects import registered_tool_defs  # noqa: E402
from reverselab_mcp.artifact_edges import (  # noqa: E402
    ARTIFACT_EDGES,
    SUMMARY_ACCEPTED_FORMATS,
    SUMMARY_CONSUMERS,
    describe_edges,
    edges_from,
    edges_to,
)


def _tool_params() -> dict[str, set[str]]:
    """工具名 -> 参数名集合（tools 包上的 @_tool() 实现函数）。"""
    out = {}
    for tool, _module, _func, node in registered_tool_defs(TOOLS_DIR):
        args = node.args
        names = {a.arg for a in (*args.args, *args.kwonlyargs, *args.posonlyargs)}
        out[tool] = names
    return out


@lru_cache(maxsize=1)
def _function_index() -> dict[str, tuple[str, ast.AST]]:
    """全包函数索引：函数名 -> (模块源码, AST 节点)。"""
    index: dict[str, tuple[str, ast.AST]] = {}
    for path in (PKG).rglob("*.py"):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                index.setdefault(node.name, (source, node))
    return index


def _producer_keys(tool: str, depth: int = 3) -> set[str]:
    """**该工具自己**（含其调用链）产出的字符串字典键。

    2026-10-13 外部审查指出旧实现把全仓库的键汇成一个集合做成员检查 ——
    只要任意工具返回过 `note_path`，`triage_to_notes` 声明它就会通过，
    哪怕它实际返回的是 `output_path`。现在按 producer 的调用图逐工具展开。
    """
    index = _function_index()
    keys: set[str] = set()
    visited: set[str] = set()
    frontier = {tool}
    for _ in range(depth + 1):
        next_frontier: set[str] = set()
        for name in frontier:
            entry = index.get(name)
            if entry is None:
                continue
            visited.add(name)
            source, node = entry
            segment = ast.get_source_segment(source, node) or ""
            try:
                parsed = ast.parse(segment)
            except SyntaxError:
                continue
            for sub in ast.walk(parsed):
                if isinstance(sub, ast.Dict):
                    for k in sub.keys:
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            keys.add(k.value)
                elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Store):
                    sl = sub.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                        keys.add(sl.value)
                elif isinstance(sub, ast.Call):
                    callee = getattr(sub.func, "id", "") or getattr(sub.func, "attr", "")
                    if callee and callee in index and callee not in visited:
                        next_frontier.add(callee)
        frontier = next_frontier
        if not frontier:
            break
    return keys


def _declared_output_keys(tool: str) -> set[str]:
    """工具声明的输出 schema 里的键（schemas.py），没有则返回空集。"""
    import importlib

    import reverselab_mcp.schemas as schemas

    importlib.reload(schemas)
    for registered, _module, _func, node in registered_tool_defs(TOOLS_DIR):
        if registered != tool:
            continue
        ret = node.returns
        if isinstance(ret, ast.Name) and hasattr(schemas, ret.id):
            return set(getattr(schemas, ret.id).__annotations__)
    return set()


def test_every_edge_endpoint_is_registered():
    tools = _tool_params()
    for edge in ARTIFACT_EDGES:
        assert edge.from_tool in tools, (
            f"接线图引用了不存在的 producer: {edge.from_tool}"
        )
        assert edge.to_tool in tools, (
            f"接线图引用了不存在的 consumer: {edge.to_tool}"
        )


def test_every_consumer_param_exists():
    """`to_param` 必须是 consumer 真实存在的参数名。

    这条抓的是「字段名记混」——接线图写 `ioc_json_path` 但工具其实叫
    `ioc_path`，agent 照着填就会失败。
    """
    tools = _tool_params()
    bad = []
    for edge in ARTIFACT_EDGES:
        params = tools.get(edge.to_tool, set())
        if edge.to_param not in params:
            bad.append(
                f"{edge.to_tool}.{edge.to_param} 不存在；"
                f"实际参数: {sorted(params)}"
            )
    assert not bad, "接线图里的 consumer 参数名与实际不符:\n  " + "\n  ".join(bad)


def test_every_producer_key_is_actually_produced():
    """`from_key` 必须由**那个 producer 自己**产出。

    先看该工具的 output schema（若有），再扫它自己的调用图。
    不与其他工具做联合 —— 全局联合会让「A 声明了只有 B 才产出的键」静默通过。
    """
    bad = []
    for edge in ARTIFACT_EDGES:
        schema_keys = _declared_output_keys(edge.from_tool)
        if edge.from_key in schema_keys:
            continue
        if edge.from_key in _producer_keys(edge.from_tool):
            continue
        bad.append(f"{edge.from_tool} 不产出 {edge.from_key}")
    assert not bad, "接线图里的 producer 键找不到来源:\n  " + "\n  ".join(bad)


def test_no_duplicate_edges():
    seen = set()
    for edge in ARTIFACT_EDGES:
        key = (edge.from_tool, edge.from_key, edge.to_tool, edge.to_param)
        assert key not in seen, f"重复的接线: {key}"
        seen.add(key)


def test_edges_have_no_self_loops():
    for edge in ARTIFACT_EDGES:
        assert edge.from_tool != edge.to_tool, (
            f"{edge.from_tool} 接到了自己；自引用不是接线"
        )


def test_edge_notes_are_substantive_when_present():
    for edge in ARTIFACT_EDGES:
        if edge.note:
            assert len(edge.note) >= 6, f"接线说明太短: {edge.note!r}"


def test_lookup_helpers_agree_with_table():
    for edge in ARTIFACT_EDGES:
        assert edge in edges_from(edge.from_tool)
        assert edge in edges_to(edge.to_tool)


def test_describe_edges_is_empty_for_isolated_tools():
    """没有接线的工具返回空串，不是 None 或占位文本。"""
    isolated = [
        t
        for t in _tool_params()
        if not edges_from(t) and not edges_to(t)
    ]
    assert isolated, "所有工具都有接线？不太可能，检查接线图是否过度声明"
    assert describe_edges(isolated[0]) == ""


def test_chain_covers_the_documented_workflows():
    """README 里写的那几条链路必须在接线图里有对应边。"""
    required = [
        ("ghidra_headless_analyze", "summary_path", "extract_iocs_from_summary", "summary_path"),
        ("extract_iocs_from_summary", "json_path", "refine_ioc_sources", "ioc_json_path"),
        ("extract_iocs_from_summary", "json_path", "make_yara_stub", "ioc_json_path"),
        ("ctf_save_request", "path", "run_sqlmap_request", "request_path"),
    ]
    actual = {
        (e.from_tool, e.from_key, e.to_tool, e.to_param) for e in ARTIFACT_EDGES
    }
    missing = [r for r in required if r not in actual]
    assert not missing, f"文档化的链路缺接线: {missing}"


def test_edge_count_is_reasonable():
    """接线图不能退化成空集或爆炸。"""
    assert len(ARTIFACT_EDGES) >= 15, f"只声明了 {len(ARTIFACT_EDGES)} 条边"
    assert len(ARTIFACT_EDGES) <= 120, f"声明了 {len(ARTIFACT_EDGES)} 条边，可能过度声明"


# ── 产物格式契约 ─────────────────────────────────────────────────────
# 接线图声明「键存在且参数接受它」，但声明不了「格式匹配」。format /
# accepted_formats 补上这一层：producer 声明的格式必须在 consumer 接受集里。


def test_declared_format_is_accepted_by_consumer():
    """producer 声明的 format 必须落在 consumer 的 accepted_formats 里。"""
    bad = []
    for edge in ARTIFACT_EDGES:
        if not edge.format:
            continue
        if not edge.accepted_formats:
            bad.append(f"{edge.from_tool}->{edge.to_tool}: 声明了 format 但 consumer 没写 accepted_formats")
            continue
        if edge.format not in edge.accepted_formats:
            bad.append(
                f"{edge.from_tool}->{edge.to_tool}: 产出 {edge.format}，"
                f"consumer 只接受 {sorted(edge.accepted_formats)}"
            )
    assert not bad, "格式契约不自洽:\n  " + "\n  ".join(bad)


def test_format_edges_point_at_the_same_artifact():
    """同一条边上的 format 必须描述的是同一个产物。

    Ghidra summary 的 8 条边都声明同一个格式 —— 它们读的是同一份文件。
    如果有人在其中一条上写了别的格式，说明他要么搞错了边，要么引入了
    新的产物类型，两种都该被拦下来。
    """
    by_from_key: dict[tuple[str, str], set[str]] = {}
    for edge in ARTIFACT_EDGES:
        if not edge.format:
            continue
        by_from_key.setdefault((edge.from_tool, edge.from_key), set()).add(edge.format)
    inconsistent = {
        key: sorted(fmts) for key, fmts in by_from_key.items() if len(fmts) > 1
    }
    assert not inconsistent, (
        f"同一个产物的键声明了多个格式: {inconsistent}"
    )


def test_ghidra_summary_edges_declare_the_real_export_schema():
    """Ghidra summary 的格式必须与 Java 导出器实际写的一致。

    Java 侧 `ReverseLabExportSummary.java` 写
    `reverselab-ghidra-summary-v2`，`ghidra_summary.load_summary()` 据此拒绝
    未知格式。接线图里写错就会误导 agent 判断兼容性。
    """
    java = ROOT / "scripts" / "_shared" / "ghidra" / "ReverseLabExportSummary.java"
    if not java.exists():
        pytest.skip("Java 导出器不在预期位置")
    source = java.read_text(encoding="utf-8")
    import re

    match = re.search(r'export_schema"\)\.value\("([^"]+)"\)', source)
    assert match, "在 Java 导出器里找不到 export_schema 的字面量"
    actual_schema = match.group(1)

    declared = {
        e.format
        for e in ARTIFACT_EDGES
        if e.from_tool == "ghidra_headless_analyze" and e.from_key == "summary_path"
    }
    assert declared == {actual_schema}, (
        f"接线图声明 {sorted(declared)}，Java 导出器实际写 {actual_schema}"
    )


def test_format_gating_rejects_unknown_schemas(tmp_path, monkeypatch):
    """`load_summary` 必须真实拒绝未知 schema 与缺失必需字段的 JSON，而不是尽力解析。

    静默用 v2 的读法解析 v3 的文件，最可能的结局是返回错数据。
    """
    import importlib
    import json

    ghidra = importlib.import_module("reverselab_mcp.tools.ghidra_summary")
    errors_mod = importlib.import_module("reverselab_mcp.errors")

    monkeypatch.setattr(ghidra, "resolve_summary", lambda p: Path(p).resolve())

    # 1. 未知 export_schema 必须抛 ToolError
    unknown_schema = tmp_path / "unknown-schema-summary.json"
    unknown_schema.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v99",
                "functions": [],
                "imports": [],
                "strings": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(errors_mod.ToolError, match="unknown summary export schema"):
        ghidra.load_summary(str(unknown_schema))

    # 2. 缺失必需数组键（imports/strings）必须抛 ToolError
    missing_keys = tmp_path / "missing-keys-summary.json"
    missing_keys.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "functions": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(errors_mod.ToolError, match="缺少必需的数组字段"):
        ghidra.load_summary(str(missing_keys))

    # 3. 必需键类型错误（非 list）也必须抛 ToolError
    wrong_type = tmp_path / "wrong-type-summary.json"
    wrong_type.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "functions": {},
                "imports": [],
                "strings": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(errors_mod.ToolError, match="缺少必需的数组字段"):
        ghidra.load_summary(str(wrong_type))

    # 4. 合法 schema + 必需键齐全时应正常加载
    valid_summary = tmp_path / "valid-summary.json"
    valid_payload = {
        "export_schema": "reverselab-ghidra-summary-v2",
        "functions": [{"name": "entry", "address": "0x1000"}],
        "imports": [],
        "strings": [],
    }
    valid_summary.write_text(json.dumps(valid_payload), encoding="utf-8")
    loaded_path, loaded_data = ghidra.load_summary(str(valid_summary))
    assert loaded_path == valid_summary.resolve()
    assert loaded_data["export_schema"] == "reverselab-ghidra-summary-v2"
    assert len(loaded_data["functions"]) == 1


def test_static_and_ida_summary_edges_cover_shared_consumers_and_ida_format():
    """static_headless_analyze 与 ida_headless_analyze 必须覆盖全部共享摘要消费者，且所有摘要消费边均接受 IDA 格式。"""
    expected_consumers = {(tool, param) for tool, param, _note in SUMMARY_CONSUMERS}
    required_consumer_tools = {
        "inspect_analysis_view",
        "ghidra_summary_overview",
        "ghidra_summary_function_detail",
        "ghidra_summary_functions",
        "ghidra_summary_imports",
        "ghidra_summary_strings",
        "ghidra_summary_call_focus",
        "extract_iocs_from_summary",
        "triage_to_notes",
        "make_yara_stub",
        "make_sigma_stub",
        "make_x64dbg_breakpoint_script",
        "make_procmon_filters",
        "make_pe_crypto_unpack_plan",
    }
    assert required_consumer_tools <= {tool for tool, _param in expected_consumers}

    for producer in ("static_headless_analyze", "ida_headless_analyze", "ghidra_headless_analyze"):
        actual = {
            (e.to_tool, e.to_param)
            for e in edges_from(producer)
            if e.from_key == "summary_path"
        }
        assert actual == expected_consumers, f"{producer} 缺少或多余摘要消费边: {actual ^ expected_consumers}"

    ida_formats = {
        e.format
        for e in edges_from("ida_headless_analyze")
        if e.from_key == "summary_path"
    }
    assert ida_formats == {"reverselab-ida-summary-v1"}

    summary_edges = [e for e in ARTIFACT_EDGES if e.from_key == "summary_path"]
    assert summary_edges
    for edge in summary_edges:
        assert "reverselab-ida-summary-v1" in edge.accepted_formats, (
            f"{edge.from_tool}->{edge.to_tool} 缺少 reverselab-ida-summary-v1 接受格式"
        )
        assert edge.accepted_formats == SUMMARY_ACCEPTED_FORMATS


def test_non_ghidra_versioned_edges_and_metadata_format_validation():
    """IOC、Workup Manifest、Frida Crypto 三类非 Ghidra 产物边必须声明一致的 format 与 accepted_formats。"""
    from reverselab_mcp.artifact_edges import (
        FRIDA_CRYPTO_ACCEPTED_FORMATS,
        FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        IOC_ACCEPTED_FORMATS,
        IOC_REFINED_SCHEMA_V1,
        IOC_SCHEMA_V1,
        WORKUP_MANIFEST_ACCEPTED_FORMATS,
        WORKUP_MANIFEST_SCHEMA_V1,
    )
    from reverselab_mcp.contracts import validate_metadata_consistency

    report = validate_metadata_consistency()
    assert report["ok"] is True, report
    assert report["incompatible_edge_formats"] == []

    ioc_raw_edges = [e for e in edges_from("extract_iocs_from_summary") if e.from_key == "json_path"]
    assert ioc_raw_edges
    for edge in ioc_raw_edges:
        assert edge.format == IOC_SCHEMA_V1
        assert edge.accepted_formats == IOC_ACCEPTED_FORMATS

    ioc_refined_edges = [e for e in edges_from("refine_ioc_sources") if e.from_key == "json_path"]
    assert ioc_refined_edges
    for edge in ioc_refined_edges:
        assert edge.format == IOC_REFINED_SCHEMA_V1
        assert edge.accepted_formats == IOC_ACCEPTED_FORMATS

    workup_edges = [e for e in edges_from("sample_full_workup") if e.from_key == "manifest_path"]
    assert workup_edges
    for edge in workup_edges:
        assert edge.format == WORKUP_MANIFEST_SCHEMA_V1
        assert edge.accepted_formats == WORKUP_MANIFEST_ACCEPTED_FORMATS

    frida_edges = [
        e
        for prod in ("android_frida_run_script", "android_crypto_unpack_recipe")
        for e in edges_from(prod)
        if e.from_key == "output_path"
    ]
    assert frida_edges
    for edge in frida_edges:
        assert edge.format == FRIDA_CRYPTO_RESULT_SCHEMA_V1
        assert edge.accepted_formats == FRIDA_CRYPTO_ACCEPTED_FORMATS


def test_ioc_workup_and_frida_consumers_enforce_export_schema(tmp_path, monkeypatch):
    """IOC、Workup Manifest、Frida Crypto 消费者必须接受 v1/legacy 并 fail-closed 拒绝未知未来 schema。"""
    import importlib
    import json

    errors_mod = importlib.import_module("reverselab_mcp.errors")
    ioc_mod = importlib.import_module("reverselab_mcp.tools.ioc_extract")
    yara_mod = importlib.import_module("reverselab_mcp.tools.yara_stub")
    sigma_mod = importlib.import_module("reverselab_mcp.tools.sigma_stub")
    autopilot_mod = importlib.import_module("reverselab_mcp.tools.workflow._autopilot")
    workflow_pkg = importlib.import_module("reverselab_mcp.tools.workflow")
    unpack_common = importlib.import_module("reverselab_mcp.tools.unpack_intake._common")

    # 1. IOC consumers (refine_ioc_sources, yara_stub._load_ioc_data, sigma_stub._load_ioc_data)
    ioc_dir = tmp_path / "iocs"
    ioc_dir.mkdir()
    monkeypatch.setattr(ioc_mod, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(yara_mod, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(sigma_mod, "IOC_EXPORTS_DIR", ioc_dir)

    legacy_ioc = ioc_dir / "legacy.json"
    legacy_ioc.write_text(
        json.dumps({"sample_name": "legacy.exe", "categories": {}, "behavior_tags": []}),
        encoding="utf-8",
    )
    bad_ioc = ioc_dir / "future.json"
    bad_ioc.write_text(
        json.dumps({"export_schema": "reverselab-ioc-v99", "sample_name": "x.exe", "categories": {}}),
        encoding="utf-8",
    )

    refined = ioc_mod.refine_ioc_sources(str(legacy_ioc), str(ioc_dir / "legacy-refined.json"))
    refined_doc = json.loads(Path(refined["json_path"]).read_text(encoding="utf-8"))
    assert refined_doc["export_schema"] == "reverselab-ioc-refined-v1"

    assert yara_mod._load_ioc_data(str(legacy_ioc))[1]["sample_name"] == "legacy.exe"
    assert sigma_mod._load_ioc_data(str(refined["json_path"]))[1]["export_schema"] == "reverselab-ioc-refined-v1"

    with pytest.raises(errors_mod.ToolError, match="unknown IOC export schema"):
        ioc_mod.refine_ioc_sources(str(bad_ioc))
    with pytest.raises(errors_mod.ToolError, match="unknown IOC export schema"):
        yara_mod._load_ioc_data(str(bad_ioc))
    with pytest.raises(errors_mod.ToolError, match="unknown IOC export schema"):
        sigma_mod._load_ioc_data(str(bad_ioc))

    # 2. Workup battleplan manifest consumer
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setattr(workflow_pkg, "REPORTS_DIR", reports_dir)

    valid_manifest = reports_dir / "ok-battleplan-1.json"
    valid_manifest.write_text(
        json.dumps({"export_schema": "reverselab-workup-manifest-v1", "sample_path": "", "steps": {}}),
        encoding="utf-8",
    )
    legacy_manifest = reports_dir / "legacy-battleplan-1.json"
    legacy_manifest.write_text(json.dumps({"sample_path": "", "steps": {}}), encoding="utf-8")
    bad_manifest = reports_dir / "future-battleplan-1.json"
    bad_manifest.write_text(
        json.dumps({"export_schema": "reverselab-workup-manifest-v99", "sample_path": "", "steps": {}}),
        encoding="utf-8",
    )

    assert autopilot_mod._load_manifest(str(valid_manifest))[1]["export_schema"] == "reverselab-workup-manifest-v1"
    assert autopilot_mod._load_manifest(str(legacy_manifest))[1]["sample_path"] == ""
    with pytest.raises(errors_mod.ToolError, match="unknown battleplan manifest export schema"):
        autopilot_mod._load_manifest(str(bad_manifest))

    # 3. Frida crypto result consumer
    monkeypatch.setattr(unpack_common, "resolve_file", lambda p: Path(p).resolve())
    valid_frida = tmp_path / "frida-ok.json"
    valid_frida.write_text(
        json.dumps({"export_schema": "reverselab-frida-crypto-v1", "messages": []}),
        encoding="utf-8",
    )
    legacy_frida = tmp_path / "frida-legacy.json"
    legacy_frida.write_text(json.dumps({"messages": []}), encoding="utf-8")
    bad_frida = tmp_path / "frida-future.json"
    bad_frida.write_text(
        json.dumps({"export_schema": "reverselab-frida-crypto-v99", "messages": []}),
        encoding="utf-8",
    )

    assert unpack_common._load_json(str(valid_frida))[1]["export_schema"] == "reverselab-frida-crypto-v1"
    assert unpack_common._load_json(str(legacy_frida))[1]["messages"] == []
    with pytest.raises(errors_mod.ToolError, match="unknown Frida crypto result export schema"):
        unpack_common._load_json(str(bad_frida))

