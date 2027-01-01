"""输出 schema 必须与实现一致，且不能踩 mcp SDK 的可选字段坑。

2026-10-13: 给 14 个高频工具加了 TypedDict 返回类型，FastMCP 据此广告
`outputSchema`。加的过程中踩到两个静默失效的坑，这里各留一条回归测试：

  1. `total=False` 和「加了 `from __future__ import annotations` 的
     `NotRequired`」都会让可选字段变成必填，然后**每次调用**都报
     `Output validation error`。必须写成不带 future import 的
     `NotRequired[T | None]`。
  2. 错误路径返回 `{"error": ...}`，TypedDict 没声明 `error` 键就会把
     一次可读的工具错误变成协议级失败。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "reverselab_mcp" / "tools"
SCHEMAS = ROOT / "reverselab_mcp" / "schemas.py"

from reverselab_mcp.effects import registered_tool_defs  # noqa: E402


def _schema_module():
    import importlib

    import reverselab_mcp.schemas as mod

    return importlib.reload(mod)


def _typed_dicts(*, include_bases: bool = False) -> dict[str, ast.ClassDef]:
    tree = ast.parse(SCHEMAS.read_text(encoding="utf-8"))
    all_classes = {
        node.name: node for node in tree.body if isinstance(node, ast.ClassDef)
    }
    td_names: set[str] = {"TypedDict"}
    changed = True
    while changed:
        changed = False
        for name, node in all_classes.items():
            if name in td_names:
                continue
            if any(getattr(b, "id", "") in td_names for b in node.bases):
                td_names.add(name)
                changed = True
    return {
        name: node
        for name, node in all_classes.items()
        if name in td_names and (include_bases or not name.startswith("_"))
    }


def _annotated_tools() -> dict[str, str]:
    """工具名 -> 声明的返回类型名（扫描 tools 包上的 @_tool() 实现函数）。"""
    out = {}
    for tool, _module, _func, node in registered_tool_defs(TOOLS_DIR):
        ret = node.returns
        if isinstance(ret, ast.Name):
            out[tool] = ret.id
    return out


def test_schemas_module_has_no_future_annotations_import():
    """PEP 563 会让 TypedDict 把所有 NotRequired 字段算成必填。

    实测：加 `from __future__ import annotations` 后
    `__optional_keys__` 变成空集，FastMCP 生成 required 数组，
    每次调用都失败。这条测试就是防有人为了统一风格把它加回去。

    只看 AST 里的真实 import —— 模块 docstring 里会提到这行代码，
    子串匹配会误报。
    """
    tree = ast.parse(SCHEMAS.read_text(encoding="utf-8"))
    offenders = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
    ]
    assert not offenders, (
        "schemas.py 不能加 future annotations —— 会让 NotRequired 静默失效，"
        "所有可选字段变必填，工具调用全部报 Output validation error"
    )


def test_typed_dicts_use_notrequired_and_never_total_false():
    """可选性只能靠 NotRequired[T | None] 表达，不能靠 total=False。"""
    for name, node in _typed_dicts(include_bases=True).items():
        for kw in node.keywords:
            assert kw.arg != "total", (
                f"{name} 用了 total= 参数；mcp 1.28.0 对 total=False 的字段设 "
                f"default=None 但 schema 不写 null，模型与 schema 不一致"
            )
        for stmt in node.body:
            if not isinstance(stmt, ast.AnnAssign):
                continue
            annotation = stmt.annotation
            assert isinstance(annotation, ast.Subscript) and (
                getattr(annotation.value, "id", "") == "NotRequired"
            ), (
                f"{name}.{stmt.target.id} 必须声明成 NotRequired[...]；"
                f"否则会被算成必填字段"
            )
            inner = annotation.slice
            assert isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.BitOr), (
                f"{name}.{stmt.target.id} 必须写成 NotRequired[T | None] —— "
                f"mcp SDK 对可选字段设 default=None，类型不含 None 就不自洽"
            )


# 嵌套条目类型：出现在 list 元素位置，不是工具级返回值。
# 它们不参与错误路径（错误总是顶层 {"error": ...}），所以不要求 error 字段，
# 也不需要在 SCHEMA_TO_TOOL 里登记归属。
NESTED_ITEM_TYPES = {"PatternMatchItem", "SampleItem", "GhidraSummaryItem"}


def test_every_typed_dict_declares_error():
    """错误路径返回 {"error": ...}；没这个键就会过不了输出校验。

    只查工具级返回类型 —— 嵌套条目类型不承担错误路径。支持继承公共信封基类。
    """
    mod = _schema_module()
    for name in _typed_dicts():
        if name in NESTED_ITEM_TYPES:
            continue
        cls = getattr(mod, name)
        assert "error" in cls.__annotations__, (
            f"{name} 没有 error 字段；工具失败时返回 {{'error': ...}} 会被"
            f"结构化输出校验拒绝，把可读错误变成协议级失败"
        )


def test_optional_keys_are_actually_optional():
    """运行时再验一次：导入模块看 __required_keys__ 必须为空。"""
    mod = _schema_module()
    for name in _typed_dicts():
        cls = getattr(mod, name)
        required = getattr(cls, "__required_keys__", None)
        assert required == frozenset(), (
            f"{name} 有必填字段 {sorted(required)}；本模块的约定是所有字段可选"
        )


def test_annotated_tools_resolve_to_declared_schemas():
    """入口里声明的返回类型必须真在 schemas.py 里存在。"""
    mod = _schema_module()
    annotated = _annotated_tools()
    assert len(annotated) >= 14, f"只找到 {len(annotated)} 个带返回类型的工具，看起来不对"
    for tool, type_name in annotated.items():
        assert hasattr(mod, type_name), (
            f"{tool} 声明返回 {type_name}，但 schemas.py 里没有这个 TypedDict"
        )


# 每个 TypedDict 对应的工具，以及该工具的实现入口（模块.函数）。
# 校验时只看这一个工具的调用图，不与其他工具做联合 —— 全局联合是漏洞：
# `imports_returned` 在 ghidra_summary.py 里出现过，于是 RizinImportsResult
# 声明它也会通过，哪怕 rizin 的实现根本不返回这个键。
SCHEMA_TO_TOOL = {
    "HashFileResult": ("triage", "hash_file"),
    "ExternalToolResult": ("triage", "die_scan"),
    "RizinBinInfoResult": ("triage", "rizin_bin_info"),
    "RizinSectionsResult": ("triage", "rizin_sections"),
    "RizinImportsResult": ("triage", "rizin_imports"),
    "RizinStringsResult": ("triage", "rizin_strings"),
    "TriagePeResult": ("triage", "triage_pe"),
    "GhidraSummaryListResult": ("ghidra_summary", "ghidra_summary_list"),
    "PeAddressToOffsetResult": ("mutations", "pe_address_to_offset"),
    "SearchPatternResult": ("mutations", "search_pattern"),
    "ListSamplesResult": ("sample_crud", "list_samples"),
    "AndroidDeviceInfoResult": ("android_mumu", "android_device_info"),
    "AndroidListPackagesResult": ("android_mumu", "android_list_packages"),
    "KbRouterResult": ("web_ctf", "kb_router"),
    "ToolGraphResult": ("mcp_update", "mcp_tool_graph"),
    "CaseStateResult": ("case_ledger", "case_state"),
    "CaseAttachEvidenceResult": ("case_ledger", "case_attach_evidence"),
    "CaseRecordClaimResult": ("case_ledger", "case_record_claim"),
    "CaseExportReportResult": ("case_ledger", "case_export_report"),
    "TriageApkResult": ("native_formats", "triage_apk"),
    "TriageElfResult": ("native_formats", "triage_elf"),
    "InspectPythonBundleResult": ("native_formats", "inspect_python_bundle"),
    "DiffStaticSummariesResult": ("native_formats", "diff_static_summaries"),
    "TriageMachoResult": ("native_formats", "triage_macho"),
    "InspectRustBinaryResult": ("native_formats", "inspect_rust_binary"),
    "InspectFirmwareImageResult": ("native_formats", "inspect_firmware_image"),
    "InspectJavaArchiveResult": ("native_formats", "inspect_java_archive"),
    "InspectDeliveryArtifactResult": ("native_formats", "inspect_delivery_artifact"),
    "InspectScriptArtifactResult": ("native_formats", "inspect_script_artifact"),
    "ScanSampleDirectoryResult": ("native_formats", "scan_sample_directory"),
    "ExtractObfuscatedStringsResult": ("native_formats", "extract_obfuscated_strings"),
    "DiffBinaryArtifactsResult": ("native_formats", "diff_binary_artifacts"),
    "InspectIl2cppMetadataResult": ("native_formats", "inspect_il2cpp_metadata"),
    "InspectWindowsDfirResult": ("native_formats", "inspect_windows_dfir"),
    "InspectShellcodeResult": ("native_formats", "inspect_shellcode"),
    "VerifyYaraRuleResult": ("native_formats", "verify_yara_rule"),
    "ReAutopilotRunResult": ("case_ledger", "re_autopilot_run"),
}

# 信封/包装层产生的键，任何工具都可能带，不参与逐工具校验。
# error / error_detail 由 _safe_call 在异常路径上注入（见 reverselab_mcp/errors.py），
# 不在工具实现里出现 —— 但它们必须被每个工具级 schema 声明，否则 Pydantic
# 会按 schema 把 structuredContent 裁掉，错误投影静默消失。
CLIP_ENVELOPE_KEYS = {
    "complete_response_path",
    "truncation_note",
    "truncated",
    "original_chars",
    "reason",
    "preview",
}

GENERIC_KEYS = {
    "error", "error_detail",
    *CLIP_ENVELOPE_KEYS,
    "tool", "args", "option", "returncode", "stdout", "stderr",
}


def _all_function_index() -> dict[str, tuple[str, ast.AST]]:
    """全包函数索引：函数名 -> (模块源码, AST 节点)。

    跨模块展开需要它 —— `pe_address_to_offset` 的键来自 `pe.address_to_offset()`
    （`**mapping` 展开），`triage_pe` 的 `markdown_path` 来自 `markdown_triage()`。
    这些是真键，不能因为跨了模块就判成幽灵字段。

    注意：这里跨模块展开的是**调用链**，不是把所有工具的输出做联合。
    校验仍然是「这一个工具的调用图」，只是调用图可以跨文件。
    """
    index: dict[str, tuple[str, ast.AST]] = {}
    roots = [ROOT / "reverselab_core" / "adapters" / "pe", ROOT / "reverselab_mcp"]
    for root in roots:
        for path in root.rglob("*.py"):
            try:
                source = path.read_text(encoding="utf-8")
                tree = ast.parse(source)
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    index.setdefault(node.name, (source, node))
    return index


def _tool_dict_keys(module: str, func: str, depth: int = 3) -> set[str]:
    """该工具（含其调用链）返回的字符串字典键。

    调用链可跨模块，但只沿这一个工具的调用图展开 —— 不做全仓库键联合。
    """
    index = _all_function_index()
    keys: set[str] = set()
    visited: set[str] = set()
    frontier = {func}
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
                elif isinstance(sub, ast.Subscript):
                    # 条件性写入：`result["markdown_path"] = ...` 只在
                    # write_markdown=True 时执行，但它确实是返回键之一。
                    if isinstance(sub.ctx, ast.Store):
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


def test_schema_keys_exist_in_owning_tool_only():
    """每个 TypedDict 声明的键必须由**它对应的那个工具**产出。

    2026-10-13 外部审查指出旧实现把全部 tools/*.py 拼成一个大字符串做子串
    查找 —— 只要任意一个无关工具返回过某个键，声明就会通过。这掩盖了真实
    缺陷：RizinImportsResult 声明了顶层 imports/imports_returned（实际在
    stdout 下）、TriagePeResult 声明了顶层 path（实际在 hashes.path）、
    SearchPatternResult 声明了 matches_total（实现从不统计）。

    现在逐工具校验，禁止跨工具联合。
    """
    mod = _schema_module()
    missing: list[str] = []

    for schema_name, (module, func) in SCHEMA_TO_TOOL.items():
        if not hasattr(mod, schema_name):
            missing.append(f"{schema_name}（SCHEMA_TO_TOOL 引用了不存在的 TypedDict）")
            continue
        declared = set(getattr(mod, schema_name).__annotations__)
        produced = _tool_dict_keys(module, func)
        for field in sorted(declared):
            if field in GENERIC_KEYS:
                continue
            if field not in produced:
                missing.append(
                    f"{schema_name}.{field} —— {module}.{func}() 的调用链里没有产出这个键"
                )

    assert not missing, (
        "以下 schema 字段在其所属工具的实现里找不到（幽灵字段会让 agent 读到 None）:\n  "
        + "\n  ".join(missing)
    )


def test_every_typed_dict_has_a_declared_owner():
    """每个 TypedDict 都必须在 SCHEMA_TO_TOOL 里登记，否则不会被校验。"""
    declared = set(_typed_dicts()) - NESTED_ITEM_TYPES
    mapped = set(SCHEMA_TO_TOOL)
    assert declared == mapped, (
        f"未登记归属的 TypedDict: {sorted(declared - mapped)}\n"
        f"SCHEMA_TO_TOOL 里的幽灵条目: {sorted(mapped - declared)}"
    )


@pytest.mark.parametrize(
    "tool,type_name",
    [
        ("hash_file", "HashFileResult"),
        ("kb_router", "KbRouterResult"),
        ("search_pattern", "SearchPatternResult"),
        ("list_samples", "ListSamplesResult"),
        ("android_device_info", "AndroidDeviceInfoResult"),
    ],
)
def test_high_frequency_tools_are_annotated(tool, type_name):
    annotated = _annotated_tools()
    assert annotated.get(tool) == type_name, (
        f"{tool} 应当声明返回 {type_name}，实际是 {annotated.get(tool)}"
    )


# ── 错误投影必须能穿过 output schema ─────────────────────────────────
# 2026-10-13：引入 error_detail（分类 + 修复建议）后发现，声明了 output schema
# 的工具会按 schema 裁剪 structuredContent —— TypedDict 没声明的键被 Pydantic
# 丢掉。于是 hash_file 这类工具的错误投影静默消失，只有没声明 schema 的工具
# 才带 error_detail。这条测试守住「每个工具级 schema 都声明 error_detail」。


def test_every_tool_schema_declares_error_detail():
    """工具级 TypedDict 必须声明 error_detail，否则错误投影会被 schema 裁掉。"""
    mod = _schema_module()
    missing = []
    for name in _typed_dicts():
        if name in NESTED_ITEM_TYPES:
            continue
        cls = getattr(mod, name)
        if "error_detail" not in cls.__annotations__:
            missing.append(name)
    assert not missing, (
        f"这些 schema 没声明 error_detail，错误投影会被 Pydantic 裁掉: {sorted(missing)}"
    )


def test_every_tool_schema_declares_clip_envelope_keys():
    """工具级 TypedDict 必须声明 clip_response 注入的截断/落盘键，否则 structuredContent 会被裁空。"""
    mod = _schema_module()
    missing: list[str] = []
    for name in sorted(_typed_dicts()):
        if name in NESTED_ITEM_TYPES:
            continue
        cls = getattr(mod, name)
        declared = set(cls.__annotations__)
        absent = sorted(CLIP_ENVELOPE_KEYS - declared)
        if absent:
            missing.append(f"{name}: {absent}")
    assert not missing, (
        "以下 schema 缺少 clip_response 截断/溢出键，超长响应的 structuredContent 会变成全 None:\n  "
        + "\n  ".join(missing)
    )


def test_clip_response_survives_fastmcp_output_schema(tmp_path, monkeypatch):
    """实时验证 FastMCP 的 FuncMetadata.convert_result 不会裁掉 clip_response 字段。"""
    pytest.importorskip("mcp.server.fastmcp", reason="mcp SDK not installed in this interpreter")
    from mcp.server.fastmcp.utilities.func_metadata import func_metadata
    from reverselab_mcp import config as mcp_config, utils
    from reverselab_mcp.tools import triage

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)

    meta = func_metadata(triage.rizin_strings, structured_output=True)

    # 1) 逐串截断路径：保留 complete_response_path 与 truncation_note
    per_string_clipped = utils.clip_response(
        {"tool": "rz-bin", "stdout": {"strings": ["A" * 10000]}},
        limit=1000,
    )
    _content1, structured1 = meta.convert_result(per_string_clipped)
    assert isinstance(structured1, dict)
    assert structured1.get("complete_response_path"), "逐串截断后的 complete_response_path 被 schema 裁掉了"
    assert structured1.get("truncation_note"), "逐串截断后的 truncation_note 被 schema 裁掉了"

    # 2) 整体折叠信封路径：保留 truncated / original_chars / reason / preview / complete_response_path
    collapsed = utils.clip_response(
        {"tool": "rz-bin", "stdout": {"strings": [f"s{i}" for i in range(400)]}},
        limit=500,
    )
    assert collapsed.get("truncated") is True
    _content2, structured2 = meta.convert_result(collapsed)
    assert isinstance(structured2, dict)
    assert structured2.get("truncated") is True
    assert structured2.get("original_chars", 0) > 500
    assert structured2.get("reason")
    assert structured2.get("preview")
    assert structured2.get("complete_response_path")


def test_nested_item_types_do_not_declare_error_detail():
    """嵌套条目类型不该带 error_detail —— 错误只出现在顶层响应。"""
    mod = _schema_module()
    for name in sorted(NESTED_ITEM_TYPES):
        cls = getattr(mod, name)
        assert "error_detail" not in cls.__annotations__, (
            f"{name} 是 list 元素类型，不该声明 error_detail"
        )


def test_error_projection_covers_common_failure_modes():
    """错误投影对常见失败模式给出正确的分类与可执行建议。"""
    import importlib

    projection = importlib.import_module("reverselab_mcp.error_projection")
    from reverselab_mcp.errors import ToolError

    cases = [
        (ToolError("file does not exist: /x"), "invalid_input", "list_samples"),
        (ToolError("package_name is required"), "invalid_input", "android_list_packages"),
        (ToolError("path escapes its root: /evil"), "out_of_bounds", "白名单"),
        (ToolError("destination already exists: /a"), "conflict", "overwrite"),
        (ToolError("unknown tool_id: foo"), "missing_dependency", "toolbox_list"),
        (ToolError("adb command failed: returncode=1"), "unavailable", "android_adb_devices"),
        (ToolError("unknown summary export schema 'v99'"), "unsupported_target", "重新导出"),
        (AssertionError("boom"), "internal_error", "缺陷"),
    ]
    for exc, want_category, want_hint in cases:
        detail = projection.project(exc, str(exc))
        assert detail["category"] == want_category, (
            f"{exc}: 期望 {want_category}，实际 {detail['category']}"
        )
        assert want_hint in detail["remediation"], (
            f"{exc}: 建议里应提到 {want_hint!r}，实际 {detail['remediation']!r}"
        )


def test_error_response_keeps_string_error_for_compatibility():
    """error 必须保持字符串 —— 现有实现把它当字符串用。"""
    import importlib

    errors_mod = importlib.import_module("reverselab_mcp.errors")
    from reverselab_mcp.errors import ToolError

    response = errors_mod.error_response(ToolError("file does not exist: /x"))
    assert isinstance(response["error"], str), "error 字段必须是字符串"
    assert isinstance(response["error_detail"], dict), "error_detail 必须是对象"
    assert response["error"] == response["error_detail"]["message"]


def test_safe_call_enriches_raw_error_dicts_with_error_detail():
    """工具直接返回 {"error": ...}（未 raise ToolError）也必须经 _safe_call 获得 error_detail。"""
    from reverselab_mcp import registry

    def raw_error_tool(url: str) -> dict:
        return {"url": url, "status": 404, "error": "file does not exist: /missing"}

    response = registry._safe_call(raw_error_tool, "http://example.test/missing")
    assert response["url"] == "http://example.test/missing"
    assert response["status"] == 404
    assert isinstance(response["error"], str)
    assert isinstance(response["error_detail"], dict)
    assert response["error_detail"]["category"] == "invalid_input"
