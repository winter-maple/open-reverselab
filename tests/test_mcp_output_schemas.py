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
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
ENTRY = MCP_ROOT / "reverse_lab_tools_mcp.py"
SCHEMAS = MCP_ROOT / "reverselab_mcp" / "schemas.py"
sys.path.insert(0, str(MCP_ROOT))


def _schema_module():
    import importlib

    import reverselab_mcp.schemas as mod

    return importlib.reload(mod)


def _typed_dicts() -> dict[str, ast.ClassDef]:
    tree = ast.parse(SCHEMAS.read_text(encoding="utf-8"))
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        and any(getattr(b, "id", "") == "TypedDict" for b in node.bases)
    }


def _annotated_tools() -> dict[str, str]:
    """工具名 -> 声明的返回类型名。"""
    tree = ast.parse(ENTRY.read_text(encoding="utf-8"))
    out = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        if not any(
            isinstance(d, ast.Call) and getattr(d.func, "id", "") == "_tool"
            for d in node.decorator_list
        ):
            continue
        ret = node.returns
        if isinstance(ret, ast.Name):
            out[node.name] = ret.id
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
    for name, node in _typed_dicts().items():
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


def test_every_typed_dict_declares_error():
    """错误路径返回 {"error": ...}；没这个键就会过不了输出校验。"""
    for name, node in _typed_dicts().items():
        fields = {
            s.target.id for s in node.body if isinstance(s, ast.AnnAssign)
        }
        assert "error" in fields, (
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


def test_schema_keys_exist_in_implementation():
    """TypedDict 声明的键必须在实现里真的出现过（防手滑写错键名）。

    只在实现源码里做子串查找 —— 完整的数据流分析不值当，但拼错的键
    （`sah256`、`fileoffset`）一定能被这条抓到。
    """
    mod = _schema_module()
    impl_root = MCP_ROOT / "reverselab_mcp" / "tools"
    impl_source = "\n".join(
        p.read_text(encoding="utf-8") for p in impl_root.glob("*.py")
    )

    # 这些键由信封/包装层产生，不在 tools/ 里，单独放行。
    GENERIC = {
        "error", "tool", "args", "option", "returncode", "stdout", "stderr",
        "path", "name", "size", "md5", "sha1", "sha256",
        # mcp_tool_graph 的字段由 artifact_edges.graph() 组装，键名在
        # artifact_edges.py 里而不是 tools/ 下
        "edges", "counts", "query",
    }
    missing = []
    for name in _typed_dicts():
        cls = getattr(mod, name)
        for field in cls.__annotations__:
            if field in GENERIC:
                continue
            if f'"{field}"' not in impl_source and f"'{field}'" not in impl_source:
                missing.append(f"{name}.{field}")

    assert not missing, f"这些键在实现里找不到：{sorted(missing)}"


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
