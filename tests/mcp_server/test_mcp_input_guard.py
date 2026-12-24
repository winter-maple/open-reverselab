"""参数校验失败也必须走结构化错误。

2026-10-13：agent 最常犯的错是参数名写错（`file_path` 而不是 `path`）、
类型传错、漏必填。这类错误发生在 FastMCP 的 Pydantic 校验层，**走不到
`_safe_call`** —— 拿到的是 Pydantic 的原始报错，没有分类也没有修复建议。

恰恰是最需要建议的错误，反而完全没有。

`reverselab_mcp/input_guard.py` 通过覆盖 `ToolManager.call_tool` 接管这类
失败。这里的测试守住它的判定逻辑与投影质量。
"""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp.input_guard import (  # noqa: E402
    _describe_validation_error,
    _is_validation_failure,
    make_structured_error_tool_manager,
)


# 真实的 Pydantic v2 报错文本（从实际 server 抓的）
MISSING_PARAM = (
    "Error executing tool hash_file: 1 validation error for hash_fileArguments\n"
    "path\n"
    "  Field required [type=missing, input_value={'file_path': 'x'}, input_type=dict]\n"
    "    For further information visit https://errors.pydantic.dev/2.13/v/missing"
)
WRONG_TYPE = (
    "Error executing tool list_samples: 1 validation error for list_samplesArguments\n"
    "limit\n"
    "  Input should be a valid integer [type=int_parsing, input_value='abc', input_type=str]\n"
    "    For further information visit https://errors.pydantic.dev/2.13/v/int_parsing"
)


def test_recognizes_missing_parameter_failure():
    assert _is_validation_failure(Exception(MISSING_PARAM))


def test_recognizes_wrong_type_failure():
    assert _is_validation_failure(Exception(WRONG_TYPE))


def test_does_not_swallow_tool_internal_errors():
    """工具自己抛的错不该被这里接管 —— 那些由 _safe_call 处理。"""
    for message in (
        "file does not exist: /x",
        "path escapes its root: /evil",
        "adb command failed: returncode=1",
        "some random RuntimeError",
    ):
        assert not _is_validation_failure(Exception(message)), message


def test_missing_parameter_projection_names_the_parameter():
    detail = _describe_validation_error("hash_file", {"file_path": "x"}, Exception(MISSING_PARAM))
    assert detail["category"] == "invalid_input"
    assert detail["missing_parameters"] == ["path"]
    assert "path" in detail["remediation"]
    assert "tools/list" in detail["remediation"], "建议里要指向 inputSchema"


def test_wrong_type_projection_names_the_parameter():
    detail = _describe_validation_error(
        "list_samples", {"limit": "abc"}, Exception(WRONG_TYPE)
    )
    assert detail["category"] == "invalid_input"
    assert detail["wrong_type_parameters"] == ["limit"]
    assert "limit" in detail["remediation"]


def test_alias_hint_fires_for_common_misnaming():
    """`file_path` 是 agent 最常写错的参数名，要给出明确提示。"""
    detail = _describe_validation_error("hash_file", {"file_path": "x"}, Exception(MISSING_PARAM))
    assert "file_path" in detail["remediation"], (
        "应当指出调用方传了 file_path 而工具要的是 path"
    )


def test_alias_hint_is_advisory_not_silent_correction():
    """提示归提示，不能静默把 file_path 当 path 用 —— agent 学不到正确名字。"""
    detail = _describe_validation_error("hash_file", {"file_path": "x"}, Exception(MISSING_PARAM))
    assert "缺少必填参数" in detail["remediation"], "必须明确说缺哪个参数"


def test_projection_survives_unknown_parameter_name():
    """没命中别名表时也要给出可用的说明，不能空着。"""
    detail = _describe_validation_error("hash_file", {"zzz": 1}, Exception(MISSING_PARAM))
    assert detail["remediation"].strip()
    assert "zzz" in detail["remediation"], "要回显调用方实际传了什么"


def test_module_imports_without_mcp_installed():
    """本模块必须能在没装 mcp 的环境里导入 —— 测试走系统 Python。

    所以父类解析延迟到工厂函数里，顶层只用 TYPE_CHECKING 引用。
    """
    import reverselab_mcp.input_guard as guard

    assert callable(guard.make_structured_error_tool_manager)
    # 纯函数可直接用
    assert guard._is_validation_failure(Exception(MISSING_PARAM))


def test_factory_produces_a_tool_manager_subclass():
    """工厂产出的类必须真的是 ToolManager 子类（在装了 mcp 的环境里验证）。

    SDK 升级改了 ToolManager 的 call_tool 签名，这条会暴露。
    """
    import inspect

    try:
        from mcp.server.fastmcp.tools.tool_manager import ToolManager
    except ModuleNotFoundError:
        import pytest

        pytest.skip("mcp SDK 不在当前解释器里（uv 环境才有）")

    manager_cls = make_structured_error_tool_manager()
    assert issubclass(manager_cls, ToolManager)
    assert "call_tool" in manager_cls.__dict__, (
        "必须覆盖 call_tool —— 校验发生在 Tool.run() 内部，wrapper 之前"
    )
    assert set(inspect.signature(ToolManager.call_tool).parameters) == set(
        inspect.signature(manager_cls.call_tool).parameters
    ), "覆盖的签名必须与父类一致，否则 SDK 调用会 TypeError"


def test_input_guard_handles_non_dict_arguments_and_pydantic_type_markers():
    detail = _describe_validation_error("hash_file", None, Exception(MISSING_PARAM))  # type: ignore[arg-type]
    assert detail["category"] == "invalid_input"
    assert detail["missing_parameters"] == ["path"]

    short_err = (
        "Error executing tool demo: 1 validation error for demoArguments\n"
        "query\n"
        "  String should have at least 1 character [type=string_too_short, input_value='', input_type=str]"
    )
    assert _is_validation_failure(Exception(short_err))
    assert _describe_validation_error("demo", {"query": ""}, Exception(short_err))["wrong_type_parameters"] == ["query"]

