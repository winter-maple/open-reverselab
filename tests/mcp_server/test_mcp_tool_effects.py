"""效应表必须覆盖全部工具，且与描述措辞一致。

2026-10-13: 引入 `reverselab_mcp.effects`，把 MCP 注解从手写改成从效应表
机械派生。注解是宿主 agent 判断「这个工具能不能自动批」的唯一依据，
所以这里守三件事：

  1. 键集合相等 —— EFFECTS 与 @_tool() 注册的函数名必须完全一致，多一个少一个都失败
  2. 注解派生正确 —— 每个工具广告出的注解必须等于从效应表算出来的值
  3. 措辞不撒谎 —— 描述里出现 run/launch/execute/install 等词的工具，
     必须声明对应效应，除非在例外表里写明理由

第 3 条抄自 REA 的 toolEffects.test.ts：例外表本身就是文档，逼着作者
解释「为什么这个词不表示那个效应」。
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "reverselab_mcp" / "tools"

from reverselab_mcp.effects import (  # noqa: E402
    EFFECTS,
    annotation_flags,
    registered_tool_defs,
    tool_name_from_ast,
)

# 2026-10-24 并源重构：@_tool() 挂在各 tools 模块的实现函数上（见
# reverselab_mcp/registry.py），扫描入口从单一入口脚本换成 tools 包。
TOOL_DEFS = registered_tool_defs(TOOLS_DIR)


def _registered_tool_names() -> list[str]:
    """AST 扫描 @_tool() 装饰的函数名，不 import 注册器（避免拉起 FastMCP）。"""
    return [tool for tool, _module, _func, _node in TOOL_DEFS]


def _tool_docstrings() -> dict[str, str]:
    return {tool: ast.get_docstring(node) or "" for tool, _module, _func, node in TOOL_DEFS}


# 描述里出现这些词，暗示工具会起进程 / 跑外部代码 / 改设备。
EXECUTION_WORDING = re.compile(
    r"安装|卸载|启动|运行|执行|拉起|启动器|"
    r"\b(?:run|runs|running|launch|launches|launching|execute|executes|executing|"
    r"install|installs|uninstall|uninstalls|start|starts)\b",
    re.IGNORECASE,
)

# 命中措辞但确实不构成对应效应的工具：写明理由，否则测试失败。
EXECUTION_WORDING_EXCEPTIONS: dict[str, str] = {
    "toolbox_list": "只列出 allowlist 条目，不启动任何工具",
    "toolbox_version": "查版本号，起进程但不改环境，已声明 launches_process",
    "ghidra_headless_analyze": "起 Ghidra，但不跑目标样本 —— 已声明 launches_process",
    "python_re_tool_status": "只读已安装状态，不安装任何包",
    "python_re_tool_version": "只查版本号与模块路径，不安装任何包",
    "ctf_tool_status": "只查安装状态，不运行任何 CTF 工具",
    "burp_status": "只查 JAR 与代理状态，明确不启动 GUI",
    "android_frida_template_library": "只列出模板清单，不渲染也不运行",
    "android_frida_render_template": "纯文本替换，不执行生成的脚本",
    "make_crypto_replay_scaffold": "生成脚本骨架供人工审阅，本身不运行生成的代码",
    "kb_router": "只读知识库索引，不执行任何检索到的内容",
    "kb_read_file": "只读知识库文件，不执行其中任何内容",
    "kb_catalog": "只列出目录结构，不读取文件内容",
    "list_generated_artifacts": "只列出已有产物，不生成任何文件",
    "list_samples": "只列出样本清单，不读写文件内容",
    "mutation_audit_tail": "只读取审计日志尾部，不写入",
    "project_skills_status": "只读安装状态与推荐命令，不执行安装",
    "mcp_tool_graph": "只返回接线图常量，不执行接线图里的任何工具",
    "rizin_assemble_bytes": "只把汇编文本转成字节，不写任何文件",
    "pe_address_to_offset": "纯地址换算，不读取也不写入任何文件",
    "search_pattern": "只搜索字节 pattern，不写任何文件",
}


def test_effects_keys_match_registered_tools_exactly():
    """多一个少一个都失败 —— 这是防漂移的主闸门。"""
    registered = set(_registered_tool_names())
    declared = set(EFFECTS)

    assert registered, "AST 没扫到任何 @_tool() 工具，扫描逻辑坏了"
    assert registered == declared, (
        f"未声明效应的工具: {sorted(registered - declared)}\n"
        f"效应表里的幽灵条目: {sorted(declared - registered)}"
    )


def test_effects_flags_are_known():
    """拼错的标志名会静默失效（.get() 返回 None），必须挡住。"""
    known = {
        "mutates_target",
        "mutates_session",
        "writes_filesystem",
        "launches_process",
        "accesses_network",
        "may_discard_data",
        "executes_foreign_code",
        "writes_to_device",
        "destroys_device_state",
        "idempotent",
    }
    for name, flags in EFFECTS.items():
        unknown = set(flags) - known
        assert not unknown, f"{name} 声明了未知效应: {sorted(unknown)}"
        assert all(isinstance(v, bool) for v in flags.values()), (
            f"{name} 的效应值必须是 bool"
        )


def test_read_only_tools_are_truly_empty():
    """readOnlyHint 只在效应表为空时产生；空表必须是刻意的。"""
    read_only = [name for name, flags in EFFECTS.items() if not flags]
    assert len(read_only) > 20, f"只读工具只有 {len(read_only)} 个，看起来不对"
    # 抽查几个必须只读的
    for name in ("hash_file", "kb_router", "list_samples", "burp_status"):
        assert name in read_only, f"{name} 应当只读"


def test_destructive_tools_declare_a_destructive_effect():
    """注解里 destructive 的工具必须能说清是哪种破坏性。"""
    for name, flags in EFFECTS.items():
        ann = annotation_flags(name)
        if not ann["destructiveHint"]:
            continue
        assert (
            flags.get("may_discard_data")
            or flags.get("executes_foreign_code")
            or flags.get("destroys_device_state")
        ), f"{name} 被判为 destructive 但没有任何破坏性效应"


def test_annotations_are_derived_not_handwritten():
    """广告出的注解必须等于从效应表算出的值（防止有人在别处手改）。

    @_tool() 只开显式工具名（位置参数，str）与 audit/effects/profiles（关键字）
    —— 注解永远从效应派生，装饰器上不允许手写 annotations / *Hint。
    """
    for _tool_name, module, _func, node in TOOL_DEFS:
        for d in node.decorator_list:
            if not (isinstance(d, ast.Call) and getattr(d.func, "id", "") == "_tool"):
                continue
            assert len(d.args) <= 1 and all(
                isinstance(a, ast.Constant) and isinstance(a.value, str) for a in d.args
            ), f"{module}.{node.name} 的 @_tool() 位置参数只允许显式工具名"
            assert {kw.arg for kw in d.keywords} <= {"audit", "effects", "profiles"}, (
                f"{module}.{node.name} 的 @_tool() 带了越权关键字；"
                f"注解必须从效应派生"
            )


def test_execution_wording_implies_declared_effect():
    """描述里说「运行/安装/启动」的工具，必须声明对应效应或写明例外。"""
    missing = []
    for name, doc in _tool_docstrings().items():
        if not EXECUTION_WORDING.search(doc):
            continue
        if name in EXECUTION_WORDING_EXCEPTIONS:
            continue
        flags = EFFECTS[name]
        if not (
            flags.get("launches_process")
            or flags.get("executes_foreign_code")
            or flags.get("writes_to_device")
            or flags.get("destroys_device_state")
        ):
            missing.append(name)

    assert not missing, (
        "描述暗示会运行/安装/启动，但效应表没声明 —— "
        f"要么补效应，要么加进 EXECUTION_WORDING_EXCEPTIONS 写明理由: {sorted(missing)}"
    )


def test_exception_table_has_no_stale_entries():
    """例外表里的条目必须真实存在，否则会掩盖后续改动。"""
    registered = set(_registered_tool_names())
    stale = set(EXECUTION_WORDING_EXCEPTIONS) - registered
    assert not stale, f"例外表引用了不存在的工具: {sorted(stale)}"


def test_exception_reasons_are_substantive():
    """例外理由要解释清楚，不能是占位符。"""
    for name, reason in EXECUTION_WORDING_EXCEPTIONS.items():
        assert len(reason) >= 6, f"{name} 的例外理由太短: {reason!r}"


@pytest.mark.parametrize(
    "name,expect_readonly,expect_destructive,expect_open_world",
    [
        ("hash_file", True, False, False),
        ("kb_router", True, False, False),
        # patch_bytes 走纯 Python MUTATES_ARTIFACT_COPY，不启外部进程；
        # rizin_assemble_patch 走 MUTATES_ARTIFACT_COPY_WITH_PROCESS（起 rz-asm/rizin）
        ("patch_bytes", False, False, False),
        ("rizin_assemble_patch", False, False, True),
        ("delete_sample", False, True, False),
        ("android_uninstall_package", False, True, True),
        ("android_frida_run_script", False, True, True),
        ("http_probe", False, False, True),
        ("run_ctf_tool", False, True, True),
        ("toolbox_launch", False, True, True),
        ("ghidra_headless_analyze", False, False, True),
        ("triage_to_notes", False, True, True),
        ("rename_sample", False, True, False),
        ("copy_sample", False, True, False),
    ],
)
def test_spot_check_annotations(name, expect_readonly, expect_destructive, expect_open_world):
    ann = annotation_flags(name)
    assert ann["readOnlyHint"] is expect_readonly, name
    assert ann["destructiveHint"] is expect_destructive, name
    assert ann["openWorldHint"] is expect_open_world, name


def test_unknown_tool_raises_instead_of_defaulting():
    """没有效应条目的工具必须炸，不能静默变成只读。"""
    with pytest.raises(KeyError):
        annotation_flags("this_tool_does_not_exist")


def test_tool_name_from_ast_handles_both_forms():
    """`@_tool()` 与 `@_tool("explicit")` 都要解析出正确的公开名。

    工具名是公开 API 契约，函数名是实现细节 —— 允许两者不同。所有 AST 扫描器
    共用 `tool_name_from_ast()`，否则一旦有工具用了显式名字，各扫描器会各解析
    各的，静默错位（效应表按函数名查 → KeyError，或更糟：查到错误的条目）。
    """
    source = '''
@_tool()
def implicit_name() -> dict:
    return {}

@_tool("public_name")
def internal_helper() -> dict:
    return {}
'''
    tree = ast.parse(source)
    resolved = {
        node.name: tool_name_from_ast(node)
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    assert resolved["implicit_name"] == "implicit_name"
    assert resolved["internal_helper"] == "public_name"


def test_all_registered_tools_resolve_to_declared_effects():
    """用共享解析器重算一遍工具名，必须与效应表键集合相等。

    与 test_effects_keys_match_registered_tools_exactly 的区别：那条用
    `node.name`（函数名），这条用 `tool_name_from_ast`（公开名）。
    两者当前一致，但一旦有人用了显式名字，只有这条会正确地失败。
    """
    resolved = {tool for tool, _module, _func, _node in TOOL_DEFS}
    assert resolved == set(EFFECTS), (
        f"未声明效应的工具: {sorted(resolved - set(EFFECTS))}\n"
        f"效应表里的幽灵条目: {sorted(set(EFFECTS) - resolved)}"
    )


# ── 设备操作的增量 / 破坏性区分 ──────────────────────────────────────
# 2026-10-13 外部审查指出：把「在设备上新增文件」和「破坏设备状态」混成一个
# mutates_device 标志，导致只读取证工具（adb pull）被标成 destructive，
# agent 每次取证都要二次确认。MCP 对 destructive 的定义是「可能**非增量**地
# 改变环境」—— 截图新增一个 png 是增量的，卸载应用清数据不是。
#
# 拆成两个标志：
#   writes_to_device        在设备上新增文件/状态，纯增量
#   destroys_device_state   可能破坏调用方无法从本工具恢复的设备状态


def test_pull_tools_are_not_destructive():
    """adb pull 设备侧只读 —— 从设备读字节、往主机写，不改设备状态。

    这三个工具此前被标 destructive，审查指出后经核实确认是误标。
    """
    for name in (
        "android_pull_file",
        "android_pull_package_apk",
        "android_package_fs_recipe",
    ):
        ann = annotation_flags(name)
        assert ann["destructiveHint"] is False, (
            f"{name} 是只读取证操作，不应要求二次确认"
        )
        assert ann["readOnlyHint"] is False, (
            f"{name} 会往本机落文件，不是 readOnly"
        )


def test_screenshot_is_additive_not_destructive():
    """screencap 在设备上新增 png —— 写设备但不破坏。"""
    ann = annotation_flags("android_capture_screenshot")
    assert ann["destructiveHint"] is False
    assert EFFECTS["android_capture_screenshot"].get("writes_to_device") is True
    assert "destroys_device_state" not in EFFECTS["android_capture_screenshot"]


def test_destructive_device_tools_are_marked():
    """真正破坏设备状态的工具必须标 destructive。"""
    for name in (
        "android_uninstall_package",   # 卸载，keep_data=False 时清数据
        "android_clear_logcat",        # 清整个设备日志缓冲
        "android_force_stop",          # 杀进程，未保存状态丢失
        "android_install_apk",         # -r 覆盖既有安装
    ):
        ann = annotation_flags(name)
        assert ann["destructiveHint"] is True, f"{name} 应当要求确认"
        assert EFFECTS[name].get("destroys_device_state") is True, (
            f"{name} 被判 destructive 但没声明 destroys_device_state"
        )


def test_device_flags_are_consistent():
    """destroy 必然伴随 write —— 破坏设备状态不可能不碰设备。"""
    for name, flags in EFFECTS.items():
        if flags.get("destroys_device_state"):
            assert flags.get("writes_to_device"), (
                f"{name} 声明了 destroys_device_state 却没声明 writes_to_device"
            )


def test_old_mutates_device_flag_is_gone():
    """旧标志必须彻底移除 —— 留着会让两套语义并存。"""
    for name, flags in EFFECTS.items():
        assert "mutates_device" not in flags, (
            f"{name} 仍在用已废弃的 mutates_device 标志"
        )


def test_all_registered_tools_declare_inline_effects_and_profiles_in_ast():
    """全部 @_tool() 装饰器必须内联声明 effects= 与 profiles=（单一事实来源）。"""
    from reverselab_mcp.effects import inline_decorator_kwarg, load_inline_effects
    from reverselab_mcp.profiles import TOOL_PROFILES, load_inline_profiles

    missing_effects: list[str] = []
    missing_profiles: list[str] = []
    for tool_name, _module, _func, node in TOOL_DEFS:
        if inline_decorator_kwarg(node, "effects") is None:
            missing_effects.append(tool_name)
        if inline_decorator_kwarg(node, "profiles") is None:
            missing_profiles.append(tool_name)

    assert not missing_effects, f"缺少内联 effects= 的工具: {missing_effects}"
    assert not missing_profiles, f"缺少内联 profiles= 的工具: {missing_profiles}"
    assert load_inline_effects(TOOLS_DIR) == EFFECTS
    assert load_inline_profiles(TOOLS_DIR) == TOOL_PROFILES


def test_runtime_inline_registrations_match_ast_tables():
    """运行期 load_all_tools() 注册的 _INLINE_EFFECTS / _INLINE_PROFILES 必须与 AST 汇总一致。"""
    from reverselab_mcp.effects import _INLINE_EFFECTS
    from reverselab_mcp.profiles import _INLINE_PROFILES, TOOL_PROFILES
    from reverselab_mcp.tools import load_all_tools

    load_all_tools()
    assert _INLINE_EFFECTS == EFFECTS
    assert _INLINE_PROFILES == TOOL_PROFILES
