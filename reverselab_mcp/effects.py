"""MCP 工具效应审计表 —— 单一事实来源。

每个工具的副作用在这里声明一次，MCP 注解由 `annotations_for()` 机械派生，
不手写。缺条目的工具在启动/测试时直接失败，不兜底。

为什么要有这张表：宿主 agent（Claude Code / Codex / Cursor）用注解判断
哪些工具可以自动批、哪些要人工确认。之前没有任何工具向客户端声明这一点，
agent 只能靠工具名和中文描述猜。

字段语义（与 REA 的 ToolEffects 对齐，只保留 lab 用得上的）：

  mutates_target     改动被分析的目标（样本 / APK / 设备上的包）
  mutates_session    写入会话状态（本项目无长驻会话，恒 False，保留位）
  writes_filesystem  落盘产物
  launches_process   启动子进程（含 GUI 工具、adb、Ghidra、x64dbg）
  accesses_network   主动发起网络请求
  may_discard_data   可能覆盖/删除调用方无法从本工具恢复的数据
  executes_foreign_code
                     运行 REA 之外的、非本仓库的代码（目标程序、Frida 脚本、
                     shellcode）。运行本仓库自己的辅助脚本不算。
  writes_to_device   在设备上新增文件或状态（screencap 写 /sdcard、push 落文件、
                     install 装包）。**纯新增**，不删除既有内容。
  destroys_device_state
                     可能破坏设备上调用方无法从本工具恢复的状态（卸载清数据、
                     清 logcat 缓冲、杀进程、覆盖安装丢应用数据）。
                     比 writes_to_device 强 —— 破坏性工具通常同时也写设备。
  idempotent         同参数重复调用结果等价
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

# ── 效应组合的命名预设 ──────────────────────────────────────────────
# 只读：什么都不动。绝大多数查询类工具。
READ_ONLY: dict[str, bool] = {}

# 读 + 落盘：分析产物写到 exports/，不改目标。
WRITES_ARTIFACT: dict[str, bool] = {
    "writes_filesystem": True,
    "idempotent": False,
}

# 读 + 落盘 + 起进程：需要调外部引擎（Ghidra / Procmon / DiE）才能出结果。
WRITES_ARTIFACT_WITH_PROCESS: dict[str, bool] = {
    "writes_filesystem": True,
    "launches_process": True,
    "idempotent": False,
}

# 只读 + 起进程：查设备/进程状态，不落盘。
READS_WITH_PROCESS: dict[str, bool] = {
    "launches_process": True,
    "idempotent": False,
}

# 只读 + 起子进程但结果幂等：调外部 CLI 做纯查询（rz-bin -I、diec -j、python -c 探版本）。
# 与 READS_WITH_PROCESS 的区别在 idempotent —— 同一文件重复扫描结果不变。
READS_WITH_IDEMPOTENT_PROCESS: dict[str, bool] = {
    "launches_process": True,
    "idempotent": True,
}

# 只读 + 联网：目标侧探测，不落盘。
READS_WITH_NETWORK: dict[str, bool] = {
    "accesses_network": True,
    "idempotent": False,
}

# 改设备且可能破坏状态：装包 / 卸载 / 清缓冲 / 杀进程。
MUTATES_DEVICE: dict[str, bool] = {
    "writes_to_device": True,
    "destroys_device_state": True,
    "launches_process": True,
    "idempotent": False,
}

# 在设备上新增文件，不破坏既有状态：screencap 落 png。
WRITES_DEVICE_ADDITIVELY: dict[str, bool] = {
    "writes_to_device": True,
    "launches_process": True,
    "writes_filesystem": True,
    "idempotent": False,
}

# 只从设备读、落到本机：adb pull。
# 设备侧是只读的 —— adb pull 从设备读字节、往主机写，不改设备状态。
# （2026-10-13 修正：此前误标为 mutates_device，把只读取证工具变成了
# 需要二次确认的"破坏性"操作。）
READS_DEVICE_TO_ARTIFACT: dict[str, bool] = {
    "launches_process": True,
    "writes_filesystem": True,
    "idempotent": False,
}

# 改样本副本（纯 Python 文件写入）：patch 系列，原样本不动，只写 patches/。
MUTATES_ARTIFACT_COPY: dict[str, bool] = {
    "writes_filesystem": True,
    "mutates_target": False,  # 原样本不动，只动副本 —— 这是本仓库的核心纪律
    "idempotent": False,
}

# 改样本副本 + 起外部引擎（rizin / rz-asm）。
MUTATES_ARTIFACT_COPY_WITH_PROCESS: dict[str, bool] = {
    "writes_filesystem": True,
    "mutates_target": False,
    "launches_process": True,
    "idempotent": False,
}

# 删数据：默认 dry_run，但传 dry_run=False 即真删。
DISCARDS: dict[str, bool] = {
    "writes_filesystem": True,
    "may_discard_data": True,
    "idempotent": False,
}

# 跑外部代码：Frida 脚本注入目标进程。
EXECUTES_FOREIGN: dict[str, bool] = {
    "executes_foreign_code": True,
    "launches_process": True,
    "mutates_target": True,
    "idempotent": False,
}


# ── 逐工具审计（单一事实来源已收敛至各工具 @_tool(effects=...) 内联声明）──
# `EFFECTS` 在文件末尾由 `load_inline_effects()` 从 AST 机械汇总导出。


_EFFECT_PRESETS: dict[str, dict[str, bool]] = {
    "READ_ONLY": READ_ONLY,
    "WRITES_ARTIFACT": WRITES_ARTIFACT,
    "WRITES_ARTIFACT_WITH_PROCESS": WRITES_ARTIFACT_WITH_PROCESS,
    "READS_WITH_PROCESS": READS_WITH_PROCESS,
    "READS_WITH_IDEMPOTENT_PROCESS": READS_WITH_IDEMPOTENT_PROCESS,
    "READS_WITH_NETWORK": READS_WITH_NETWORK,
    "MUTATES_DEVICE": MUTATES_DEVICE,
    "WRITES_DEVICE_ADDITIVELY": WRITES_DEVICE_ADDITIVELY,
    "READS_DEVICE_TO_ARTIFACT": READS_DEVICE_TO_ARTIFACT,
    "MUTATES_ARTIFACT_COPY": MUTATES_ARTIFACT_COPY,
    "MUTATES_ARTIFACT_COPY_WITH_PROCESS": MUTATES_ARTIFACT_COPY_WITH_PROCESS,
    "DISCARDS": DISCARDS,
    "EXECUTES_FOREIGN": EXECUTES_FOREIGN,
}


def inline_decorator_kwarg(node: ast.FunctionDef | ast.AsyncFunctionDef, kwarg_name: str) -> ast.expr | None:
    """Return the AST expression for `kwarg_name=` on a function's `@_tool(...)` decorator."""
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        if getattr(dec.func, "id", "") != "_tool":
            continue
        for kw in dec.keywords:
            if kw.arg == kwarg_name:
                return kw.value
    return None


def _eval_effect_expr(expr: ast.expr) -> dict[str, bool]:
    """Evaluate a restricted AST expression for `@_tool(effects=...)` without executing tool code."""
    if isinstance(expr, ast.Name):
        if expr.id not in _EFFECT_PRESETS:
            raise ValueError(f"unknown effect preset {expr.id!r}")
        return dict(_EFFECT_PRESETS[expr.id])
    if isinstance(expr, ast.Dict):
        out: dict[str, bool] = {}
        for key_node, val_node in zip(expr.keys, expr.values, strict=True):
            if key_node is None:
                out.update(_eval_effect_expr(val_node))
                continue
            if not isinstance(key_node, ast.Constant) or not isinstance(key_node.value, str):
                raise ValueError(f"effect key must be a string literal, got {ast.dump(key_node)}")
            if not isinstance(val_node, ast.Constant) or not isinstance(val_node.value, bool):
                raise ValueError(f"effect value for {key_node.value!r} must be a bool literal")
            out[key_node.value] = val_node.value
        return out
    raise ValueError(f"unsupported effect expression: {ast.dump(expr)}")


def load_inline_effects(tools_root: Path | None = None) -> dict[str, dict[str, bool]]:
    """Collect `@_tool(effects=...)` declarations from AST across `reverselab_mcp/tools/`."""
    target_dir = tools_root or (Path(__file__).resolve().parent / "tools")
    collected: dict[str, dict[str, bool]] = {}
    for tool_name, _mod, _fn, node in registered_tool_defs(target_dir):
        expr = inline_decorator_kwarg(node, "effects")
        if expr is not None:
            collected[tool_name] = _eval_effect_expr(expr)
    return collected


_INLINE_EFFECTS: dict[str, dict[str, bool]] = {}


def register_inline_effect(tool_name: str, effects: dict[str, bool]) -> None:
    """Register inline effect flags supplied directly on `@_tool(effects=...)`."""
    _INLINE_EFFECTS[tool_name] = dict(effects)


def _lookup_effects(name: str) -> dict[str, bool]:
    if name in _INLINE_EFFECTS:
        return _INLINE_EFFECTS[name]
    return EFFECTS[name]


def annotation_flags(name: str) -> dict[str, bool]:
    """从效应表机械派生 MCP 注解的四个布尔量。缺条目直接 KeyError，不兜底。

    纯函数，不依赖 mcp SDK —— 测试在系统 Python 下跑，没装 mcp。

    派生规则（与 REA 的 annotationsFromEffects 对齐）：

      readOnlyHint    = 所有效应标志全 False
      destructiveHint = may_discard_data | executes_foreign_code | destroys_device_state
                        —— MCP 把 destructive 定义为「可能非增量地改变环境」。
                        关键是「非增量」：截图在设备上新增一个 png 是增量的，
                        卸载应用清掉数据不是。所以判定用 destroys_device_state
                        而不是 writes_to_device。
      idempotentHint  = idempotent
      openWorldHint   = launches_process | accesses_network
    """
    effects = _lookup_effects(name)
    active_non_idempotent = {k for k, v in effects.items() if v and k != "idempotent"}
    if not active_non_idempotent:
        return {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": effects.get("idempotent", True),
            "openWorldHint": False,
        }
    return {
        "readOnlyHint": False,
        "destructiveHint": bool(
            effects.get("may_discard_data")
            or effects.get("executes_foreign_code")
            or effects.get("destroys_device_state")
        ),
        "idempotentHint": effects.get("idempotent", True),
        "openWorldHint": bool(
            effects.get("launches_process") or effects.get("accesses_network")
        ),
    }


def annotations_for(name: str) -> Any:
    """包成 mcp.types.ToolAnnotations，供工具注册使用。

    mcp SDK 只在 uv 项目环境里可用，所以导入放在函数内 —— 测试与静态检查
    走 annotation_flags()，不需要装 SDK。
    """
    from mcp.types import ToolAnnotations

    # 逐字段构造：**annotation_flags() 展开会让 pyrefly 把 dict[str, bool]
    # 对到 ToolAnnotations 的每个参数上（含 title/icons），报 5 个类型错误。
    flags = annotation_flags(name)
    return ToolAnnotations(
        readOnlyHint=flags["readOnlyHint"],
        destructiveHint=flags["destructiveHint"],
        idempotentHint=flags["idempotentHint"],
        openWorldHint=flags["openWorldHint"],
    )


def effect_flags(name: str) -> frozenset[str]:
    """该工具声明为 True 的活跃效应名集合，供测试与自省使用。"""
    return frozenset(k for k, v in _lookup_effects(name).items() if v)


def tool_name_from_ast(node: Any) -> str:
    """从 AST 的 `@_tool()` 装饰器解析出公开工具名。

    `_tool()` 可以带显式名字（`@_tool("public_name")`），不带时用函数名。
    所有 AST 扫描器（效应表、输出 schema、接线图、审计覆盖）都走这个函数，
    否则一旦有工具名与函数名不一致，各扫描器会各解析各的，静默错位。

    工具名是公开 API 契约，函数名是实现细节 —— 允许两者不同，
    重命名任一侧都不该要求同步改另一侧。
    """
    decorators = getattr(node, "decorator_list", []) or []
    for dec in decorators:
        if not isinstance(dec, ast.Call):
            continue
        if getattr(dec.func, "id", "") != "_tool":
            continue
        if dec.args and isinstance(dec.args[0], ast.Constant):
            value = dec.args[0].value
            if isinstance(value, str) and value:
                return value
        for kw in dec.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                value = kw.value.value
                if isinstance(value, str) and value:
                    return value
    return getattr(node, "name", "")


def registered_tool_defs(tools_root: Path) -> list[tuple[str, str, str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """扫描 tools 包里所有 @_tool() 装饰的函数，返回注册清单。

    每项是 (tool_name, module_name, func_name, node)：

    - tool_name 经 `tool_name_from_ast()` 解析（显式名优先）
    - module_name 对单文件模块是文件名 stem；对包（如 android_mumu/）是包
      目录名 —— 与 `from reverselab_mcp.tools import <module>` 的名字一致
    - node 是装饰函数的 AST 节点，参数表 / 返回注解 / docstring 都能直接取

    2026-10-24 并源重构后，注册发生在各 tools 模块的实现函数上（见
    reverselab_mcp/registry.py），AST 扫描器不再解析入口脚本。所有扫描器
    共用这里 —— 各自实现清单提取会各自漂移，那是双登记的另一种形态。
    """
    results: list[tuple[str, str, str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for path in sorted(tools_root.rglob("*.py")):
        rel = path.relative_to(tools_root)
        module_name = rel.with_suffix("").parts[0]
        if module_name == "__init__":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not any(
                isinstance(d, ast.Call) and getattr(d.func, "id", "") == "_tool"
                for d in node.decorator_list
            ):
                continue
            results.append((tool_name_from_ast(node), module_name, node.name, node))
    results.sort(key=lambda item: (item[1], item[3].lineno))
    return results


EFFECTS: dict[str, dict[str, bool]] = load_inline_effects()
