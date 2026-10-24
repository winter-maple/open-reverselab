"""路径拼接必须净化或校验，不能直接把调用方给的段拼进白名单目录。

`ensure_child_path` / `ensure_under` 是白名单边界的唯一闸门，但它们是**被调用**
才生效的 —— 新增一处 `SOME_DIR / caller_value` 而不走闸门，边界就破了，且没有
任何现有测试会发现。

2026-10-12 报告记录过两次真实越界：`android_mumu._app_output_dir()` 的
`package_name`、`web_ctf` 的 wrapper 回退分支。两处都已修，但当时没有机制
阻止第三处出现。这条测试就是那个机制。

**已知局限（2026-10-13 外部审查确认，降级为 P2）**

这是 CI 防御性门禁，不是运行时防御层。现有 35 处拼接点运行期都有
`ensure_under` / `ensure_child_path` / `slug` 兜底，代码本身无越界风险。
门禁的短板在「新增代码时可能放行」：

  1. 局部变量穿透 —— `sub = user_param; SOME_DIR / sub` 判为通过
  2. `_guarded_by_containment` 是函数级 —— 一次 `ensure_under` 放行整个函数
  3. 只拦 `BinOp(Div)` —— 不覆盖 `os.path.join` / `Path(DIR, ...)` / `DIR.joinpath(...)`

修 1 需要数据流分析，修 3 容易误报。中期按「默认拒绝」重构：段只允许是
常量、大写配置名、显式 `slug()`/`relative_to()`、或紧邻赋值的 `var = slug(...)`，
其余一律拦截并要求登记例外。

判定规则 —— 对 `*_DIR / <非常量段>` 的拼接，满足任一条即通过：

  1. 段经过 `slug()` 净化（`slug(x)` 或 `slug(x) if ... else slug(y)`）
  2. 拼接结果在附近被 `ensure_under(...)` / `ensure_child_path(...)` 校验过
  3. 段来自 `relative_to()`（只可能是白名单内的相对路径，不可能向上逃逸）
  4. 在显式例外表里，写明理由

config.py 只做静态目录定义，不接调用方输入，整体豁免。
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
PKG_ROOT = MCP_ROOT / "reverselab_mcp"
sys.path.insert(0, str(MCP_ROOT))


# 允许的例外：写明为什么这一处不需要净化或校验。
# 键是 "<文件>:<行号>"，行号变了条目就会变成 stale 并让测试失败 —— 这是刻意的，
# 强制复查而不是让例外表默默漂移。
ALLOWED_EXCEPTIONS: dict[str, str] = {
    # 2026-10-24 并源重构插入 import/docstring 后行号整体漂移，逐处复查重锚。
    "tools/toolbox.py:61": "局部变量穿透的已知局限：exe_name 由 allowlist 工具名派生（.exe 后缀），调用方无法影响",
    "tools/toolbox.py:65": "段是 ghidraRun.bat/ghidraRun 二选一的常量，调用方无法影响",
    "tools/unpack_intake.py:139": "safe_subdir 已过 slug() 净化，是局部变量（穿透是已知局限）",
    "tools/crypto_unpack.py:139": "mode 已在函数入口白名单校验为 crypto/unpack/both",
    "tools/toolbox.py:239": "source_log 来自 _resolve_procmon_log，已 ensure_under 校验",
}


def _is_whitelist_dir(name: str) -> bool:
    return name.endswith("_DIR") or name.endswith("_ROOT")


def _call_name(node: ast.expr) -> str:
    func = getattr(node, "func", None)
    if func is None:
        return ""
    return getattr(func, "id", "") or getattr(func, "attr", "")


def _segment_is_sanitized(node: ast.expr, params: frozenset[str]) -> bool:
    """段是否不会因调用方输入而逃逸。

    三条通过路径：

      * 整个段是 slug(...) 或 x.relative_to(...)
      * f-string 里每个插值要么是 slug()/relative_to()，要么是**非参数名**
        （局部变量、模块常量 —— 调用方影响不到）
      * 三元表达式两侧都通过

    含调用方参数且未净化的段会被判为不安全，交给例外表或包含性校验兜底。
    """
    if isinstance(node, ast.Call):
        return _call_name(node) in {"slug", "relative_to"}
    if isinstance(node, ast.IfExp):
        return _segment_is_sanitized(node.body, params) and _segment_is_sanitized(
            node.orelse, params
        )
    if isinstance(node, ast.JoinedStr):
        for value in node.values:
            if not isinstance(value, ast.FormattedValue):
                continue  # 字面量
            inner = value.value
            if isinstance(inner, ast.Call):
                if _call_name(inner) in {"slug", "relative_to", "_stamp"}:
                    continue
                return False
            if isinstance(inner, ast.Name) and inner.id in params:
                return False  # 参数名直接进段且没净化
            # 属性访问、非参数名：调用方影响不到
        return True
    if isinstance(node, ast.Name):
        # 裸变量段：是参数就不安全
        return node.id not in params
    return False


def _guarded_by_containment(func: ast.FunctionDef, join_line: int) -> bool:
    """拼接所在函数里是否有 ensure_under / ensure_child_path 校验。

    只做函数级检查而非精确数据流 —— 这两个函数是本仓库唯一的边界闸门，
    一个函数里出现了就说明作者知道要校验。精确数据流分析不值当，而函数级
    检查已经能抓住「新写一个工具直接拼路径」这个真实场景。
    """
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            fname = getattr(node.func, "id", "") or getattr(node.func, "attr", "")
            if fname in {"ensure_under", "ensure_child_path"}:
                return True
    return False


def _caller_influenced_joins() -> list[tuple[str, int, str, ast.FunctionDef, ast.expr]]:
    """收集 `*_DIR / <非常量>` 的拼接点。"""
    found = []
    for path in sorted(PKG_ROOT.rglob("*.py")):
        if path.name == "config.py":
            continue
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for node in ast.walk(func):
                if not (
                    isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                ):
                    continue
                left = node.left
                lname = getattr(left, "id", "") or getattr(left, "attr", "")
                if not _is_whitelist_dir(lname):
                    continue
                right = node.right
                if isinstance(right, ast.Constant):
                    continue  # 常量段，调用方影响不到
                seg_name = (
                    getattr(right, "id", None)
                    or (getattr(right.func, "id", "") if isinstance(right, ast.Call) else None)
                    or type(right).__name__
                )
                found.append(
                    (
                        str(path.relative_to(PKG_ROOT)).replace("\\", "/"),
                        node.lineno,
                        str(seg_name),
                        func,
                        right,
                    )
                )
    return found


def test_no_unguarded_path_joins():
    """每个调用方可见的路径拼接都必须净化或校验。"""
    offenders = []
    for filename, lineno, seg_name, func, right in _caller_influenced_joins():
        key = f"{filename}:{lineno}"
        if key in ALLOWED_EXCEPTIONS:
            continue
        params = frozenset(
            a.arg for a in (*func.args.args, *func.args.kwonlyargs, *func.args.posonlyargs)
        )
        if _segment_is_sanitized(right, params):
            continue
        if _guarded_by_containment(func, lineno):
            continue
        offenders.append(f"{filename}:{lineno}  {func.name}() -> {seg_name}")

    assert not offenders, (
        "这些路径拼接既没净化段也没做包含性校验 —— 调用方传入 "
        "`..\\..\\evil` 就能越出白名单目录。\n"
        "修法：段过 slug()，或对结果调 ensure_under()/ensure_child_path()；"
        "确实不需要的话加进 ALLOWED_EXCEPTIONS 写明理由。\n  "
        + "\n  ".join(offenders)
    )


def test_exceptions_are_not_stale():
    """例外表里的条目必须仍然指向真实存在的拼接点。"""
    live_keys = {
        f"{filename}:{lineno}"
        for filename, lineno, _seg_name, _func, _right in _caller_influenced_joins()
    }
    stale = set(ALLOWED_EXCEPTIONS) - live_keys
    assert not stale, (
        f"例外表引用了已不存在的拼接点: {sorted(stale)}；"
        f"删掉它们，否则会掩盖后续改动"
    )


def test_exception_reasons_are_substantive():
    for key, reason in ALLOWED_EXCEPTIONS.items():
        assert len(reason) >= 6, f"{key} 的例外理由太短: {reason!r}"


def test_known_bad_patterns_stay_fixed():
    """回归：2026-10-12 报告里两处越界必须保持已修状态。

    2026-10-24 android_mumu 拆包后改为扫全部子模块（拼接点可能落在任何
    一个主题模块里）。
    """
    android_dir = PKG_ROOT / "tools" / "android_mumu"
    android = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(android_dir.rglob("*.py"))
    )
    assert "ensure_child_path(ANDROID_EXPORTS_DIR" in android, (
        "android_mumu._app_output_dir 必须走 ensure_child_path —— "
        "package_name 直接拼路径会让 `..\\..\\evil` 越出 exports/android"
    )

    web_ctf = (PKG_ROOT / "tools" / "web_ctf.py").read_text(encoding="utf-8")
    assert "_CMD_METACHARS" in web_ctf and "_reject_cmd_metachars" in web_ctf, (
        "web_ctf 的 cmd 回退分支必须拒绝 cmd.exe 元字符 —— "
        "subprocess 在 Windows 上不转义它们"
    )


def test_survey_finds_real_joins():
    """扫描逻辑本身不能退化成空集（否则测试永远通过）。"""
    joins = _caller_influenced_joins()
    assert len(joins) >= 10, (
        f"只扫到 {len(joins)} 处调用方可见的路径拼接，扫描逻辑可能坏了"
    )
