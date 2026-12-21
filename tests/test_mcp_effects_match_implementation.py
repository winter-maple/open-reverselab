"""效应表的内容必须与实现一致，不只是结构完整。

`test_mcp_tool_effects.py` 守的是「每个工具都有条目、注解等于派生值」——
结构完整性。它保证不了**填得对不对**：把 `android_app_baseline` 标成只读，
结构测试照样通过。

这条测试补上内容校验：扫描每个工具的实现体，找出它真正调用了什么，
与 `EFFECTS` 的声明比对。

2026-10-13 首次运行就抓到 4 条真错误：

  * `android_app_baseline` 标成 WRITES_ARTIFACT_WITH_PROCESS，
    实际内部调 `android_install_apk` + `android_start_package` —— 它会装包起进程
  * `rizin_assemble_bytes` 标成 READ_ONLY，实际起 `rz-asm` 子进程
  * `toolbox_version` 标成 READ_ONLY，实际起 `<tool> --version`
  * `procmon_export_csv` 漏了 `may_discard_data` ——
    `terminate_when_done` 默认 True，会关掉用户已开的 Procmon

判定用「调用图 + 精确子串」而非模糊匹配，避免误报：
扫的是 AST 里的真实 Call 节点和被调函数名，不是文本里随便出现的
"install" 字样（`install_status` 里的 "install" 不是装包）。
"""

from __future__ import annotations

import ast
import sys
from functools import lru_cache, cache
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
TOOLS_DIR = MCP_ROOT / "reverselab_mcp" / "tools"
PKG = MCP_ROOT / "reverselab_mcp"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.effects import EFFECTS, registered_tool_defs  # noqa: E402


# 已知会误导判定的模式：这些是「读」而不是「写/改」。
# 例如 list_samples 会 mkdir 自己即将扫描的目录，是幂等的目录创建。
IDEMPOTENT_MKDIR_ALLOWED = {
    "list_samples",
    "ghidra_summary_list",
    "list_generated_artifacts",
    "toolbox_list",
    "kb_catalog",
    "android_list_packages",
    "android_adb_devices",
    "android_mumu_instance_info",
}

# 工具 -> 实现模块.函数
# 2026-10-24 并源后注册就在实现函数上，扫描 tools 包即得映射，不再解析入口。
@lru_cache(maxsize=1)
def _tool_impls() -> dict[str, str]:
    return {
        tool: f"{module}.{func}"
        for tool, module, func, _node in registered_tool_defs(TOOLS_DIR)
    }


@lru_cache(maxsize=1)
def _module_sources() -> dict[str, str]:
    """模块名 -> 源码。包目录（如 android_mumu/）拼接全部子模块：

    调用图展开按「模块 = 一个源码串」工作，拼接后函数名索引与同模块
    递归展开的语义不变 —— 拆包不削弱这条门禁。
    """
    sources: dict[str, str] = {}
    for entry in TOOLS_DIR.iterdir():
        if entry.is_file() and entry.suffix == ".py":
            sources[entry.stem] = entry.read_text(encoding="utf-8")
        elif entry.is_dir():
            sources[entry.name] = "\n\n".join(
                p.read_text(encoding="utf-8") for p in sorted(entry.rglob("*.py"))
            )
    return sources


_VALID_OPEN_MODE_CHARS = frozenset("rwxabt+U")
_WRITE_OPEN_MODE_CHARS = frozenset("wax+")


def _extract_write_open_mode(node: ast.Call) -> bool:
    """Return True if `node` calls `open(...)` / `io.open(...)` / `Path.open(...)` with a write/append/update mode."""
    mode_val: str | None = None
    for kw in node.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            mode_val = kw.value.value
            break
    if mode_val is None:
        func = node.func
        mode_arg: ast.expr | None = None
        if isinstance(func, ast.Name) and func.id == "open":
            mode_arg = node.args[1] if len(node.args) >= 2 else None
        elif (
            isinstance(func, ast.Attribute)
            and func.attr == "open"
            and isinstance(func.value, ast.Name)
            and func.value.id == "io"
        ):
            mode_arg = node.args[1] if len(node.args) >= 2 else None
        elif isinstance(func, ast.Attribute) and func.attr == "open":
            # Path.open(mode="r", ...) takes mode as its first positional arg; exclude opener.open(url)
            if not (isinstance(func.value, ast.Name) and func.value.id == "opener"):
                mode_arg = node.args[0] if node.args else None
        if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
            mode_val = mode_arg.value
    if not mode_val or len(mode_val) > 4:
        return False
    return set(mode_val) <= _VALID_OPEN_MODE_CHARS and bool(set(mode_val) & _WRITE_OPEN_MODE_CHARS)


@cache
def _call_names(body: str) -> frozenset[str]:
    """函数体里出现的所有被调函数名，裸名与限定名都收。

    `os.remove(x)` 同时产出 `"remove"`（叶子属性名）与 `"os.remove"`（限定名）。
    只取叶子会让标记集里的限定名永远匹配不上 —— 2026-10-13 外部审查发现：
    WRITE_CALLS 里写了 `os.remove` / `shutil.move` / `shutil.copy` / `shutil.rmtree`，
    但提取逻辑只给裸名，而这几个裸名已从集合里删掉（消除 `order.remove(x)`
    这类列表方法误报），交集恒为空 —— 写文件的检测静默失效。
    """
    names: set[str] = set()
    try:
        tree = ast.parse(body)
    except SyntaxError:
        return frozenset()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            names.add(func.id)
        elif isinstance(func, ast.Attribute):
            names.add(func.attr)
            # 前缀是名字时补限定名（os.remove / shutil.move / Path.unlink / opener.open）
            if isinstance(func.value, ast.Name):
                names.add(f"{func.value.id}.{func.attr}")
            # 前缀也是属性时再补一层（shutil.os.remove 这类不常见，但顺手）
            elif isinstance(func.value, ast.Attribute):
                inner = func.value
                if isinstance(inner.value, ast.Name):
                    names.add(f"{inner.value.id}.{inner.attr}.{func.attr}")
        if _extract_write_open_mode(node):
            names.add("open_write")
    return frozenset(names)


# 每个模块只 parse 一次，建成「函数名 -> 源码」索引。
# 不缓存的话 _source_of 会在递归展开里被调用上千次，每条都重新 parse
# 整个模块（实测让整套测试从 15s 涨到 126s）。
@cache
def _function_index(module_src: str) -> dict[str, str]:
    try:
        tree = ast.parse(module_src)
    except SyntaxError:
        return {}
    index: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            segment = ast.get_source_segment(module_src, node)
            if segment is not None:
                index.setdefault(node.name, segment)
    return index


def _source_of(module_src: str, func_name: str) -> str:
    return _function_index(module_src).get(func_name, "")


# 会起进程的调用名（精确，不做子串匹配）
PROCESS_CALLS = {
    "run",
    "check_tool",
    "_shell",
    "_adb",
    "_run",
    "Popen",
    "call",
    "check_output",
    "spawn",
    "run_component",
}

# 会写文件的调用名。
# 刻意不含裸 "remove" / "move" / "copy" —— `order.remove(x)`、`items.move()`
# 这类列表方法到处都是，把方法名当函数名匹配会误报（实测 android_list_packages
# 因 `order.remove(preferred)` 被判成写文件）。只认明确指向文件系统的名字。
WRITE_CALLS = {
    "write_text",
    "write_bytes",
    "mkdir",
    "copy2",
    "copytree",
    "rmtree",
    "safe_rmtree",
    "unlink",
    "os.remove",
    "shutil.move",
    "shutil.copy",
    "shutil.rmtree",
    "open_write",
}

# 会联网的调用名。
# 刻意不含裸 "get"/"post"/"request" —— dict.get()、params.get() 到处都是，
# 匹配它们会让扫描器对 30 多个只读工具误报。
# 也刻意不含裸 "socket" —— `_tcp_open` 用 socket 探 adb 端口的本地连通性，
# 是 loopback 检查而非外部网络访问（adb 本身走本地 127.0.0.1:16384）。
# 真需要判定外部网络时按调用名精确匹配具体客户端（含 urllib.request.build_opener / opener.open）。
NETWORK_CALLS = {
    "urlopen",
    "urlretrieve",
    "build_opener",
    "opener.open",
    "HTTPConnection",
    "HTTPSConnection",
}

# 会在设备上**写**的调用名（本仓库内部工具名）。
# 2026-10-13 外部审查：pull 类工具设备侧只读，调用它们不应要求上游声明
# writes_to_device —— 此前把它们留在这个集合里是自相矛盾的（既认定只读，
# 又拿它们当"会写设备"的证据）。挪到 DEVICE_READ_CALLS。
DEVICE_WRITE_CALLS = {
    "android_install_apk",
    "android_uninstall_package",
    "android_start_package",
    "android_force_stop",
    "android_push_file",
    "android_clear_logcat",
    "android_capture_screenshot",
}

# 只从设备读的调用名。调用它们不影响上游的设备写声明。
DEVICE_READ_CALLS = {
    "android_pull_file",
    "android_pull_package_apk",
    "android_package_fs_recipe",
}

# 会执行外部代码的调用名
FOREIGN_CALLS = {
    "create_script",
    "load_script",
}


@cache
def _transitive_calls_cached(module_src: str, func_name: str, depth: int) -> frozenset[str]:
    return frozenset(_transitive_calls(module_src, func_name, depth))


@cache
def _module_cross_imports(module_src: str) -> dict[str, tuple[str, str]]:
    """提取同包相对导入 `from .mod import fn [as alias]` -> {local_name: (mod, fn)}。"""
    mapping: dict[str, tuple[str, str]] = {}
    try:
        tree = ast.parse(module_src)
    except SyntaxError:
        return mapping
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level >= 1 and node.module:
            target_mod = node.module.split(".")[0]
            for alias in node.names:
                local = alias.asname or alias.name
                mapping[local] = (target_mod, alias.name)
    return mapping


def _transitive_calls(
    module_src: str,
    func_name: str,
    depth: int = 3,
    *,
    sources: dict[str, str] | None = None,
    module_name: str = "",
) -> set[str]:
    """函数体 + 它调用的同模块/跨模块工具函数的调用名（有限深度）。

    同时追踪同模块调用、`other_mod.func()` 限定调用与 `from .other_mod import func`
    跨模块导入，避免工具经由 `triage.triage_pe()` / `triage.rizin_imports()` 间接启子进程时
    逃过效应核验。
    """
    names: set[str] = set()
    if sources is None or not module_name:
        visited_local: set[str] = {func_name}
        frontier_local = {func_name}
        for _ in range(depth + 1):
            next_frontier: set[str] = set()
            for name in frontier_local:
                body = _source_of(module_src, name)
                if not body:
                    continue
                calls = _call_names(body)
                names |= calls
                for call in calls:
                    if call not in visited_local and _source_of(module_src, call):
                        next_frontier.add(call)
            visited_local |= next_frontier
            frontier_local = next_frontier
            if not frontier_local:
                break
        return names

    visited: set[tuple[str, str]] = {(module_name, func_name)}
    frontier: set[tuple[str, str]] = {(module_name, func_name)}
    for _ in range(depth + 1):
        next_pairs: set[tuple[str, str]] = set()
        for cur_mod, cur_func in frontier:
            cur_src = sources.get(cur_mod, "")
            body = _source_of(cur_src, cur_func)
            if not body:
                continue
            calls = _call_names(body)
            names |= calls
            cross_imports = _module_cross_imports(cur_src)
            for call in calls:
                if "." in call:
                    prefix, _, attr = call.partition(".")
                    if prefix in sources and (prefix, attr) not in visited and _source_of(sources[prefix], attr):
                        next_pairs.add((prefix, attr))
                else:
                    if (cur_mod, call) not in visited and _source_of(cur_src, call):
                        next_pairs.add((cur_mod, call))
                    elif call in cross_imports:
                        tgt_mod, tgt_fn = cross_imports[call]
                        if (
                            tgt_mod in sources
                            and (tgt_mod, tgt_fn) not in visited
                            and _source_of(sources[tgt_mod], tgt_fn)
                        ):
                            next_pairs.add((tgt_mod, tgt_fn))
        visited |= next_pairs
        frontier = next_pairs
        if not frontier:
            break
    return names


def _report(flag: str, calls: set[str], markers: set[str]) -> str:
    hits = sorted(calls & markers)
    return f"{flag}({', '.join(hits)})" if hits else ""


def test_declared_effects_cover_implementation_calls():
    """每个工具声明的效应必须覆盖它实际调用的能力。"""
    impls = _tool_impls()
    sources = _module_sources()
    missing: dict[str, list[str]] = {}

    for tool, target in sorted(impls.items()):
        mod, _, func = target.partition(".")
        src = sources.get(mod, "")
        if not src or not func:
            continue
        calls = _transitive_calls(src, func, sources=sources, module_name=mod)
        declared = EFFECTS.get(tool, {})
        gaps = []

        if not declared.get("launches_process"):
            gap = _report("launches_process", calls, PROCESS_CALLS)
            if gap:
                gaps.append(gap)

        if not declared.get("writes_filesystem"):
            gap = _report("writes_filesystem", calls, WRITE_CALLS)
            # 幂等的目录创建不算写：工具需要 mkdir 才能返回空清单
            if gap and tool in IDEMPOTENT_MKDIR_ALLOWED and calls & WRITE_CALLS <= {"mkdir"}:
                gap = ""
            if gap:
                gaps.append(gap)

        if not declared.get("accesses_network"):
            gap = _report("accesses_network", calls, NETWORK_CALLS)
            if gap:
                gaps.append(gap)

        if not (declared.get("writes_to_device") or declared.get("destroys_device_state")):
            gap = _report("writes_to_device", calls, DEVICE_WRITE_CALLS)
            if gap:
                gaps.append(gap)

        if not declared.get("executes_foreign_code"):
            gap = _report("executes_foreign_code", calls, FOREIGN_CALLS)
            if gap:
                gaps.append(gap)

        if gaps:
            missing[tool] = gaps

    assert not missing, (
        "这些工具的实现调用了未声明的能力 —— 注解会误导宿主 agent 的自动批决策:\n  "
        + "\n  ".join(f"{t}: {', '.join(g)}" for t, g in missing.items())
    )


def test_idempotent_mkdir_allowlist_is_not_stale():
    """白名单里的工具必须真的存在且真的只做 mkdir。"""
    impls = _tool_impls()
    sources = _module_sources()
    stale = set(IDEMPOTENT_MKDIR_ALLOWED) - set(impls)
    assert not stale, f"白名单引用了不存在的工具: {sorted(stale)}"

    for tool in sorted(IDEMPOTENT_MKDIR_ALLOWED):
        target = impls[tool]
        mod, _, func = target.partition(".")
        calls = _transitive_calls(sources.get(mod, ""), func)
        writes = calls & WRITE_CALLS
        assert writes <= {"mkdir"}, (
            f"{tool} 在白名单里但做了 mkdir 之外的写操作: {sorted(writes - {'mkdir'})}"
        )


# adb 子命令里会改变设备状态的。`pull`/`screencap` 看似只读，实际都会在设备上
# 落文件（/sdcard/Download/…），所以算设备变更。
ADB_DEVICE_SUBCOMMANDS = {
    "install", "uninstall", "push", "pull", "shell", "logcat", "screencap",
    "reboot", "remount", "sync", "start", "stop", "am", "pm",
}

# 设备端会改状态的 shell 命令（在 _shell("...") 的字面量里找）
DEVICE_SHELL_MARKERS = {
    "logcat -c", "screencap", "pm install", "pm uninstall", "am start",
    "am force-stop", "force-stop", "push",
}


def _touches_device(module_src: str, func_name: str, calls: set[str]) -> bool:
    """工具是否真的改动了设备。

    判定路径：

      * 调用了本仓库里明确的设备操作工具（android_install_apk 等）
      * 调用了 `_adb` / `_shell` / `_pull_via_mumu_shell`，且出现设备变更标记
      * 通过 `threading.Thread(target=...)` 间接调用 —— frida-server 部署就是
        这个形状，真正的设备操作在 worker 里，静态展开看不到

    展开深度取 3 层，够覆盖 helper → worker → 实际 adb 调用这条链。
    """
    if calls & DEVICE_WRITE_CALLS:
        return True
    # 只读的 pull 类不算"碰设备"—— 它们不改变设备状态
    if calls & DEVICE_READ_CALLS:
        pass

    body = _source_of(module_src, func_name)
    if not body:
        return False

    # 展开 helper 与线程 worker
    seen = {func_name}
    frontier = list(_call_names(body))
    for _ in range(3):
        next_frontier = []
        for helper in frontier:
            if helper in seen:
                continue
            seen.add(helper)
            helper_body = _source_of(module_src, helper)
            if not helper_body:
                continue
            body += "\n" + helper_body
            next_frontier.extend(_call_names(helper_body))
        frontier = next_frontier
        if not frontier:
            break

    if "_adb(" in body or "_shell(" in body or "_pull_via_mumu_shell(" in body:
        lowered = body.lower()
        if any(m in lowered for m in DEVICE_SHELL_MARKERS):
            return True
        for sub in ADB_DEVICE_SUBCOMMANDS:
            if f'"{sub}"' in body or f"'{sub}'" in body:
                return True

    # 设备端路径常量：出现 /data/local/tmp、/sdcard 这类目标即说明在操作设备
    if "/data/local/tmp" in body or "/sdcard" in body:
        return True

    # Frida 的设备 API：spawn/attach/resume 都作用在设备上的目标进程
    if "frida.get_device_manager(" in body:
        if any(m in body for m in (".spawn(", ".attach(", ".resume(", ".kill(")):
            return True

    return False


def test_no_tool_declares_device_mutation_without_doing_it():
    """反向检查：声明 mutates_device 的工具必须真的碰设备。

    防止把「只是查一下设备状态」的工具标成 destructive，
    那会让 agent 对只读查询也要求人工确认。

    实测（2026-10-13）这条检查对全部 android 工具都成立 ——
    包括 pull/screencap 这类看似只读的：它们会在设备上落文件。
    """
    impls = _tool_impls()
    sources = _module_sources()
    over_declared = []
    for tool, declared in EFFECTS.items():
        if not (declared.get("writes_to_device") or declared.get("destroys_device_state")):
            continue
        target = impls.get(tool)
        if not target:
            continue
        mod, _, func = target.partition(".")
        src = sources.get(mod, "")
        calls = _transitive_calls(src, func, sources=sources, module_name=mod)
        if _touches_device(src, func, calls):
            continue
        over_declared.append(tool)

    assert not over_declared, (
        f"这些工具声明了 mutates_device 但静态扫描没找到设备操作，"
        f"可能是过度声明（会让只读查询也被要求确认）: {sorted(over_declared)}"
    )


def test_effect_gaps_survey_is_not_empty():
    """扫描逻辑本身不能退化成空集。"""
    impls = _tool_impls()
    sources = _module_sources()
    total_calls = 0
    for _tool_name, target in impls.items():
        mod, _, func = target.partition(".")
        total_calls += len(_transitive_calls(sources.get(mod, ""), func))
    assert total_calls > 500, (
        f"只扫到 {total_calls} 个调用名，调用图解析可能坏了"
    )


# ── 标记集与提取逻辑必须匹配 ─────────────────────────────────────────
# 2026-10-13 外部审查：WRITE_CALLS 里写了 `os.remove` / `shutil.move` 等限定名，
# 但 `_call_names` 只提取叶子属性名（`remove`），而那批裸名已为消除列表方法
# 误报被删掉 —— 交集恒为空，写文件的检测静默失效。这类「标记集与提取逻辑
# 不匹配」的 bug 不会让任何测试变红，只会让门禁变成摆设。


def test_qualified_markers_are_actually_producible():
    """标记集里每个带点的限定名，都必须能被 `_call_names` 提取出来。

    否则那条标记永远不会命中 —— 门禁静默失效，且测试全绿。
    """
    sample = "def f():\n    os.remove('a')\n    shutil.move('a','b')\n    Path('x').unlink()\n"
    produced = _call_names(sample)

    unreachable = []
    for marker in sorted(PROCESS_CALLS | WRITE_CALLS | NETWORK_CALLS):
        if "." not in marker:
            continue
        # 用标记名构造一个调用，看提取器能否产出它
        head, _, tail = marker.partition(".")
        probe = f"def f():\n    {head}.{tail}('x')\n"
        if marker not in _call_names(probe):
            unreachable.append(marker)

    assert not unreachable, (
        f"这些限定名标记永远匹配不上（提取器只给裸名）: {unreachable}"
    )
    # 反向：确认提取器确实产出裸名与限定名两种形式
    assert "remove" in produced and "os.remove" in produced


def test_bare_method_names_do_not_leak_into_write_markers():
    """列表/字典方法名不能出现在写文件标记集里。

    `order.remove(x)`、`items.copy()` 这类调用遍地都是，把它们当文件操作
    会让扫描器对只读工具大面积误报。
    """
    for dangerous in ("remove", "move", "copy", "pop", "clear", "update", "add"):
        assert dangerous not in WRITE_CALLS, (
            f"WRITE_CALLS 含裸方法名 {dangerous!r} —— 会和 list/dict 方法冲突"
        )


def test_order_remove_is_not_flagged_as_write():
    """具体回归：`order.remove(preferred)` 不得被判成文件删除。"""
    probe = "def f():\n    order.remove(preferred)\n"
    assert not (_call_names(probe) & WRITE_CALLS), (
        "列表方法 remove 被误判为写文件"
    )


def test_os_remove_is_flagged_as_write():
    """具体回归：`os.remove(path)` 必须被判成文件删除。"""
    probe = "def f():\n    os.remove(path)\n"
    assert _call_names(probe) & WRITE_CALLS, (
        "os.remove 未被识别为写文件 —— 标记集与提取器又不匹配了"
    )


def test_open_write_modes_and_safe_rmtree_are_flagged_while_reads_are_not():
    """写模式 open(...) / Path.open(...) 与 safe_rmtree 必须命中 WRITE_CALLS，只读 open 不得误报。"""
    for snippet in (
        "def f(p):\n    open(p, 'w')\n",
        "def f(p):\n    open(p, 'r+b')\n",
        "def f(p):\n    open(p, mode='wb')\n",
        "def f(p):\n    open(p, 'a', encoding='utf-8')\n",
        "def f(p):\n    p.open('r+b')\n",
        "def f(p):\n    p.open(mode='w')\n",
        "def f(p):\n    safe_rmtree(p)\n",
    ):
        assert _call_names(snippet) & WRITE_CALLS, f"未能识别写操作: {snippet}"

    for read_snippet in (
        "def f(p):\n    open(p, 'rb')\n",
        "def f(p):\n    open(p, encoding='utf-8')\n",
        "def f(p):\n    p.open('r', encoding='utf-8')\n",
        "def f(opener):\n    opener.open('https://example.test/w')\n",
    ):
        assert not (_call_names(read_snippet) & WRITE_CALLS), f"只读/网络调用被误判为写文件: {read_snippet}"


def test_network_and_write_markers_hit_real_tool_implementations():
    """防止 NETWORK_CALLS / open_write / safe_rmtree 再次退化为 0% 命中的死规则。"""
    impls = _tool_impls()
    sources = _module_sources()
    network_hits: list[str] = []
    open_write_hits: list[str] = []
    safe_rmtree_hits: list[str] = []

    for tool, target in impls.items():
        mod, _, func = target.partition(".")
        calls = _transitive_calls(sources.get(mod, ""), func, sources=sources, module_name=mod)
        if calls & NETWORK_CALLS:
            network_hits.append(tool)
        if "open_write" in calls:
            open_write_hits.append(tool)
        if "safe_rmtree" in calls:
            safe_rmtree_hits.append(tool)

    assert "http_probe" in network_hits and "mcp_update_audit" in network_hits, (
        f"NETWORK_CALLS 未命中真实 HTTP 工具（当前命中={network_hits}）"
    )
    assert "patch_bytes" in open_write_hits, (
        f"open_write 未命中真实写模式 open 工具（当前命中={open_write_hits}）"
    )
    assert "workspace_delete_artifact" in safe_rmtree_hits, (
        f"safe_rmtree 未命中真实目录删除工具（当前命中={safe_rmtree_hits}）"
    )
