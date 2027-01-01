"""MCP 工具 profile 归属表 —— 单一事实来源。

2026-11-26 重构（Phase 2）：此前 `registry._is_tool_in_profile()` 靠工具名前缀元组
（`_ANDROID_PREFIXES` / `_PE_ONLY_PREFIXES` 等）做隐式归类，未命中任何前缀的工具会静默
落入 `core`（全 profile 加载）。现在与 `effects.py` 采用同一套显式声明式设计：

  - 每个已注册工具必须在此表声明所属 profile 集合
  - 缺条目在 `profiles_for()` / `is_tool_in_profile()` 处直接 `KeyError`，不兜底
  - `tests/test_mcp_tool_profiles.py` 强制键集合与 `@_tool()` 注册表完全相等

2026-12-17 Profile 瘦身：
  - `core`（`COMMON`）从 30 个压到 10 个，仅保留跨领域必需的只读路由/取证底座与 `import_sample`
  - 新增 `ops` profile 承接工作区写操作、样本库运维、Python 逆向库安装、工具箱与自省工具
  - `android` 收口为精简主力（MuMu + 6 个高层 recipe + Frida + JNI 静态/密码），
    原始细粒度 ADB 原子命令与二进制补丁工具归入 `android-full`

2027-01-02 `pe` Profile 瘦身（对齐 `android` / `android-full` 分层）：
  - `pe` 收口为精简主力（初筛、IDA/Ghidra 静态、原生二进制 Diff、混淆字符串、IOC/YARA/Sigma、调试/脱壳计划与 Case 账本）
  - 底层二进制/PE 补丁（`SHARED_PATCHING` + `patch_pe_bytes`/`pe_address_to_offset`）与宿主机实时 Procmon 抓取三件套归入 `pe-full`
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

from .effects import inline_decorator_kwarg, registered_tool_defs

_WARNED_UNKNOWN_PROFILES: set[str] = set()

VALID_PROFILES: frozenset[str] = frozenset(
    {"core", "ops", "ctf", "general", "pe", "pe-full", "android", "android-full"}
)

PROFILE_DESCRIPTIONS: dict[str, str] = {
    "core": "Minimal universal base: KB routing, file hashing, sample intake/list, evidence view, spill reader, tool graph",
    "ops": "Workspace/sample housekeeping, Python RE deps, toolbox launcher, and MCP self-audit",
    "ctf": "Web CTF, HTTP/SQLMap/Burp, plus PCAP and WASM native inspection",
    "general": "Cross-platform ELF/Go/Electron/.NET/PCAP/WASM/crypto analysis, native binary diff, obfuscated strings, and binary patching",
    "android": "Slim Android APK/JNI/Frida workflow: MuMu, 6 high-level recipes, Frida core, and native static/crypto",
    "pe": "Slim Windows PE/malware workflow: triage, IDA/Ghidra static, native binary diff, obfuscated strings, IOC/YARA/Sigma, plans, and workup",
    "pe-full": "Full Windows PE workflow including low-level binary/PE patching, Rizin asm/write, and live Procmon host capture",
    "android-full": "Full Android workflow including low-level raw ADB atomic wrappers and binary patching",
    "all": "All registered reverse_lab_tools without profile filtering",
}

# ── profile 组合预设 ────────────────────────────────────────────────
COMMON: frozenset[str] = VALID_PROFILES
OPS_ONLY: frozenset[str] = frozenset({"ops"})
INVESTIGATION_PROFILES: frozenset[str] = frozenset({"ctf", "general", "pe", "pe-full", "android", "android-full"})
SHARED_BINARY_ANALYSIS: frozenset[str] = frozenset({"pe", "pe-full", "general", "android", "android-full"})
SHARED_PATCHING: frozenset[str] = frozenset({"pe-full", "general", "android-full"})
PE_AND_GENERAL: frozenset[str] = frozenset({"pe", "pe-full", "general"})
PE_GENERAL_CTF: frozenset[str] = frozenset({"pe", "pe-full", "general", "ctf"})
CTF_AND_GENERAL: frozenset[str] = frozenset({"ctf", "general"})
GENERAL_AND_ANDROID: frozenset[str] = frozenset({"general", "android", "android-full"})
PE_CORE: frozenset[str] = frozenset({"pe", "pe-full"})
PE_ONLY: frozenset[str] = PE_CORE
PE_FULL_ONLY: frozenset[str] = frozenset({"pe-full"})
GENERAL_ONLY: frozenset[str] = frozenset({"general"})
ANDROID_CORE: frozenset[str] = frozenset({"android", "android-full"})
ANDROID_FULL_ONLY: frozenset[str] = frozenset({"android-full"})
CTF_ONLY: frozenset[str] = frozenset({"ctf"})

PROFILE_ALIASES: dict[str, str] = {
    "": "all",
    "all": "all",
    "full": "all",
    "minimal": "core",
    "core": "core",
    "ops": "ops",
    "admin": "ops",
    "housekeeping": "ops",
    "maintenance": "ops",
    "android": "android",
    "apk": "android",
    "apk-reverse": "android",
    "android-full": "android-full",
    "apk-full": "android-full",
    "pe": "pe",
    "pe-reverse": "pe",
    "windows": "pe",
    "pe-full": "pe-full",
    "pe-reverse-full": "pe-full",
    "windows-full": "pe-full",
    "general": "general",
    "ctf": "ctf",
    "web": "ctf",
    "ctf-website": "ctf",
}


# ── 逐工具 profile 归属（单一事实来源已收敛至各工具 @_tool(profiles=...) 内联声明）──
# `TOOL_PROFILES` 在下方由 `load_inline_profiles()` 从 AST 机械汇总导出。


def normalize_profile(profile: str) -> str:
    key = profile.strip().lower()
    return PROFILE_ALIASES.get(key, key)


_PROFILE_PRESETS: dict[str, frozenset[str]] = {
    "COMMON": COMMON,
    "OPS_ONLY": OPS_ONLY,
    "INVESTIGATION_PROFILES": INVESTIGATION_PROFILES,
    "SHARED_BINARY_ANALYSIS": SHARED_BINARY_ANALYSIS,
    "SHARED_PATCHING": SHARED_PATCHING,
    "PE_AND_GENERAL": PE_AND_GENERAL,
    "PE_GENERAL_CTF": PE_GENERAL_CTF,
    "CTF_AND_GENERAL": CTF_AND_GENERAL,
    "GENERAL_AND_ANDROID": GENERAL_AND_ANDROID,
    "PE_CORE": PE_CORE,
    "PE_ONLY": PE_ONLY,
    "PE_FULL_ONLY": PE_FULL_ONLY,
    "GENERAL_ONLY": GENERAL_ONLY,
    "ANDROID_CORE": ANDROID_CORE,
    "ANDROID_FULL_ONLY": ANDROID_FULL_ONLY,
    "CTF_ONLY": CTF_ONLY,
}


def _validate_profile_set(profiles: frozenset[str], context: str) -> frozenset[str]:
    if not profiles:
        raise ValueError(f"{context}: profile set must not be empty")
    unknown = sorted(profiles - VALID_PROFILES)
    if unknown:
        raise ValueError(
            f"{context}: unknown profile(s) {unknown}; valid profiles: {sorted(VALID_PROFILES)}"
        )
    return profiles


def _eval_profile_expr(expr: ast.expr) -> frozenset[str]:
    """Evaluate a restricted AST expression for `@_tool(profiles=...)` without executing tool code."""
    if isinstance(expr, ast.Name):
        if expr.id not in _PROFILE_PRESETS:
            raise ValueError(f"unknown profile preset {expr.id!r}")
        return _validate_profile_set(_PROFILE_PRESETS[expr.id], f"preset {expr.id!r}")
    if isinstance(expr, ast.Set):
        items: set[str] = set()
        for elt in expr.elts:
            if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
                raise ValueError(f"profile element must be a string literal, got {ast.dump(elt)}")
            items.add(elt.value)
        return _validate_profile_set(frozenset(items), "inline profile set")
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "frozenset"
        and len(expr.args) == 1
        and isinstance(expr.args[0], (ast.Set, ast.List, ast.Tuple))
    ):
        names: set[str] = set()
        for elt in expr.args[0].elts:
            if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
                raise ValueError(f"profile element must be a string literal, got {ast.dump(elt)}")
            names.add(elt.value)
        return _validate_profile_set(frozenset(names), "inline profile frozenset")
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return _validate_profile_set(
            _eval_profile_expr(expr.left) | _eval_profile_expr(expr.right),
            "profile union",
        )
    raise ValueError(f"unsupported profile expression: {ast.dump(expr)}")


def load_inline_profiles(tools_root: Path | None = None) -> dict[str, frozenset[str]]:
    """Collect `@_tool(profiles=...)` declarations from AST across `reverselab_mcp/tools/`."""
    target_dir = tools_root or (Path(__file__).resolve().parent / "tools")
    collected: dict[str, frozenset[str]] = {}
    for tool_name, _mod, _fn, node in registered_tool_defs(target_dir):
        expr = inline_decorator_kwarg(node, "profiles")
        if expr is not None:
            collected[tool_name] = _eval_profile_expr(expr)
    return collected


TOOL_PROFILES: dict[str, frozenset[str]] = load_inline_profiles()


_INLINE_PROFILES: dict[str, frozenset[str]] = {}


def register_inline_profiles(tool_name: str, profiles: frozenset[str]) -> None:
    """Register inline profile memberships supplied directly on `@_tool(profiles=...)`."""
    _INLINE_PROFILES[tool_name] = _validate_profile_set(frozenset(profiles), f"tool {tool_name!r}")


def profiles_for(tool_name: str) -> frozenset[str]:
    """返回工具声明的 profile 集合；未登记的工具直接抛 KeyError。"""
    if tool_name in _INLINE_PROFILES:
        return _INLINE_PROFILES[tool_name]
    return TOOL_PROFILES[tool_name]


def is_tool_in_profile(tool_name: str, profile: str) -> bool:
    """判断工具是否属于指定 profile；未知工具直接 KeyError，防止静默泄漏进 core。"""
    declared = profiles_for(tool_name)
    canonical = normalize_profile(profile)
    if canonical == "all":
        return True
    if canonical not in VALID_PROFILES:
        if canonical not in _WARNED_UNKNOWN_PROFILES:
            _WARNED_UNKNOWN_PROFILES.add(canonical)
            print(
                f"[reverse_lab_tools] WARNING: unknown MCP profile {profile!r}; "
                f"falling back to 'core' (fail-closed). Valid: {', '.join(sorted(VALID_PROFILES))}, all",
                file=sys.stderr,
                flush=True,
            )
        return "core" in declared
    return canonical in declared
