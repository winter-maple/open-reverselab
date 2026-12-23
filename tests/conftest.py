from __future__ import annotations

import atexit
import getpass
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MCP_PKG_ROOT = ROOT


def _default_pytest_root_inaccessible() -> bool:
    """Detect broken Windows %TEMP%/pytest-of-<user> ACLs (WinError 5) without touching REVERSE_ROOT."""
    if os.environ.get("PYTEST_DEBUG_TEMPROOT"):
        return False
    try:
        user = getpass.getuser() or "unknown"
    except Exception:
        user = "unknown"
    default_root = Path(tempfile.gettempdir()).resolve() / f"pytest-of-{user}"
    if not default_root.exists():
        return False
    try:
        with os.scandir(default_root):
            pass
        return False
    except OSError:
        return True


def pytest_configure(config: pytest.Config) -> None:
    """Fall back to a per-process external temp root if %TEMP%/pytest-of-<user> is inaccessible.

    Keeps tmp_path outside REVERSE_ROOT (so ALLOWED_ROOTS isolation bugs are never masked)
    and isolated per process (so concurrent pytest runs never collide).
    """
    if getattr(config.option, "basetemp", None):
        return
    if not _default_pytest_root_inaccessible():
        return
    fallback = Path(tempfile.mkdtemp(prefix="reverselab-pytest-"))
    os.environ["PYTEST_DEBUG_TEMPROOT"] = str(fallback)

    def _cleanup_fallback() -> None:
        try:
            from reverselab_core.winlinks import safe_rmtree

            safe_rmtree(fallback)
        except Exception:
            shutil.rmtree(fallback, ignore_errors=True)

    atexit.register(_cleanup_fallback)
    config.add_cleanup(_cleanup_fallback)


@pytest.fixture(autouse=True)
def _isolate_mcp_state(tmp_path, monkeypatch):
    """Redirect MCP audit log, evidence ledger, spill dir & profile state to tmp_path."""
    from reverselab_mcp import audit, effects, evidence_ledger, profiles, registry, utils

    monkeypatch.setattr(audit, "AUDIT_LOG", tmp_path / "mutation_audit.jsonl")
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(utils, "_SPILL_ROOT_FALLBACK", tmp_path / "spill_root")
    monkeypatch.setattr(registry, "LOCAL_PROFILE_FILE", tmp_path / "mcp-profile")
    monkeypatch.delenv("REVERSELAB_MCP_PROFILE", raising=False)
    saved_regs = list(registry._REGISTRATIONS)
    saved_names = list(registry._ALL_TOOL_NAMES)
    saved_inline_effects = dict(effects._INLINE_EFFECTS)
    saved_inline_profiles = dict(profiles._INLINE_PROFILES)
    saved_mcp = registry._mcp_instance
    saved_mcp_profile = registry._mcp_profile
    saved_profile = registry._ACTIVE_PROFILE
    registry._ACTIVE_PROFILE = "all"
    try:
        yield
    finally:
        # Preserve real tool registrations loaded lazily via `import reverselab_mcp.tools.*`
        # during a test (Python caches sys.modules so wiping them would lose them for later tests),
        # while still stripping synthetic test-only registrations (e.g. `_probe_*`).
        real_new_regs = [
            reg
            for reg in registry._REGISTRATIONS
            if reg not in saved_regs
            and getattr(reg.func, "__module__", "").startswith("reverselab_mcp.tools.")
        ]
        real_new_names = [reg.tool_name for reg in real_new_regs if not reg.tool_name.startswith("_")]
        real_new_name_set = {reg.tool_name for reg in real_new_regs}
        real_new_effects = {
            k: v for k, v in effects._INLINE_EFFECTS.items() if k in real_new_name_set
        }
        real_new_profiles = {
            k: v for k, v in profiles._INLINE_PROFILES.items() if k in real_new_name_set
        }
        registry._REGISTRATIONS[:] = saved_regs + real_new_regs
        registry._ALL_TOOL_NAMES[:] = list(dict.fromkeys([*saved_names, *real_new_names]))
        effects._INLINE_EFFECTS.clear()
        effects._INLINE_EFFECTS.update(saved_inline_effects)
        effects._INLINE_EFFECTS.update(real_new_effects)
        profiles._INLINE_PROFILES.clear()
        profiles._INLINE_PROFILES.update(saved_inline_profiles)
        profiles._INLINE_PROFILES.update(real_new_profiles)
        registry._mcp_instance = saved_mcp
        registry._mcp_profile = saved_mcp_profile
        registry._ACTIVE_PROFILE = saved_profile


def load_script_module(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def go_command(*args: str) -> list[str]:
    """构造可执行的 go 命令 argv。

    Windows 上 ``shutil.which("go")`` 往往命中 PATH 里的 ``go.bat`` 包装器，
    而 ``subprocess.run(["go", ...])`` 无法直接执行 .bat/.cmd（WinError 2）。
    与 reverselab_mcp/tools/web_ctf.py 的 wrapper 处理保持一致：经 COMSPEC 调用。
    """
    import os
    import shutil

    exe = shutil.which("go")
    if exe is None:
        raise RuntimeError("go compiler not installed")
    if exe.lower().endswith((".bat", ".cmd")):
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", exe, *args]
    return [exe, *args]


ANDROID_SUBMODULES = (
    "_mumu_cli",
    "_serial",
    "_exec",
    "_paths",
    "_transfer",
    "_frida_template_catalog",
    "_frida_templates",
    "_frida_install",
    "_frida_runtime",
    "_apps",
    "_recipes",
)


def patch_android_everywhere(monkeypatch, name: str, value) -> None:
    """把名字重绑定到 android_mumu 包内持有它的每个子模块。

    2026-10-24 android_mumu 拆包前，monkeypatch 打在单模块命名空间上就影响
    全部调用方；拆包后同名绑定散在「定义方 + import 方」多个子模块，只有
    全量重绑定才复刻原有爆炸半径 —— 漏掉任何一个，patch 都会静默失效
    （测试可能在本机碰巧通过，到 CI 才红）。
    """
    import importlib

    patched = 0
    for sub in ANDROID_SUBMODULES:
        mod = importlib.import_module(f"reverselab_mcp.tools.android_mumu.{sub}")
        if hasattr(mod, name):
            monkeypatch.setattr(mod, name, value)
            patched += 1
    assert patched > 0, f"{name} 不在任何 android_mumu 子模块里"
