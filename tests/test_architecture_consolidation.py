"""Regression tests for architecture consolidation (lazy MCP config, single-source toolchain, zero audit allowlist)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))


def test_importing_mcp_config_and_tools_performs_zero_eager_tool_discovery():
    """Importing `reverselab_mcp.config` and tool modules must not eagerly scan tool directories."""
    probe = f"""
import json, sys
sys.path.insert(0, r"{ROOT}")
sys.path.insert(0, r"{MCP_ROOT}")
from reverselab_mcp import config
from reverselab_mcp.tools import (
    android_mumu,
    ghidra_headless,
    python_re_tools,
    rizin_write,
    static_analysis,
    toolbox,
    triage,
)
before = sorted(config._LAZY_TOOL_CACHE.keys())
tb_before = toolbox._TOOLBOX_CACHE is None
_ = config.GHIDRA_HEADLESS_BAT
after_ghidra = sorted(config._LAZY_TOOL_CACHE.keys())
config.reset_discovery_cache()
after_reset = sorted(config._LAZY_TOOL_CACHE.keys())
print(json.dumps({{
    "before": before,
    "tb_before": tb_before,
    "after_ghidra": after_ghidra,
    "after_reset": after_reset,
}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    data = json.loads(proc.stdout.strip())
    assert data["before"] == []
    assert data["tb_before"] is True
    assert data["after_ghidra"] == ["GHIDRA_HEADLESS_BAT", "GHIDRA_ROOT"]
    assert data["after_reset"] == []


def test_single_source_ida_discovery_shared_by_static_config_and_env_snapshot(tmp_path, monkeypatch):
    from reverselab_core import toolchain
    from reverselab_mcp import static_config

    env_snap = load_script_module("scripts/misc/env_snapshot.py", "env_snapshot_arch_test")

    fake_ida = tmp_path / ("idat64.exe" if os.name == "nt" else "idat64")
    fake_ida.write_text("stub", encoding="utf-8")

    monkeypatch.setenv("REVERSELAB_IDA_EXE", str(fake_ida))
    monkeypatch.delenv("IDA_HOME", raising=False)
    assert toolchain.find_ida_executable() == fake_ida
    assert static_config.find_ida_executable() == fake_ida
    assert "env:REVERSELAB_IDA_EXE" in env_snap._probe_ida()

    monkeypatch.delenv("REVERSELAB_IDA_EXE", raising=False)
    monkeypatch.setenv("IDA_HOME", str(tmp_path))
    assert toolchain.find_ida_executable() == fake_ida
    assert static_config.find_ida_executable() == fake_ida
    assert "env:IDA_HOME" in env_snap._probe_ida()


def test_toolchain_resolve_tool_by_id_and_junction_safe_rizin_walk(tmp_path):
    from reverselab_core import toolchain

    reg_dir = tmp_path / "tools"
    (reg_dir / "demo").mkdir(parents=True)
    exe = reg_dir / "demo" / "demo_tool.py"
    exe.write_text("print('ok')\n", encoding="utf-8")
    (reg_dir / "ai-tool-registry.json").write_text(
        json.dumps({"tools": [{"id": "demo.tool", "path": "tools/demo/demo_tool.py"}]}),
        encoding="utf-8",
    )
    assert toolchain.resolve_tool_by_id("demo.tool", tmp_path) == exe.resolve()
    assert toolchain.resolve_tool_by_id("demo.missing", tmp_path) is None

    if sys.platform == "win32":
        import _winapi

        external = tmp_path / "external_rizin"
        external.mkdir()
        (external / "rz-bin.exe").write_text("external", encoding="utf-8")

        standalone = tmp_path / "standalone_rizin"
        standalone.mkdir()
        _winapi.CreateJunction(str(external), str(standalone / "junc"))

        with pytest.raises(FileNotFoundError):
            toolchain.find_rizin_exe(
                ["rz-bin.exe"],
                "rz-bin",
                standalone_root=standalone,
                cutter_root=tmp_path / "no_cutter",
                which_fn=lambda _n: None,
            )


def test_winlinks_shim_retired_and_mcp_sys_path_centralized():
    assert not (ROOT / "scripts" / "misc" / "_winlinks.py").exists()

    for rel in (
        "scripts/misc/archive_and_prune.py",
        "scripts/misc/av_deletion_watch.py",
        "scripts/misc/lab_healthcheck.py",
        "scripts/misc/setup_junctions.py",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "from _winlinks import" not in text
        assert "from reverselab_core.winlinks import" in text

    for rel in (
        "tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/config.py",
        "tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/kb_index.py",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "sys.path" not in text


def test_mcp_audit_allowlist_eliminated_and_newly_audited_tools_marked():
    import tests.test_mcp_audit_coverage as audit_test

    assert not hasattr(audit_test, "EXPLICIT_UNAUDITED_ALLOWLIST")

    by_name = {tool_name: node for tool_name, _mod, _fn, node in audit_test.TOOL_DEFS}
    for name in (
        "android_capture_screenshot",
        "android_clear_logcat",
        "android_crypto_unpack_recipe",
        "android_frida_ensure_server",
        "android_logcat_dump",
        "android_package_info",
        "procmon_export_csv",
        "procmon_start_capture",
    ):
        assert audit_test._has_audit_true(by_name[name]), f"{name} must declare @_tool(audit=True)"
