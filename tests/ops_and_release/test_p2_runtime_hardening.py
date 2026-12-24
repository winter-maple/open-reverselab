"""Phase 2 runtime hardening and version-agnostic tool discovery tests."""

from __future__ import annotations

import ast
import lzma
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core.toolchain import resolve_registry_path  # noqa: E402
from reverselab_mcp import runner  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools.android_mumu import _frida_runtime  # noqa: E402


def test_runner_caps_oversized_stdout_without_deadlock() -> None:
    code, stdout, stderr = runner.run(
        [sys.executable, "-c", "print('A' * 10000)"],
        timeout=15,
        max_output_bytes=256,
    )
    assert code == 0
    assert stderr == ""
    assert "[truncated by runner: stdout exceeded 256 bytes]" in stdout
    assert len(stdout) < 512


def test_runner_supports_stdin_input_with_bounded_streams() -> None:
    code, stdout, stderr = runner.run(
        [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"],
        timeout=15,
        input_text="hello reverselab",
    )
    assert code == 0
    assert stdout == "HELLO REVERSELAB"
    assert stderr == ""


def test_frida_decompress_xz_bounded_rejects_bomb(tmp_path: Path) -> None:
    archive = tmp_path / "bomb.xz"
    archive.write_bytes(lzma.compress(b"A" * 4096))
    assert len(_frida_runtime._decompress_xz_bounded(archive, max_bytes=4096)) == 4096
    with pytest.raises(ToolError, match="exceeds maximum decompressed size"):
        _frida_runtime._decompress_xz_bounded(archive, max_bytes=1024)


def test_no_bare_subprocess_popen_in_mcp_tools() -> None:
    tools_dir = ROOT / "reverselab_mcp" / "tools"
    offenders: list[str] = []
    for path in sorted(tools_dir.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr == "Popen":
                    offenders.append(f"{path.relative_to(tools_dir)}:{node.lineno}")
                elif isinstance(func, ast.Name) and func.id == "Popen":
                    offenders.append(f"{path.relative_to(tools_dir)}:{node.lineno}")
    assert offenders == [], f"Bare Popen calls should go through runner.spawn/launch: {offenders}"


def test_resolve_registry_path_supports_version_agnostic_globs(tmp_path: Path) -> None:
    old_cutter = tmp_path / "tools" / "windows" / "Cutter-v2.4.1" / "cutter.exe"
    new_cutter = tmp_path / "tools" / "windows" / "Cutter-v2.5.0" / "nested" / "cutter.exe"
    old_cutter.parent.mkdir(parents=True)
    new_cutter.parent.mkdir(parents=True)
    old_cutter.write_bytes(b"old")
    time.sleep(0.02)
    new_cutter.write_bytes(b"new")
    os.utime(old_cutter, (1_700_000_000, 1_700_000_000))
    os.utime(new_cutter, (1_800_000_000, 1_800_000_000))

    resolved = resolve_registry_path("tools/windows/Cutter-*/**/cutter.exe", tmp_path)
    assert resolved == new_cutter.resolve()

    missing = resolve_registry_path("tools/windows/DoesNotExist-*/app.exe", tmp_path)
    assert not missing.exists()


def test_runner_validates_args_timeout_and_max_output_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_args, **_kwargs):
        pytest.fail("subprocess.Popen must not be called for invalid runner arguments")

    monkeypatch.setattr(runner.subprocess, "Popen", _boom)

    with pytest.raises(ToolError, match="must not be empty"):
        runner.run([])
    with pytest.raises(ToolError, match="must not be empty"):
        runner.spawn([])
    for bad_timeout in (0, -1, False):
        with pytest.raises(ToolError, match="timeout"):
            runner.run([sys.executable, "-c", "pass"], timeout=bad_timeout)
    for bad_limit in (-1, True):
        with pytest.raises(ToolError, match="max_output_bytes"):
            runner.run([sys.executable, "-c", "pass"], max_output_bytes=bad_limit)

