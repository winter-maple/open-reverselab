from __future__ import annotations

import sys
from pathlib import Path

from conftest import load_script_module


ai_toolcheck = load_script_module("scripts/misc/ai_toolcheck.py", "ai_toolcheck_test")
ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_test")


def test_sanitize_payload_removes_machine_paths(monkeypatch, tmp_path):
    private_root = "X:" + r"\SampleLab"
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", private_root)
    report = tmp_path / "reports" / "misc" / "toolcheck.json"
    report.parent.mkdir(parents=True)
    report.write_text("{}", encoding="utf-8")

    payload = {
        "registry": str(report),
        "results": [
            {
                "path": "C:" + r"\Users\alice\.cursor\secret.txt",
                "detail": rf"created under {private_root}\reports\misc",
            }
        ],
    }

    sanitized = ai_toolcheck.sanitize_payload(payload, tmp_path)

    assert sanitized["registry"] == "reports/misc/toolcheck.json"
    assert "<user>" in sanitized["results"][0]["path"]
    assert "<private-root>" in sanitized["results"][0]["detail"]


def test_allow_nonzero_command_is_warning_not_failure():
    result = ai_toolcheck.check_command(
        {"command": sys.executable, "args": ["-c", "import sys; print('allowed'); sys.exit(2)"]},
        {"type": "command", "timeout_ms": 5000, "allow_nonzero": True},
    )

    assert result["status"] == "FOUND_WITH_WARN"
    assert "nonzero allowed" in result["detail"]


def test_command_output_survives_non_utf8_bytes_without_crashing():
    """端到端：工具输出含非 UTF-8 字节时不该崩，后续内容仍要可见。

    这里刻意不断言具体的替换字符。decode_process_output 在 UTF-8 失败后会按
    locale 编码回退（Windows 工具常用 ANSI 码页输出，中文工具即 GBK）；
    0xFF 在 cp1252 下是合法的 'ÿ'，只有在 cp936 这类编码下非法才被换成 U+FFFD。
    断言替换字符会让结果取决于运行机器的码页：CI 英文 runner 是 cp1252，
    中文开发机是 cp936，同一份代码两边结论相反。
    """
    result = ai_toolcheck.check_command(
        {
            "command": sys.executable,
            "args": ["-c", "import sys; sys.stdout.buffer.write(b'\\xffbad')"],
        },
        {"type": "command", "timeout_ms": 5000},
    )

    assert result["status"] == "FOUND"
    assert "bad" in result["detail"]


def test_decode_process_output_falls_back_then_replaces(monkeypatch):
    """解码契约用固定编码链来测，与宿主码页无关。"""

    class _Ascii:
        @staticmethod
        def getpreferredencoding(*_args, **_kwargs):
            return "ascii"

    class _Cp1252:
        @staticmethod
        def getpreferredencoding(*_args, **_kwargs):
            return "cp1252"

    # 合法 UTF-8 直接解出；空输入返回空串（不进任何解码分支）
    assert ai_toolcheck.decode_process_output("攻击面".encode()) == "攻击面"
    assert ai_toolcheck.decode_process_output(b"") == ""
    assert ai_toolcheck.decode_process_output(None) == ""

    # 非 UTF-8 但在 locale 编码里合法 -> 走回退，不产生替换字符
    monkeypatch.setattr(ai_toolcheck, "locale", _Cp1252)
    assert ai_toolcheck.decode_process_output(b"\xffbad") == "\xffbad"

    # UTF-8 与 locale 都解不出 -> 用替换字符兜底（ascii 让 0xFF 必然非法）
    monkeypatch.setattr(ai_toolcheck, "locale", _Ascii)
    assert ai_toolcheck.decode_process_output(b"\xffbad") == "\ufffdbad"



def test_render_md_includes_board_summary():
    payload = {
        "time": "2026-01-01T00:00:00+00:00",
        "registry": "tools/ai-tool-registry.json",
        "overall": "PASS",
        "found": 2,
        "warn": 1,
        "bad": 0,
        "boards": {"misc": {"FOUND": 1, "FOUND_WITH_WARN": 1}},
        "results": [
            {
                "status": "FOUND_WITH_WARN",
                "board": "misc",
                "id": "misc.proxy_test",
                "launch_mode": "cli",
                "ai_callable": True,
                "detail": "exit=1 (nonzero allowed)",
                "path": "python",
            }
        ],
    }

    markdown = ai_toolcheck.render_md(payload)

    assert "## Board Summary" in markdown
    assert "FOUND_WITH_WARN" in markdown
    assert "| misc | 1 | 1 |" in markdown


def test_backslash_file_probe_is_normalized(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_toolcheck, "ROOT", tmp_path)
    target = tmp_path / "tools" / "bin" / "ai_tool.bat"
    target.parent.mkdir(parents=True)
    target.write_text("@echo off\n", encoding="utf-8")

    result = ai_toolcheck.check_file({}, {"path": "tools\\bin\\ai_tool.bat"})

    assert result["status"] == "FOUND"
    assert Path(result["path"]) == target


def test_windows_wrapper_command_uses_posix_sibling_on_unix(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_toolcheck, "ROOT", tmp_path)
    wrapper = tmp_path / "tools" / "bin" / "sample_tool"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_text("#!/usr/bin/env sh\necho wrapper\n", encoding="utf-8")

    argv = ai_toolcheck.command_argv("tools\\bin\\sample_tool.bat", ["--version"])

    if sys.platform.startswith("win"):
        assert argv[:2] == [ai_toolcheck.os.environ.get("COMSPEC", "cmd.exe"), "/c"]
    else:
        assert argv[-2:] == [str(wrapper), "--version"] or argv[-3:] == [
            ai_toolcheck.os.environ.get("SHELL", "sh"),
            str(wrapper),
            "--version",
        ]


def test_platform_limited_tool_is_skipped_on_other_platform(monkeypatch):
    monkeypatch.setattr(ai_toolcheck, "current_platform", lambda: "linux")

    result = ai_toolcheck.check_tool(
        {
            "id": "windows.procmon",
            "board": "windows",
            "name": "Procmon",
            "platforms": ["windows"],
            "launch_mode": "gui",
            "command": "tools\\windows\\ProcessMonitor\\Procmon64.exe",
            "safe_probe": {"type": "file", "path": "tools\\windows\\ProcessMonitor\\Procmon64.exe"},
        }
    )

    assert result["status"] == "SKIPPED"
    assert "not supported on linux" in result["detail"]


def test_ai_tool_cmd_for_uses_posix_sibling_on_unix(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_tool, "ROOT", tmp_path)
    wrapper = tmp_path / "tools" / "bin" / "ai_tool"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_text("#!/usr/bin/env sh\necho ok\n", encoding="utf-8")

    argv = ai_tool.cmd_for({"command": "tools\\bin\\ai_tool.bat"}, ["list"])

    if sys.platform.startswith("win"):
        assert argv[:2] == [ai_tool.os.environ.get("COMSPEC", "cmd.exe"), "/c"]
    else:
        assert str(wrapper) in argv


def test_sanitize_text_preserves_relative_path_through_junction(tmp_path):
    ext_bin = tmp_path / "ext_bin"
    ext_bin.mkdir(parents=True)
    (ext_bin / "demo.bat").write_text("@echo off\r\n", encoding="utf-8")

    ws = tmp_path / "ws"
    tools_dir = ws / "tools"
    tools_dir.mkdir(parents=True)
    link_bin = tools_dir / "bin"

    if sys.platform.startswith("win"):
        import _winapi

        _winapi.CreateJunction(str(ext_bin), str(link_bin))
    else:
        try:
            link_bin.symlink_to(ext_bin, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            import pytest

            pytest.skip(f"symlink creation not permitted: {exc}")

    joined = str(ws / "tools" / "bin" / "demo.bat")
    assert ai_toolcheck.sanitize_text(joined, ws) == "tools/bin/demo.bat"
