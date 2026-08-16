from __future__ import annotations

from pathlib import Path

from conftest import load_script_module


lab_healthcheck = load_script_module("scripts/misc/lab_healthcheck.py", "lab_healthcheck_test")


def test_should_compile_python_file_skips_vendored_tool_payloads():
    skipped_paths = [
        Path("tools/ctf-website/exploitdb/exploits/example.py"),
        Path("tools/ctf-website/exploitdb/shellcodes/example.py"),
        Path("tools/common/ghidra_12.1.2_PUBLIC/Ghidra/Features/Base/ghidra_scripts/example.py"),
        # Ghidra Jython 脚本是合法 Python 2，且版本号与本机安装无关
        Path("tools/common/Il2CppDumper/ghidra.py"),
        Path("tools/common/AnyThirdPartyTool/anything.py"),
        Path("tools/windows/some_tool/helper.py"),
    ]

    assert all(not lab_healthcheck.should_compile_python_file(path) for path in skipped_paths)


def test_should_compile_python_file_keeps_project_scripts_and_tests():
    checked_paths = [
        Path("scripts/misc/ai_toolcheck.py"),
        Path("tests/test_ai_toolcheck.py"),
        Path("tools/bin/ai_context.bat"),
        Path("tools/proxy_pool/proxy_pool.py"),
        Path("tools/mitmproxy_capture/mitmproxy_capture.py"),
        Path("tools/skills/mcp/ReverseLabToolsMCP/reverse_lab_tools_mcp.py"),
    ]

    assert all(lab_healthcheck.should_compile_python_file(path) for path in checked_paths)


def test_compile_python_file_suppresses_syntax_warnings(tmp_path, capsys):
    script = tmp_path / "warning_only.py"
    script.write_text("pattern = '^\\w+$'\n", encoding="utf-8")

    lab_healthcheck.compile_python_file(script)

    captured = capsys.readouterr()
    assert captured.err == ""
