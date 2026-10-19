from __future__ import annotations

import subprocess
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
        # samples/ 是任意研究样本（vendored 仓库、解包固件、Py2 脚本），
        # 不是仓库代码；CI 干净检出没有这个目录，本地不能比 CI 更严。
        Path("samples/example-case/repo/native/gopeed/vendor/parse_log.py"),
        Path("samples/ocsjs/anything.py"),
        Path("work/anything.py"),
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


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_skip_worktree_drift_flags_hidden_local_edits(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "noreply@example.com")
    _git(repo, "config", "user.name", "tester")
    tracked = repo / "notes.md"
    tracked.write_text("upstream\n", encoding="utf-8")
    _git(repo, "add", "notes.md")
    _git(repo, "commit", "-qm", "init")
    _git(repo, "update-index", "--skip-worktree", "notes.md")

    monkeypatch.setattr(lab_healthcheck, "ROOT", repo)

    # Index and worktree agree -> nothing to report.
    assert lab_healthcheck.skip_worktree_drift() == []

    # Divergence is invisible to `git status`, so it must be reported here.
    tracked.write_text("local only\n", encoding="utf-8")
    assert lab_healthcheck.skip_worktree_drift() == ["notes.md"]


def test_skip_worktree_drift_ignores_crlf_only_differences(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "noreply@example.com")
    _git(repo, "config", "user.name", "tester")
    tracked = repo / "notes.md"
    tracked.write_text("upstream\n", encoding="utf-8")
    _git(repo, "add", "notes.md")
    _git(repo, "commit", "-qm", "init")
    _git(repo, "update-index", "--skip-worktree", "notes.md")

    monkeypatch.setattr(lab_healthcheck, "ROOT", repo)
    tracked.write_bytes(b"upstream\r\n")

    assert lab_healthcheck.skip_worktree_drift() == []
