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
        Path("samples/vendor-sample/repo/native/vendor/parse_log.py"),
        Path("samples/study-repo/anything.py"),
        Path("work/anything.py"),
    ]

    assert all(not lab_healthcheck.should_compile_python_file(path) for path in skipped_paths)


def test_should_compile_python_file_keeps_project_scripts_and_tests():
    checked_paths = [
        Path("scripts/misc/ai_toolcheck.py"),
        Path("tests/test_ai_toolcheck.py"),
        Path("tools/bin/ai_context.bat"),
        Path("tools/proxy_pool/proxy_pool.py"),
        Path("tools/proxy-pipeline/pipeline.py"),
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


def test_mcp_venv_missing_pyvenv_cfg_is_flagged(tmp_path, monkeypatch):
    """uv 靠 pyvenv.cfg 判定目录是 venv；文件丢失后 uv run 静默回退到裸解释器，
    MCP server 启动即 ModuleNotFoundError，而 `uv sync` 仍报 up to date。

    这里用临时 venv 目录验证检测逻辑，不碰真实 .venv。
    """
    venv = tmp_path / "venv"
    (venv / "Lib" / "site-packages" / "mcp").mkdir(parents=True)
    monkeypatch.setattr(lab_healthcheck, "ROOT", tmp_path)
    monkeypatch.setattr(lab_healthcheck, "MCP_VENV", Path("venv"))

    failures = lab_healthcheck.check_mcp_venv()
    assert failures and "pyvenv.cfg" in failures[0]

    (venv / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
    assert lab_healthcheck.check_mcp_venv() == []


def test_mcp_venv_absent_is_not_an_error(tmp_path, monkeypatch):
    """首次运行前没有 .venv 是合法状态，不应报错。"""
    monkeypatch.setattr(lab_healthcheck, "ROOT", tmp_path)
    monkeypatch.setattr(lab_healthcheck, "MCP_VENV", Path("does-not-exist"))
    assert lab_healthcheck.check_mcp_venv() == []


def test_mcp_venv_accepts_posix_site_packages_layout(tmp_path, monkeypatch):
    """Linux/macOS 的 venv 把包放在 lib/python*/site-packages/ 下，不应被误判缺失。"""
    venv = tmp_path / "venv"
    mcp_dir = venv / "lib" / "python3.12" / "site-packages" / "mcp"
    mcp_dir.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    monkeypatch.setattr(lab_healthcheck, "ROOT", tmp_path)
    monkeypatch.setattr(lab_healthcheck, "MCP_VENV", Path("venv"))

    assert lab_healthcheck.check_mcp_venv() == []

    mcp_dir.rmdir()
    failures = lab_healthcheck.check_mcp_venv()
    assert len(failures) == 1 and "site-packages/mcp" in failures[0]


def test_lab_healthcheck_flags_non_object_json_root(tmp_path, monkeypatch, capsys):
    import json
    import sys

    for d in lab_healthcheck.REQUIRED_DIRS:
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
    for f in lab_healthcheck.CORE_FILES:
        p = tmp_path / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}" if p.suffix == ".json" else "", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text("[]", encoding="utf-8")

    monkeypatch.setattr(lab_healthcheck, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["lab_healthcheck.py"])
    rc = lab_healthcheck.main()
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert "json root must be object: .mcp.json" in payload["failures"]

