"""install_git_hooks 回归测试。

pre-commit hook 是隐私门禁的第一道自动闸：`.gitignore` 只能挡已知路径，
新工具出现时规则会漂移。这里守住三件事：
  1. hook 脚本本身能被解析、包含标记（可安全卸载）
  2. 安装/卸载/检查三个动作幂等且不覆盖他人 hook
  3. hook 调用的命令真实存在（--staged 路径）
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import load_script_module

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]

hooks_installer = load_script_module(
    "scripts/misc/install_git_hooks.py", "install_git_hooks_test"
)


def test_marker_is_present_in_hook_body():
    """卸载依赖这个标记识别"自己的" hook，不能丢。"""
    assert hooks_installer.HOOK_MARKER in hooks_installer.HOOK_BODY


def test_hook_body_calls_the_staged_gate():
    """hook 必须调用 public_release_check --staged（而不是全量扫描）。"""
    body = hooks_installer.HOOK_BODY
    assert "public_release_check.py" in body
    assert "--staged" in body


def test_hook_body_fails_closed_on_missing_python():
    """没有 python 时必须 fail-closed（exit 1 + --no-verify 提示），不得静默放行。"""
    body = hooks_installer.HOOK_BODY
    match = re.search(r"elif command -v python3[\s\S]*?else([\s\S]*?)fi", body)
    assert match is not None, "HOOK_BODY 缺少 python 缺失兜底分支"
    missing_branch = match.group(1)
    assert "python not found" in missing_branch
    assert "--no-verify" in missing_branch
    assert "exit 1" in missing_branch
    assert "exit 0" not in missing_branch


def test_hook_body_triggers_on_core_mcp_json_and_handles_skip_catalog_and_uv():
    """pre-commit 元数据门禁必须覆盖 reverselab_core/.mcp.json，无快照时自动 --skip-catalog 且优先 uv。"""
    body = hooks_installer.HOOK_BODY
    regex_match = re.search(r"grep -qE '([^']+)'", body)
    assert regex_match is not None
    pattern = re.compile(regex_match.group(1))

    for staged in (
        "reverselab_mcp/registry.py",
        "tools/skills/mcp/ReverseLabToolsMCP/reverselab_mcp/registry.py",
        "reverselab_core/winlinks.py",
        "scripts/misc/lab_metadata_check.py",
        ".mcp.json",
    ):
        assert pattern.search(staged), f"触发正则漏掉了 {staged}"

    for ignored in (
        "README.md",
        "docs/mcp-metadata-layer.md",
        ".mcp.json.bak",
        "scripts/misc/lab_metadata_check.py.bak",
    ):
        assert not pattern.search(ignored), f"触发正则误命中了 {ignored}"

    assert '[ ! -d "$REPO_ROOT/mcps/reverse_lab_tools/tools" ]' in body
    assert "--skip-catalog" in body
    assert "uv run --project tools/skills/mcp/ReverseLabToolsMCP python" in body
    assert '"$PY" "$@"' in body


def test_hooks_dir_resolves_under_git_dir():
    """默认落在 .git/hooks，且路径真实存在。"""
    directory = hooks_installer.hooks_dir()
    assert directory.name == "hooks"
    assert directory.parent.exists(), f"{directory} 的父目录不存在"


def test_hooks_dir_uses_git_path_for_linked_worktree(tmp_path, monkeypatch):
    """linked worktree 中优先走 `git rev-parse --git-path hooks`，落在主仓库共用 hooks 目录。"""
    main_hooks = tmp_path / "main-repo" / ".git" / "hooks"
    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        seen_cmds.append(list(cmd))
        if "--git-path" in cmd:
            return SimpleNamespace(returncode=0, stdout=str(main_hooks) + "\n", stderr="")
        raise AssertionError(f"unexpected fallback command: {cmd}")

    monkeypatch.setattr(hooks_installer.subprocess, "run", fake_run)
    resolved = hooks_installer.hooks_dir()
    assert resolved == main_hooks
    assert seen_cmds and seen_cmds[0][-2:] == ["--git-path", "hooks"]


def test_check_reports_status_without_crashing():
    """--check 只报告状态，返回码 0/1，不得抛异常。"""
    code = hooks_installer.check()
    assert code in (0, 1)


def test_install_is_idempotent(tmp_path, monkeypatch):
    """重复安装不报错（第二次会识别到自己写的 hook），且绝不改动真实 .git/hooks。"""
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    first = hooks_installer.install()
    second = hooks_installer.install()
    assert first == 0
    assert second == 0
    assert hooks_installer.check() == 0


def test_installed_hook_is_executable_or_parseable(tmp_path, monkeypatch):
    """装好的 hook 要么可执行（POSIX），要么内容含标记（Windows），且使用 Unix LF 换行。"""
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 0
    for name, marker in (
        ("pre-commit", hooks_installer.HOOK_MARKER),
        ("pre-push", hooks_installer.PREPUSH_MARKER),
    ):
        hook = fake_hooks / name
        assert hook.exists(), f"{name} hook 未安装"
        raw = hook.read_bytes()
        assert b"#!/bin/sh\n" in raw, f"{name} 必须以 Unix LF shebang 开头"
        assert b"\r" not in raw, f"{name} 不得包含 CR (\\r) 字符"
        text = hook.read_text(encoding="utf-8", errors="replace")
        assert marker in text
        if os.name != "nt":
            assert hook.stat().st_mode & 0o111 != 0
    assert hooks_installer.check() == 0


def test_refuses_to_overwrite_foreign_hook(tmp_path, monkeypatch):
    """别人写的 hook 不能被覆盖——静默改写用户的 git 配置是不可接受的。"""
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    foreign = fake_hooks / "pre-commit"
    foreign.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 1
    # 原内容必须原封不动
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho custom\n"


def test_remove_leaves_foreign_hook_alone(tmp_path, monkeypatch):
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    foreign = fake_hooks / "pre-commit"
    foreign.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.remove() == 1
    assert foreign.exists()


def test_remove_uninstalls_own_hook(tmp_path, monkeypatch):
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 0
    assert (fake_hooks / "pre-commit").exists()
    assert hooks_installer.remove() == 0
    assert not (fake_hooks / "pre-commit").exists()


def test_staged_gate_is_invocable_on_empty_index(tmp_path):
    """在隔离 git 仓库中真实运行 public_release_check.py --staged --root。

    验证三件事：
      1. 空索引明确失败并报 `release candidate is empty`（绝不静默通过）；
      2. 暂存干净文件时通过（返回码 0）；
      3. 暂存含密钥字面量文件时精准拦截（返回非零且标明命中规则与文件）。
    """
    repo = tmp_path / "staged_gate_repo"
    repo.mkdir()

    def run_git(*args: str) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
        return proc

    run_git("init")
    run_git("config", "user.name", "reverselab-test")
    run_git("config", "user.email", "test@users.noreply.github.com")
    (repo / "README.md").write_text("# isolated repo\n", encoding="utf-8")
    run_git("add", "README.md")
    run_git("commit", "-m", "initial")

    gate_script = ROOT / "scripts" / "misc" / "public_release_check.py"

    # 1. 空索引必须明确拒绝
    empty_proc = subprocess.run(
        [sys.executable, str(gate_script), "--staged", "--root", str(repo)],
        capture_output=True,
        text=True,
    )
    assert empty_proc.returncode != 0, f"空索引不应放行: {empty_proc.stdout}"
    empty_report = json.loads(empty_proc.stdout)
    assert empty_report["overall"] == "FAIL"
    assert any("release candidate is empty" in item for item in empty_report["failures"])

    # 2. 暂存干净文件应通过
    (repo / "clean.txt").write_text("benign staged change\n", encoding="utf-8")
    run_git("add", "clean.txt")
    clean_proc = subprocess.run(
        [sys.executable, str(gate_script), "--staged", "--root", str(repo)],
        capture_output=True,
        text=True,
    )
    assert clean_proc.returncode == 0, f"干净暂存文件被误拦截: {clean_proc.stdout}\n{clean_proc.stderr}"
    assert json.loads(clean_proc.stdout)["overall"] == "PASS"

    # 3. 暂存含密钥文件必须拦截（拆段拼接，避免本测试源码自身命中门禁）
    synthetic_leak = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    (repo / "leaked.txt").write_text(f"sample={synthetic_leak}\n", encoding="utf-8")
    run_git("add", "leaked.txt")
    leak_proc = subprocess.run(
        [sys.executable, str(gate_script), "--staged", "--root", str(repo)],
        capture_output=True,
        text=True,
    )
    assert leak_proc.returncode != 0, f"含密钥文件未被拦截: {leak_proc.stdout}"
    leak_report = json.loads(leak_proc.stdout)
    assert leak_report["overall"] == "FAIL"
    assert any("GitHub token" in item and "leaked.txt" in item for item in leak_report["failures"])


# ── pre-push：完整 CI 门禁 ──


def test_prepush_marker_is_present_in_its_body():
    """两个 hook 用不同标记，卸载时才能各自识别。"""
    assert hooks_installer.PREPUSH_MARKER in hooks_installer.PREPUSH_BODY
    assert hooks_installer.PREPUSH_MARKER != hooks_installer.HOOK_MARKER


def test_prepush_body_calls_the_full_gate_script():
    """pre-push 必须调用 prepush_check.py，而不是自己重列命令。"""
    body = hooks_installer.PREPUSH_BODY
    assert "prepush_check.py" in body
    assert "exit 1" in body


def test_prepush_body_fails_closed_on_missing_python():
    body = hooks_installer.PREPUSH_BODY
    match = re.search(r"elif command -v python3[\s\S]*?else([\s\S]*?)fi", body)
    assert match is not None
    missing_branch = match.group(1)
    assert "python not found" in missing_branch
    assert "--no-verify" in missing_branch
    assert "exit 1" in missing_branch
    assert "exit 0" not in missing_branch


def test_install_creates_both_hooks(tmp_path, monkeypatch):
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 0
    for name in ("pre-commit", "pre-push"):
        hook = fake_hooks / name
        assert hook.exists(), f"{name} 未安装"
        text = hook.read_text(encoding="utf-8", errors="replace")
        assert "reverselab-" in text


def test_remove_uninstalls_both_hooks(tmp_path, monkeypatch):
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    hooks_installer.install()
    assert hooks_installer.remove() == 0
    assert not (fake_hooks / "pre-commit").exists()
    assert not (fake_hooks / "pre-push").exists()


def test_prepush_refuses_to_overwrite_foreign_hook(tmp_path, monkeypatch):
    """pre-push 冲突时安装必须原子中止：既不改写 foreign pre-push，也不半安装 pre-commit。"""
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    foreign = fake_hooks / "pre-push"
    foreign.write_text("#!/bin/sh\necho custom-push\n", encoding="utf-8")
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 1
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho custom-push\n"
    assert not (fake_hooks / "pre-commit").exists(), "冲突预检失败时不得留下半安装的 pre-commit"


def test_hook_bodies_pass_posix_sh_syntax(tmp_path):
    """生成的 pre-commit 与 pre-push 脚本必须通过 POSIX sh -n 语法校验。"""
    sh_bin = shutil.which("sh")
    if sh_bin is None:
        pytest.skip("sh executable not available")
    for name, body in (
        ("pre-commit", hooks_installer.HOOK_BODY),
        ("pre-push", hooks_installer.PREPUSH_BODY),
    ):
        script = tmp_path / name
        script.write_text(body.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        proc = subprocess.run([sh_bin, "-n", str(script)], capture_output=True, text=True)
        assert proc.returncode == 0, f"{name} sh -n 失败: {proc.stderr}"


def test_prepush_check_script_exists_and_lists_site_build():
    """prepush_check.py 必须覆盖站点构建——这正是 CI 绿但部署红的原因。"""
    script = ROOT / "scripts" / "misc" / "prepush_check.py"
    assert script.is_file()
    text = script.read_text(encoding="utf-8")
    assert "vitepress" in text
    assert "generate_llms_txt.py" in text
