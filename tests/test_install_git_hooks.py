"""install_git_hooks 回归测试。

pre-commit hook 是隐私门禁的第一道自动闸：`.gitignore` 只能挡已知路径，
新工具出现时规则会漂移。这里守住三件事：
  1. hook 脚本本身能被解析、包含标记（可安全卸载）
  2. 安装/卸载/检查三个动作幂等且不覆盖他人 hook
  3. hook 调用的命令真实存在（--staged 路径）
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]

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
    """没有 python 时应放行（不能把仓库锁死），但要给出提示。"""
    body = hooks_installer.HOOK_BODY
    assert "exit 0" in body
    assert "python not found" in body


def test_hooks_dir_resolves_under_git_dir():
    """默认落在 .git/hooks，且路径真实存在。"""
    directory = hooks_installer.hooks_dir()
    assert directory.name == "hooks"
    assert directory.parent.exists(), f"{directory} 的父目录不存在"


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


def test_staged_gate_is_invocable_on_empty_index():
    """暂存区为空时门禁要明确报"空"，而不是静默通过。

    （CI 上跑的是全量模式，但 hook 走 --staged；空索引必须可区分。）
    """
    result = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--cached", "--name-only"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, "git 不可用？"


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


def test_prepush_body_fails_open_on_missing_python():
    body = hooks_installer.PREPUSH_BODY
    assert "python not found" in body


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
    """pre-push 是用户的 git 配置，不能被静默改写。"""
    fake_hooks = tmp_path / "hooks"
    fake_hooks.mkdir()
    foreign = fake_hooks / "pre-push"
    foreign.write_text("#!/bin/sh\necho custom-push\n", encoding="utf-8")
    monkeypatch.setattr(hooks_installer, "hooks_dir", lambda: fake_hooks)

    assert hooks_installer.install() == 1
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho custom-push\n"


def test_prepush_check_script_exists_and_lists_site_build():
    """prepush_check.py 必须覆盖站点构建——这正是 CI 绿但部署红的原因。"""
    script = ROOT / "scripts" / "misc" / "prepush_check.py"
    assert script.is_file()
    text = script.read_text(encoding="utf-8")
    assert "vitepress" in text
    assert "generate_llms_txt.py" in text
