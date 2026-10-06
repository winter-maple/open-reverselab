from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp import errors  # noqa: E402
from reverselab_mcp.config import linked_worktree_notice  # noqa: E402


def _linked_worktree(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".git").write_text(f"gitdir: {root.parent}/main/.git/worktrees/wt\n", encoding="utf-8")
    return root


def test_notice_fires_for_linked_worktree(tmp_path):
    root = _linked_worktree(tmp_path / "wt")

    notice = linked_worktree_notice(root=root, overridden=False)

    assert str(root) in notice
    assert "REVERSELAB_ROOT" in notice


def test_notice_silent_for_main_checkout(tmp_path):
    root = tmp_path / "main"
    (root / ".git").mkdir(parents=True)

    assert linked_worktree_notice(root=root, overridden=False) == ""


def test_notice_silent_when_root_explicitly_overridden(tmp_path):
    root = _linked_worktree(tmp_path / "wt")

    assert linked_worktree_notice(root=root, overridden=True) == ""


def test_describe_error_annotates_missing_artifact_errors(monkeypatch):
    monkeypatch.setattr(errors, "_WORKTREE_NOTICE", "NOTICE")

    assert errors.describe_error(errors.ToolError("not a file: a.exe")) == "not a file: a.exe | NOTICE"
    assert errors.describe_error(FileNotFoundError("x64dbg not found: b.exe")) == "x64dbg not found: b.exe | NOTICE"


def test_describe_error_leaves_unrelated_failures_alone(monkeypatch):
    monkeypatch.setattr(errors, "_WORKTREE_NOTICE", "NOTICE")

    assert errors.describe_error(ValueError("kaboom")) == "kaboom"


def test_describe_error_plain_outside_worktree(monkeypatch):
    monkeypatch.setattr(errors, "_WORKTREE_NOTICE", "")

    assert errors.describe_error(errors.ToolError("not a file: a.exe")) == "not a file: a.exe"
