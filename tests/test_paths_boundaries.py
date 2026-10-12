"""Direct unit tests for reverselab_mcp.paths — the single boundary gate.

These had no coverage of their own; `resolve_file` / `ensure_under` were only
exercised indirectly through `kb_read_file` and `ctf_save_request`.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp import paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402


# ── resolve_file ──

def test_resolve_file_accepts_file_under_allowed_root(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [tmp_path])
    target = tmp_path / "sample.bin"
    target.write_bytes(b"data")

    assert paths.resolve_file(str(target)) == target.resolve()


def test_resolve_file_rejects_outside_allowed_root(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"data")
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [allowed])

    with pytest.raises(ToolError, match="outside allowed roots"):
        paths.resolve_file(str(outside))


def test_resolve_file_rejects_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [tmp_path])

    with pytest.raises(ToolError):
        paths.resolve_file(str(tmp_path))


def test_resolve_file_rejects_missing_path(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [tmp_path])

    with pytest.raises(ToolError):
        paths.resolve_file(str(tmp_path / "nope.bin"))


def test_resolve_file_rejects_empty_path():
    with pytest.raises(ToolError, match="required"):
        paths.resolve_file("")


def test_resolve_file_blocks_symlink_escape(tmp_path, monkeypatch):
    """resolve(strict=True) must follow the link before the containment check,
    otherwise a symlink inside the root would smuggle a path outside it."""
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("sensitive", encoding="utf-8")
    link = allowed / "link.txt"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [allowed])

    with pytest.raises(ToolError, match="outside allowed roots"):
        paths.resolve_file(str(link))


# ── ensure_under ──

def test_ensure_under_accepts_descendant(tmp_path):
    target = tmp_path / "a" / "b" / "c.txt"

    assert paths.ensure_under(target, [tmp_path], "test") == target.resolve()


def test_ensure_under_rejects_sibling(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "other.txt"

    with pytest.raises(ToolError, match="outside allowed roots"):
        paths.ensure_under(outside, [root], "test")


def test_ensure_under_rejects_parent_traversal(tmp_path):
    root = tmp_path / "root"
    root.mkdir()

    with pytest.raises(ToolError):
        paths.ensure_under(root / ".." / "escape.txt", [root], "test")


def test_ensure_under_accepts_nonexistent_path(tmp_path):
    """Output paths legitimately do not exist yet."""
    target = tmp_path / "not" / "created" / "yet.json"

    assert paths.ensure_under(target, [tmp_path], "test") == target.resolve()


# ── resolve_patch_output ──

def test_resolve_patch_output_accepts_path_under_patches(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "PATCHES_DIR", tmp_path / "patches")

    result = paths.resolve_patch_output(str(tmp_path / "patches" / "case" / "out.bin"))

    assert result.is_relative_to((tmp_path / "patches").resolve())


def test_resolve_patch_output_rejects_path_outside_patches(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "PATCHES_DIR", tmp_path / "patches")

    with pytest.raises(ToolError, match="outside patches"):
        paths.resolve_patch_output(str(tmp_path / "elsewhere" / "out.bin"))


def test_resolve_patch_output_rejects_empty():
    with pytest.raises(ToolError, match="required"):
        paths.resolve_patch_output("")


# ── resolve_generated_artifact ──

def test_resolve_generated_artifact_accepts_existing_file(tmp_path, monkeypatch):
    root = tmp_path / "exports"
    root.mkdir()
    artifact = root / "thing.json"
    artifact.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(paths, "GENERATED_ROOTS", [root])

    assert paths.resolve_generated_artifact(str(artifact)) == artifact.resolve()


def test_resolve_generated_artifact_refuses_the_root_itself(tmp_path, monkeypatch):
    root = tmp_path / "exports"
    root.mkdir()
    monkeypatch.setattr(paths, "GENERATED_ROOTS", [root])

    with pytest.raises(ToolError, match="refusing to operate on generated root"):
        paths.resolve_generated_artifact(str(root))


def test_resolve_generated_artifact_rejects_outside_roots(tmp_path, monkeypatch):
    root = tmp_path / "exports"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(paths, "GENERATED_ROOTS", [root])

    with pytest.raises(ToolError):
        paths.resolve_generated_artifact(str(outside))


def test_resolve_generated_artifact_requires_existing_path(tmp_path, monkeypatch):
    root = tmp_path / "exports"
    root.mkdir()
    monkeypatch.setattr(paths, "GENERATED_ROOTS", [root])

    with pytest.raises(ToolError):
        paths.resolve_generated_artifact(str(root / "missing.json"))


# ── is_relative_to ──

def test_is_relative_to_is_path_aware_not_string_prefix(tmp_path):
    """`/a/bc` must not count as being under `/a/b`."""
    parent = tmp_path / "b"
    sibling = tmp_path / "bc"
    parent.mkdir()
    sibling.mkdir()

    assert paths.is_relative_to(parent / "child", parent)
    assert not paths.is_relative_to(sibling, parent)
