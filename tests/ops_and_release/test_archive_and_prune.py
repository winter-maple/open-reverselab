from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from conftest import load_script_module


prune = load_script_module("scripts/misc/archive_and_prune.py", "archive_and_prune_test")

IS_WINDOWS = sys.platform == "win32"


def make_dir_link(link: Path, target: Path) -> None:
    """Create a junction (Windows) or directory symlink elsewhere."""
    if IS_WINDOWS:
        # Junctions need no elevation, unlike os.symlink on Windows.
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True,
        )
        if result.returncode != 0:
            pytest.skip(f"cannot create junction: {result.stdout!r} {result.stderr!r}")
    else:
        os.symlink(target, link, target_is_directory=True)


def build_fixture(root: Path) -> Path:
    fixture = root / "samples" / "fixture"
    (fixture / "sub").mkdir(parents=True)
    (fixture / "empty_dir").mkdir()
    (fixture / "a.txt").write_text("plain", encoding="utf-8")
    (fixture / ".hidden").write_text("dotfile", encoding="utf-8")
    (fixture / "sub" / "b.txt").write_text("nested", encoding="utf-8")
    (fixture / "ro.txt").write_text("readonly", encoding="utf-8")
    return fixture


def test_scan_tree_separates_reparse_points_from_real_files(tmp_path):
    fixture = build_fixture(tmp_path)
    make_dir_link(fixture / "link_to_sub", fixture / "sub")

    files, dirs, links, total = prune.scan_tree(fixture)

    names = {p.name for p in files}
    assert names == {"a.txt", ".hidden", "b.txt", "ro.txt"}
    # The junction is reported, never walked into (otherwise b.txt is counted twice).
    assert [p.name for p in links] == ["link_to_sub"]
    assert "empty_dir" in {p.name for p in dirs}
    assert total == sum(p.stat().st_size for p in files)


def test_unlink_reparse_point_keeps_target_contents(tmp_path):
    fixture = build_fixture(tmp_path)
    link = fixture / "link_to_sub"
    make_dir_link(link, fixture / "sub")

    assert prune.unlink_reparse_points([link]) == []
    assert not link.exists()
    # The real target must survive: following the link would have destroyed it.
    assert (fixture / "sub" / "b.txt").read_text(encoding="utf-8") == "nested"


def test_create_archive_includes_hidden_files_and_empty_dirs(tmp_path):
    fixture = build_fixture(tmp_path)
    files, dirs, _links, total = prune.scan_tree(fixture)
    dest = tmp_path / "out.zip"

    prune.create_archive(fixture, files, dirs, dest)

    with zipfile.ZipFile(dest) as archive:
        names = set(archive.namelist())
    # Compress-Archive would have dropped ".hidden" here.
    assert {".hidden", "a.txt", "ro.txt", "sub/b.txt", "empty_dir/"} <= names
    assert prune.verify_archive(dest, len(files), total) == []


def test_verify_archive_detects_missing_entries_and_size_mismatch(tmp_path):
    fixture = build_fixture(tmp_path)
    files, dirs, _links, total = prune.scan_tree(fixture)
    dest = tmp_path / "out.zip"
    prune.create_archive(fixture, files, dirs, dest)

    assert prune.verify_archive(dest, len(files) + 1, total) != []
    assert prune.verify_archive(dest, len(files), total + 1) != []
    assert prune.verify_archive(tmp_path / "missing.zip", len(files), total) != []


def test_clear_readonly_unblocks_delete(tmp_path):
    fixture = build_fixture(tmp_path)
    locked = fixture / "ro.txt"
    locked.chmod(locked.stat().st_mode & ~stat.S_IWRITE)
    assert not locked.stat().st_mode & stat.S_IWRITE

    assert prune.clear_readonly([locked]) == 1
    assert locked.stat().st_mode & stat.S_IWRITE


def test_prune_tree_keeps_preserved_skeleton_files(tmp_path):
    fixture = build_fixture(tmp_path)
    keeper = fixture / ".gitkeep"
    keeper.write_text("", encoding="utf-8")
    files, dirs, _links, _total = prune.scan_tree(fixture)

    prune.prune_tree(fixture, files, dirs, {prune.path_key(keeper)})

    assert keeper.exists()
    assert not (fixture / "a.txt").exists()
    assert not (fixture / "sub").exists()
    assert prune.unexpected_leftovers(fixture, {prune.path_key(keeper)}) == []


def test_resolve_target_guards(tmp_path, monkeypatch):
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    (tmp_path / "samples").mkdir()
    outside = tmp_path.parent / "elsewhere"

    assert "repository root" in prune.resolve_target(str(tmp_path))[1]
    assert "outside the repository" in prune.resolve_target(str(outside))[1]
    assert "does not exist" in prune.resolve_target(str(tmp_path / "samples" / "nope"))[1]
    assert prune.resolve_target(str(tmp_path / "samples"))[0] == tmp_path / "samples"


def test_main_refuses_non_evidence_root_and_prunes_with_preserved_skeleton(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    fixture = build_fixture(tmp_path)
    keeper = fixture / ".gitkeep"
    keeper.write_text("", encoding="utf-8")
    archive_dir = tmp_path / "archive"
    # tmp_path is not a git checkout; stand in for `git ls-files`.
    monkeypatch.setattr(prune, "tracked_files_under", lambda _target: ["samples/fixture/.gitkeep"])
    (tmp_path / "kb").mkdir()
    (tmp_path / "kb" / "article.md").write_text("content", encoding="utf-8")

    monkeypatch.setattr(sys, "argv", ["archive_and_prune.py", "kb", "--archive-dir", str(archive_dir)])
    assert prune.main() == 1
    assert "not a local-evidence root" in json.loads(capsys.readouterr().out)["failures"][0]

    monkeypatch.setattr(
        sys, "argv", ["archive_and_prune.py", "samples/fixture", "--archive-dir", str(archive_dir)]
    )
    assert prune.main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["overall"] == "PASS"
    assert report["preserved"] == ["samples/fixture/.gitkeep"]
    assert keeper.exists() and not (fixture / "a.txt").exists()
    assert list(archive_dir.glob("samples-fixture-*.zip"))


def test_main_refuses_tracked_non_placeholder_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    build_fixture(tmp_path)
    monkeypatch.setattr(prune, "tracked_files_under", lambda _target: ["samples/fixture/a.txt"])
    monkeypatch.setattr(
        sys, "argv", ["archive_and_prune.py", "samples/fixture", "--archive-dir", str(tmp_path / "archive")]
    )

    assert prune.main() == 1
    assert "git-tracked non-placeholder" in json.loads(capsys.readouterr().out)["failures"][0]


def test_resolve_target_rejects_reparse_ancestor_and_dangling_junction_unlinks(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "exports").mkdir(parents=True)
    external = tmp_path / "external_data"
    (external / "nested").mkdir(parents=True)
    (external / "nested" / "keep.txt").write_text("precious", encoding="utf-8")

    junc = repo / "exports" / "ext-link"
    make_dir_link(junc, external)
    monkeypatch.setattr(prune, "ROOT", repo)

    resolved, err = prune.resolve_target("exports/ext-link/nested")
    assert resolved is None
    assert err and "junction/symlink" in err

    # Remove external target to create a dangling junction/symlink, then verify unlink removes it cleanly.
    (external / "nested" / "keep.txt").unlink()
    (external / "nested").rmdir()
    external.rmdir()
    assert prune.unlink_reparse_points([junc]) == []
    assert not prune.is_reparse_point(junc) and not junc.exists()


def test_resolve_target_rejects_regular_file_and_invalid_strings(tmp_path, monkeypatch):
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    sample_file = tmp_path / "samples" / "single.bin"
    sample_file.parent.mkdir(parents=True)
    sample_file.write_bytes(b"data")

    resolved, err = prune.resolve_target("samples/single.bin")
    assert resolved is None and err and "must be a directory" in err

    for bad in ("", "   ", "samples/bad\x00name"):
        res, bad_err = prune.resolve_target(bad)
        assert res is None and bad_err and "invalid target path" in bad_err

