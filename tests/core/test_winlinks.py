from __future__ import annotations

import errno
import os
import sys
import tempfile
from pathlib import Path

import pytest

from reverselab_core import winlinks as core_winlinks

winlinks = core_winlinks


def test_normal_file_and_directory():
    with tempfile.TemporaryDirectory() as td:
        p_td = Path(td)
        f = p_td / "file.txt"
        f.write_text("hello")
        d = p_td / "subdir"
        d.mkdir()

        assert not winlinks.is_reparse_point(f)
        assert not winlinks.is_reparse_point(d)
        assert not winlinks.is_junction(f)
        assert not winlinks.is_junction(d)
        assert not winlinks.is_link_or_junction(f)
        assert not winlinks.is_link_or_junction(d)


def test_junction_detection():
    if sys.platform != "win32":
        pytest.skip("NTFS junction test requires Windows")

    import _winapi
    with tempfile.TemporaryDirectory() as td:
        p_td = Path(td)
        target = p_td / "target"
        target.mkdir()
        junc = p_td / "junc"
        _winapi.CreateJunction(str(target), str(junc))

        assert winlinks.is_reparse_point(junc)
        assert winlinks.is_junction(junc)
        assert winlinks.is_link_or_junction(junc)

        # Also test on DirEntry
        with os.scandir(td) as it:
            entries = {e.name: e for e in it}
            assert "junc" in entries
            e_junc = entries["junc"]
            assert winlinks.is_reparse_point(e_junc)
            assert winlinks.is_junction(e_junc)
            assert winlinks.is_link_or_junction(e_junc)


def test_symlink_detection():
    with tempfile.TemporaryDirectory() as td:
        p_td = Path(td)
        f = p_td / "f.txt"
        f.write_text("test")
        link = p_td / "link.txt"
        try:
            link.symlink_to(f)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

        assert winlinks.is_reparse_point(link)
        # file symlink is not a directory junction
        assert not winlinks.is_junction(link)
        assert winlinks.is_link_or_junction(link)


def _make_win_oserror(winerror: int, err_no: int, message: str = "winerror") -> OSError:
    exc = OSError(err_no, message)
    exc.winerror = winerror  # type: ignore[attr-defined]
    exc.errno = err_no
    return exc


def test_winerror_448_is_fail_closed_and_not_treated_as_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """WinError 448 (ERROR_UNTRUSTED_MOUNT_POINT) maps to errno.EINVAL on Windows.

    All reparse/junction guards must fail closed (return True) instead of treating
    errno.EINVAL as a missing file or letting os.path.isjunction swallow OSError.
    """
    monkeypatch.setattr(core_winlinks.os, "name", "nt")

    untrusted = _make_win_oserror(448, errno.EINVAL, "The file cannot be accessed by the system")
    assert core_winlinks._is_missing_error(untrusted) is False
    assert core_winlinks._is_missing_error(OSError(errno.EINVAL, "invalid argument")) is False

    # Even if os.path.isjunction / Path.is_junction swallow errors and return False,
    # winlinks.is_junction must bypass them and fail closed on stat(follow_symlinks=False).
    monkeypatch.setattr(os.path, "isjunction", lambda _p: False, raising=False)
    monkeypatch.setattr(Path, "is_junction", lambda _self: False, raising=False)

    probe = tmp_path / "untrusted_junction"

    def raise_winerror_448(self: Path, *, follow_symlinks: bool = True):
        raise untrusted

    monkeypatch.setattr(Path, "stat", raise_winerror_448)
    monkeypatch.setattr(Path, "is_symlink", lambda _self: False)

    assert core_winlinks.is_reparse_point(probe) is True
    assert core_winlinks.is_junction(probe) is True
    assert core_winlinks.is_link_or_junction(probe) is True
    assert winlinks.is_reparse_point(str(probe)) is True
    assert winlinks.is_junction(str(probe)) is True
    assert winlinks.is_link_or_junction(str(probe)) is True


def test_missing_errors_return_false_across_nt_and_posix(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    probe = tmp_path / "definitely_missing"

    # Windows: FileNotFoundError and winerror 2 / 3 are treated as missing (-> False).
    monkeypatch.setattr(core_winlinks.os, "name", "nt")
    for missing_exc in (
        FileNotFoundError("no such file"),
        _make_win_oserror(2, errno.ENOENT, "ERROR_FILE_NOT_FOUND"),
        _make_win_oserror(3, errno.ENOENT, "ERROR_PATH_NOT_FOUND"),
    ):
        assert core_winlinks._is_missing_error(missing_exc) is True

        def _raise_missing(self: Path, *, follow_symlinks: bool = True, _e: OSError = missing_exc):
            raise _e

        monkeypatch.setattr(Path, "stat", _raise_missing)
        monkeypatch.setattr(Path, "is_symlink", lambda _self: False)
        assert core_winlinks.is_reparse_point(probe) is False
        assert core_winlinks.is_junction(probe) is False
        assert core_winlinks.is_link_or_junction(probe) is False

    # POSIX: FileNotFoundError / ENOENT are missing, EINVAL is NOT missing.
    monkeypatch.setattr(core_winlinks.os, "name", "posix")
    assert core_winlinks._is_missing_error(FileNotFoundError("missing")) is True
    assert core_winlinks._is_missing_error(OSError(errno.ENOENT, "missing")) is True
    assert core_winlinks._is_missing_error(OSError(errno.EINVAL, "einval")) is False


def test_has_reparse_ancestor_safe_walk_and_safe_rmtree_with_junction(tmp_path: Path):
    if sys.platform != "win32":
        pytest.skip("NTFS junction test requires Windows")

    import _winapi

    external = tmp_path / "external_data"
    (external / "sub").mkdir(parents=True)
    precious = external / "sub" / "precious.txt"
    precious.write_text("do-not-delete", encoding="utf-8")

    ws = tmp_path / "workspace"
    exports = ws / "exports"
    (exports / "local_dir").mkdir(parents=True)
    (exports / "local_dir" / "ok.txt").write_text("local", encoding="utf-8")

    junc = exports / "junc"
    _winapi.CreateJunction(str(external), str(junc))

    # Unnormalized traversal `exports/junc/sub/..` must detect intermediate `junc`.
    bypass = junc / "sub" / ".."
    assert core_winlinks.has_reparse_ancestor(junc, stop_at=ws) is True
    assert core_winlinks.has_reparse_ancestor(bypass, stop_at=ws) is True
    assert core_winlinks.has_reparse_ancestor(exports / "local_dir" / "ok.txt", stop_at=ws) is False

    # safe_walk must prune the junction and never see files in external_data.
    walked_files = [
        Path(root) / fname
        for root, _dirs, files in core_winlinks.safe_walk(ws)
        for fname in files
    ]
    assert exports / "local_dir" / "ok.txt" in walked_files
    assert all("precious.txt" not in str(p) for p in walked_files)

    # safe_rmtree on parent directory must remove the junction link only, leaving external intact.
    ro_file = exports / "local_dir" / "readonly.txt"
    ro_file.write_text("ro", encoding="utf-8")
    os.chmod(ro_file, 0o444)

    core_winlinks.safe_rmtree(exports)
    assert not exports.exists()
    assert precious.is_file()
    assert precious.read_text(encoding="utf-8") == "do-not-delete"
