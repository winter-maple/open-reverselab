from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from conftest import load_script_module

winlinks = load_script_module("scripts/misc/_winlinks.py", "winlinks_test")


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
        return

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
        except (OSError, NotImplementedError):
            return

        assert winlinks.is_reparse_point(link)
        # file symlink is not a directory junction
        assert not winlinks.is_junction(link)
        assert winlinks.is_link_or_junction(link)
