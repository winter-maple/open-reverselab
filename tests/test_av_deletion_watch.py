"""AV 静默删除检测。

本仓库被 AV 盯上的目录（exploitdb / samples / exports / cases / work）全部在
`.gitignore` 里，删除后 `git status` 依然 clean。2026-10-06 火绒实时扫描在
robocopy 期间删掉了 exploitdb/exploits/** 下 141 个文件，是靠事后人工 diff
两棵树才发现的 —— 这组用例守住"删除会出声"。
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "misc" / "av_deletion_watch.py"

watch = load_script_module("scripts/misc/av_deletion_watch.py", "av_deletion_watch_test")


def _run(capsys, *args: str) -> tuple[int, dict]:
    """进程内调用 main()。

    不能用 subprocess：子进程会重新 import 模块、拿回真实的 ROOT/MANIFEST，
    monkeypatch 的隔离目录对它不可见。
    """
    saved = sys.argv
    sys.argv = [str(SCRIPT), *args]
    try:
        code = watch.main()
    finally:
        sys.argv = saved
    return code, json.loads(capsys.readouterr().out)


def _isolate(monkeypatch, tmp_path: Path) -> Path:
    """把被监视目录和状态文件都指到 tmp，避免碰真实工作区。"""
    watched = tmp_path / "watched"
    watched.mkdir()
    monkeypatch.setattr(watch, "ROOT", tmp_path)
    monkeypatch.setattr(watch, "WATCHED_DIRS", ["watched"])
    monkeypatch.setattr(watch, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(watch, "MANIFEST", tmp_path / "state" / "manifest.json")
    return watched


def test_snapshot_records_file_metadata(tmp_path, monkeypatch):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x" * 10)
    (watched / "sub").mkdir()
    (watched / "sub" / "b.bin").write_bytes(b"y" * 20)

    manifest = watch.snapshot()

    assert set(manifest) == {"watched/a.bin", "watched/sub/b.bin"}
    assert manifest["watched/a.bin"]["size"] == 10
    assert manifest["watched/sub/b.bin"]["size"] == 20


def test_snapshot_skips_noise_dirs_and_symlinks(tmp_path, monkeypatch):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "keep.bin").write_bytes(b"k")
    for noise in ["__pycache__", "node_modules", ".venv"]:
        (watched / noise).mkdir()
        (watched / noise / "junk.bin").write_bytes(b"j")
    link = watched / "link.bin"
    try:
        link.symlink_to(watched / "keep.bin")
    except (OSError, NotImplementedError):
        pass

    manifest = watch.snapshot()

    assert "watched/keep.bin" in manifest
    assert not any("junk" in key for key in manifest)


def test_missing_file_is_reported(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x" * 10)
    (watched / "b.bin").write_bytes(b"y" * 10)
    watch.save_manifest(watch.snapshot())

    (watched / "a.bin").unlink()  # 模拟 AV 删除

    code, report = _run(capsys, "--check", "--no-update")
    assert report["overall"] == "LOSS-DETECTED"
    assert report["missing_count"] == 1
    assert report["missing"] == ["watched/a.bin"]
    assert code == 0, "非 strict 模式不应影响退出码"


def test_strict_mode_exits_nonzero_on_loss(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    watch.save_manifest(watch.snapshot())
    (watched / "a.bin").unlink()

    code, report = _run(capsys, "--check", "--no-update", "--strict")

    assert code == 1
    assert report["missing_count"] == 1


def test_clean_check_passes(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    watch.save_manifest(watch.snapshot())

    code, report = _run(capsys, "--check", "--no-update")

    assert code == 0
    assert report["overall"] == "PASS"
    assert report["missing_count"] == 0


def test_check_without_baseline_does_not_fail(tmp_path, monkeypatch, capsys):
    _isolate(monkeypatch, tmp_path)

    code, report = _run(capsys, "--check")

    assert code == 0
    assert report["overall"] == "NO-BASELINE"


def test_check_refreshes_baseline_by_default(tmp_path, monkeypatch, capsys):
    """接受一次删除后不应被反复报告 —— 否则这个检查会被无视。"""
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    watch.save_manifest(watch.snapshot())
    (watched / "a.bin").unlink()

    _, first = _run(capsys, "--check")
    assert first["missing_count"] == 1

    _, second = _run(capsys, "--check")
    assert second["missing_count"] == 0, "基线未刷新"


def test_size_change_is_reported_but_not_as_missing(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    target = watched / "a.bin"
    target.write_bytes(b"x" * 100)
    watch.save_manifest(watch.snapshot())

    target.write_bytes(b"x" * 50)  # 截断

    _, report = _run(capsys, "--check", "--no-update")

    assert report["missing_count"] == 0
    assert report["size_changed_count"] == 1
    assert report["size_changed"] == ["watched/a.bin"]
