"""AV 静默删除检测。

本仓库被 AV 盯上的目录（exploitdb / samples / exports / cases / work）全部在
`.gitignore` 里，删除后 `git status` 依然 clean。2026-10-06 火绒实时扫描在
robocopy 期间删掉了 exploitdb/exploits/** 下 141 个文件，是靠事后人工 diff
两棵树才发现的 —— 这组用例守住"删除会出声"。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[2]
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
    """接受部分删除后不应被反复报告 —— 刷新后的基线只保留幸存文件。"""
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    (watched / "survivor.bin").write_bytes(b"s")
    watch.save_manifest(watch.snapshot())
    (watched / "a.bin").unlink()

    _, first = _run(capsys, "--check")
    assert first["missing_count"] == 1

    _, second = _run(capsys, "--check")
    assert second["missing_count"] == 0, "基线未刷新"


def test_baseline_preserved_on_scan_failure_when_current_empty(tmp_path, monkeypatch, capsys):
    """当监视目录全空（如外部盘离线或断链）时，必须保护基线不被静默清空。"""
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    watch.save_manifest(watch.snapshot())
    (watched / "a.bin").unlink()

    code, report = _run(capsys, "--check")
    assert report["overall"] == "SCAN-FAILED"
    saved = watch.load_manifest()
    assert saved is not None and len(saved) == 1
    assert "watched/a.bin" in saved

def test_baseline_preserved_on_partial_offline_subjunction(tmp_path, monkeypatch, capsys):
    """当子目录为断链 junction（部分离线，本地仍有其他文件）时，必须检测出 broken_junctions 并阻止基线被裁剪。"""
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "local.bin").write_bytes(b"local")
    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "big1.bin").write_bytes(b"1")
    (outside / "big2.bin").write_bytes(b"2")

    junc = watched / "sub"
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(outside), str(junc))
        else:
            junc.symlink_to(outside, target_is_directory=True)
    except (ImportError, OSError, AttributeError) as exc:
        pytest.skip(f"junction/symlink creation unavailable: {exc}")

    manifest = watch.snapshot()
    assert len(manifest) == 3
    watch.save_manifest(manifest)

    # 模拟外部目标盘/目录掉线
    (outside / "big1.bin").unlink()
    (outside / "big2.bin").unlink()
    outside.rmdir()

    code, report = _run(capsys, "--check")
    assert report["overall"] == "SCAN-FAILED"
    assert "broken_junctions" in report
    assert "watched/sub" in report["broken_junctions"]

    saved = watch.load_manifest()
    assert saved is not None
    assert len(saved) == 3
    assert "watched/sub/big1.bin" in saved


def test_baseline_preserved_on_massive_drop_threshold(tmp_path, monkeypatch, capsys):
    """当文件丢失率超过 10% 阈值时，自动触发 SCAN-FAILED 阻断基线静默被裁。"""
    watched = _isolate(monkeypatch, tmp_path)
    for i in range(20):
        (watched / f"file_{i}.bin").write_bytes(b"data")
    watch.save_manifest(watch.snapshot())

    for i in range(5):
        (watched / f"file_{i}.bin").unlink()

    code, report = _run(capsys, "--check")
    assert report["overall"] == "SCAN-FAILED"
    assert "Abnormal drop" in report["error"]

    saved = watch.load_manifest()
    assert saved is not None
    assert len(saved) == 20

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

def test_snapshot_resolves_junction_targets(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "keep.bin").write_bytes(b"k")
    target_dir = tmp_path / "outside_target"
    target_dir.mkdir()
    (target_dir / "external.bin").write_bytes(b"e" * 50)
    junction_path = watched / "junction_dir"
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(target_dir), str(junction_path))
        else:
            junction_path.symlink_to(target_dir, target_is_directory=True)
    except (ImportError, OSError, AttributeError) as exc:
        pytest.skip(f"junction/symlink creation unavailable: {exc}")

    manifest = watch.snapshot()
    assert "watched/keep.bin" in manifest
    assert "watched/junction_dir/external.bin" in manifest
    assert manifest["watched/junction_dir/external.bin"]["size"] == 50

    watch.save_manifest(manifest)
    (target_dir / "external.bin").unlink()
    code, report = _run(capsys, "--check", "--no-update")
    assert report["overall"] == "LOSS-DETECTED"
    assert report["missing_count"] == 1
    assert report["missing"] == ["watched/junction_dir/external.bin"]

def test_snapshot_handles_directory_loop_without_recursion(tmp_path, monkeypatch):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "keep.bin").write_bytes(b"k")
    sub = watched / "sub"
    sub.mkdir()
    (sub / "nested.bin").write_bytes(b"n")
    loop = sub / "loop"
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(watched), str(loop))
        else:
            loop.symlink_to(watched, target_is_directory=True)
    except (ImportError, OSError, AttributeError) as exc:
        pytest.skip(f"junction/symlink creation unavailable: {exc}")

    manifest = watch.snapshot()
    assert "watched/keep.bin" in manifest
    assert "watched/sub/nested.bin" in manifest
    assert not any("loop/loop" in key for key in manifest)

def test_snapshot_aborted_on_broken_junction_unless_forced(tmp_path, monkeypatch, capsys):
    """当存在断链 junction 时，--snapshot 默认拒绝覆盖基线，除非传入 --force。"""
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "keep.bin").write_bytes(b"k")
    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "out.bin").write_bytes(b"o")

    junc = watched / "broken_sub"
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(outside), str(junc))
        else:
            junc.symlink_to(outside, target_is_directory=True)
    except (ImportError, OSError, AttributeError) as exc:
        pytest.skip(f"junction/symlink creation unavailable: {exc}")

    # 外部目标删除，造成断链
    (outside / "out.bin").unlink()
    outside.rmdir()

    code, report = _run(capsys, "--snapshot")
    assert code == 1
    assert report["overall"] == "SNAPSHOT-ABORTED"
    assert "broken_junctions" in report

    # 带 --force 允许强制覆写
    code, report = _run(capsys, "--snapshot", "--force")
    assert code == 0
    assert report["action"] == "snapshot"


def test_subroot_zero_drop_triggers_scan_failed_even_below_global_threshold(tmp_path, monkeypatch, capsys):
    """当小目标（如 samples/ctf 占总量 <10%）整体掉线/清空时，按 sub-root 分组熔断，拒绝裁减基线。"""
    watched = _isolate(monkeypatch, tmp_path)
    main_dir = watched / "main"
    main_dir.mkdir()
    for i in range(95):
        (main_dir / f"file_{i}.bin").write_bytes(b"data")

    sub_dir = watched / "sub"
    sub_dir.mkdir()
    for i in range(5):
        (sub_dir / f"small_{i}.bin").write_bytes(b"small")

    # Baseline: 100 files total (sub has 5% of files)
    manifest = watch.snapshot()
    assert len(manifest) == 100
    watch.save_manifest(manifest)

    # 仅删光 sub 目录的 5 个文件（5% < 10% 全局阈值，但 sub subroot 整体归零）
    for i in range(5):
        (sub_dir / f"small_{i}.bin").unlink()

    code, report = _run(capsys, "--check")
    assert code == 1
    assert report["overall"] == "SCAN-FAILED"
    assert "empty_subroots" in report
    assert any("watched/sub" in s for s in report["empty_subroots"])

    # 基线仍然完整保留 100 条
    saved = watch.load_manifest()
    assert saved is not None and len(saved) == 100


def test_drop_below_threshold_without_zeroed_subroot_is_normal_loss_detected(tmp_path, monkeypatch, capsys):
    """正常小额删除（如 8% < 10% 阈值且无 sub-root 归零），属于正常 AV 捕获，判定为 LOSS-DETECTED 并刷新基线。"""
    watched = _isolate(monkeypatch, tmp_path)
    main_dir = watched / "main"
    main_dir.mkdir()
    for i in range(100):
        (main_dir / f"file_{i}.bin").write_bytes(b"data")

    manifest = watch.snapshot()
    assert len(manifest) == 100
    watch.save_manifest(manifest)

    # 删 8 个文件（8% 跌幅，main subroot 仍剩 92 个文件）
    for i in range(8):
        (main_dir / f"file_{i}.bin").unlink()

    code, report = _run(capsys, "--check")
    assert code == 0, "非 strict 模式且正常 LOSS-DETECTED 时返回 0"
    assert report["overall"] == "LOSS-DETECTED"
    assert report["missing_count"] == 8

    # 基线正常刷新为 92 条
    saved = watch.load_manifest()
    assert saved is not None and len(saved) == 92


def _make_junction(target: Path, link: Path) -> bool:
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)
        return True
    except (ImportError, OSError, AttributeError):
        return False


def test_sibling_junctions_are_separate_storage_boundaries(tmp_path, monkeypatch, capsys):
    """两个同级 junction 挂在同一个父目录下，其中一个被清空时必须熔断。

    按路径深度分组会把它们合并成 `watched/grp`，另一个 junction 的文件让
    该组始终非零，离线目标就永远报不出来。分组必须落在 junction 边界上。
    """
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "grp").mkdir()
    a, b = tmp_path / "target_a", tmp_path / "target_b"
    for t in (a, b):
        t.mkdir()
        for i in range(10):
            (t / f"f{i}.bin").write_bytes(b"x")
    if not _make_junction(a, watched / "grp" / "linkA"):
        pytest.skip("junction/symlink creation unavailable")
    if not _make_junction(b, watched / "grp" / "linkB"):
        pytest.skip("junction/symlink creation unavailable")

    groups: dict[str, int] = {}
    manifest = watch.snapshot(groups=groups)
    assert set(groups) == {"watched/grp/linkA", "watched/grp/linkB"}
    watch.save_manifest(manifest, groups=list(groups))

    # linkB 的目标被清空（仍挂载，因此 broken_junctions 不会触发）
    for i in range(10):
        (b / f"f{i}.bin").unlink()

    code, report = _run(capsys, "--check")
    assert code == 1
    assert report["overall"] == "SCAN-FAILED"
    assert any("watched/grp/linkB" in s for s in report["empty_subroots"])
    assert len(watch.load_manifest() or {}) == 20, "基线必须原样保留"


def test_junction_watched_root_is_a_single_boundary(tmp_path, monkeypatch):
    """监视根本身是 junction 时整棵树算一个存储边界，不按一级目录再拆。"""
    watched = _isolate(monkeypatch, tmp_path)
    target = tmp_path / "external"
    (target / "inner" / "deep").mkdir(parents=True)
    (target / "top.bin").write_bytes(b"t")
    (target / "inner" / "mid.bin").write_bytes(b"m")
    (target / "inner" / "deep" / "low.bin").write_bytes(b"l")
    if not _make_junction(target, watched / "linked"):
        pytest.skip("junction/symlink creation unavailable")

    monkeypatch.setattr(watch, "WATCHED_DIRS", ["watched/linked"])
    groups: dict[str, int] = {}
    manifest = watch.snapshot(groups=groups)
    assert len(manifest) == 3
    assert set(groups) == {"watched/linked"}


def test_group_zeroing_requires_multiple_files(tmp_path, monkeypatch, capsys):
    """单文件边界被删不等于离线 —— 不能把普通删除变成硬阻断。"""
    watched = _isolate(monkeypatch, tmp_path)
    single = watched / "single"
    single.mkdir()
    (single / "only.bin").write_bytes(b"o")
    (watched / "keep.bin").write_bytes(b"k")

    groups: dict[str, int] = {}
    manifest = watch.snapshot(groups=groups)
    watch.save_manifest(manifest, groups=list(groups))

    (single / "only.bin").unlink()
    code, report = _run(capsys, "--check")
    assert code == 0
    assert report["overall"] == "LOSS-DETECTED"
    assert report["missing_count"] == 1


def test_manifest_records_groups_and_survives_reload(tmp_path, monkeypatch):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "alpha").mkdir()
    (watched / "beta").mkdir()
    (watched / "alpha" / "a.bin").write_bytes(b"a")
    (watched / "beta" / "b.bin").write_bytes(b"b")

    groups: dict[str, int] = {}
    manifest = watch.snapshot(groups=groups)
    watch.save_manifest(manifest, groups=list(groups))

    assert watch.load_groups() == ["watched/alpha", "watched/beta"]
    raw = json.loads(watch.MANIFEST.read_text(encoding="utf-8"))
    assert raw["schema"] == 3


def test_group_of_prefers_deepest_prefix():
    groups = ["samples", "samples/ctf", "samples/ctf/nested"]
    assert watch.group_of("samples/ctf/nested/f.bin", groups) == "samples/ctf/nested"
    assert watch.group_of("samples/ctf/other/f.bin", groups) == "samples/ctf"
    assert watch.group_of("samples/loose.bin", groups) == "samples"
    assert watch.group_of("unrelated/x", groups) == "unrelated"


def test_check_without_baseline_short_circuits_before_snapshot(tmp_path, monkeypatch, capsys):
    _isolate(monkeypatch, tmp_path)

    def _forbid_snapshot(*args, **kwargs):
        raise AssertionError("snapshot() must not run when baseline manifest is absent")

    monkeypatch.setattr(watch, "snapshot", _forbid_snapshot)
    code, report = _run(capsys, "--check")

    assert code == 0
    assert report["overall"] == "NO-BASELINE"


def test_group_counts_exclude_bool_and_check_survives_corrupt_file_entry(tmp_path, monkeypatch, capsys):
    watched = _isolate(monkeypatch, tmp_path)
    (watched / "a.bin").write_bytes(b"x")
    watch.MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    watch.MANIFEST.write_text(
        json.dumps(
            {
                "schema": 3,
                "groups": ["watched"],
                "group_counts": {"watched": 1, "bad_bool": True},
                "files": {"watched/a.bin": "not-a-dict"},
            }
        ),
        encoding="utf-8",
    )
    assert watch.load_group_counts() == {"watched": 1}
    assert watch.zeroed_groups({"bad_bool": True}, {}, min_files=1) == []

    code, report = _run(capsys, "--check", "--no-update")
    assert code == 0
    assert report["size_changed_count"] == 1
    assert report["size_changed"] == ["watched/a.bin"]

