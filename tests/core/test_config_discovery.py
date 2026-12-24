"""Tests for portable host/path discovery helpers in reverselab_mcp.config."""

from __future__ import annotations

from pathlib import Path

from reverselab_mcp import config


def test_discover_data_root_prefers_env_then_sibling_then_none(tmp_path, monkeypatch):
    repo = tmp_path / "open-reverselab"
    repo.mkdir()

    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    assert config._discover_data_root(repo) is None

    sibling = tmp_path / "lab-data"
    sibling.mkdir()
    assert config._discover_data_root(repo) == sibling.resolve()

    custom = tmp_path / "custom-data"
    monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(custom))
    assert config._discover_data_root(repo) == custom.resolve()


def test_discover_host_python_prefers_env_and_highest_localappdata_version(tmp_path, monkeypatch):
    monkeypatch.delenv("REVERSELAB_HOST_PYTHON", raising=False)

    py_root = tmp_path / "Programs" / "Python"
    py312 = py_root / "Python312" / "python.exe"
    py314 = py_root / "Python314" / "python.exe"
    py312.parent.mkdir(parents=True)
    py314.parent.mkdir(parents=True)
    py312.write_text("", encoding="utf-8")
    py314.write_text("", encoding="utf-8")

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert config._discover_host_python(is_windows=True) == py314

    custom_py = tmp_path / "custom-python.exe"
    custom_py.write_text("", encoding="utf-8")
    monkeypatch.setenv("REVERSELAB_HOST_PYTHON", str(custom_py))
    assert config._discover_host_python(is_windows=True) == custom_py


def test_discover_mumu_cli_respects_env_and_sibling_fallback(tmp_path, monkeypatch):
    repo = tmp_path / "open-reverselab"
    repo.mkdir()

    monkeypatch.delenv("MUMU_CLI_EXE", raising=False)
    monkeypatch.setattr(config.shutil, "which", lambda _name: None)
    assert config._discover_mumu_cli(repo, is_windows=True) == (
        tmp_path / "MuMuPlayer" / "nx_main" / "mumu-cli.exe"
    )
    assert config._discover_mumu_cli(repo, is_windows=False) == Path("mumu-cli")

    env_cli = tmp_path / "bin" / "mumu-cli.exe"
    monkeypatch.setenv("MUMU_CLI_EXE", str(env_cli))
    assert config._discover_mumu_cli(repo, is_windows=True) == env_cli


def test_find_rizin_exe_prefers_standalone_and_isolates_missing_siblings(tmp_path, monkeypatch):
    standalone = tmp_path / "rizin"
    (standalone / "bin").mkdir(parents=True)
    rz_bin = standalone / "bin" / "rz-bin.exe"
    rz_bin.write_text("", encoding="utf-8")

    cutter = tmp_path / "Cutter" / "Cutter-v2.5.0"
    cutter.mkdir(parents=True)
    cutter_rizin = cutter / "rizin.exe"
    cutter_rizin.write_text("", encoding="utf-8")

    monkeypatch.setattr(config.shutil, "which", lambda _name: None)

    assert config.find_rizin_exe(["rz-bin.exe"], "rz-bin", standalone_root=standalone, cutter_root=cutter) == rz_bin
    assert config.find_rizin_exe(["rizin.exe"], "rizin", standalone_root=standalone, cutter_root=cutter) == cutter_rizin

    # Missing rz-hash must raise only for itself without clobbering rz-bin/rizin
    import pytest

    with pytest.raises(FileNotFoundError):
        config.find_rizin_exe(["rz-hash.exe"], "rz-hash", standalone_root=standalone, cutter_root=cutter)


def test_find_first_glob_matches_cutter_nested_and_flat_layouts(tmp_path):
    v24 = tmp_path / "Cutter-v2.4.1" / "Cutter-v2.4.1"
    v24.mkdir(parents=True)
    assert config._find_first_glob(tmp_path, ("Cutter/Cutter-*", "Cutter-*/Cutter-*"), "Cutter") == v24

    v25 = tmp_path / "Cutter" / "Cutter-v2.5.0"
    v25.mkdir(parents=True)
    assert config._find_first_glob(tmp_path, ("Cutter/Cutter-*", "Cutter-*/Cutter-*"), "Cutter") == v25


def test_winlinks_safe_probes_survive_oserror(tmp_path, monkeypatch):
    from reverselab_core.winlinks import safe_exists, safe_is_dir, safe_is_file

    probe = tmp_path / "blocked"

    def _boom(self):
        raise OSError(448, "RedirectionTrust blocked")

    monkeypatch.setattr(Path, "exists", _boom)
    monkeypatch.setattr(Path, "is_dir", _boom)
    monkeypatch.setattr(Path, "is_file", _boom)

    assert safe_exists(probe) is False
    assert safe_is_dir(probe) is False
    assert safe_is_file(probe) is False


def test_toolchain_natural_version_sorting_and_corrupt_registry_resilience(tmp_path, monkeypatch):
    import os

    from reverselab_core import toolchain

    # Ghidra: ghidra_11.4_PUBLIC > ghidra_9.2_PUBLIC
    common_dir = tmp_path / "common"
    (common_dir / "ghidra_9.2_PUBLIC" / "support").mkdir(parents=True)
    (common_dir / "ghidra_11.4_PUBLIC" / "support").mkdir(parents=True)
    monkeypatch.delenv("GHIDRA_HEADLESS_BAT", raising=False)
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    gh_root, _ = toolchain.find_ghidra(tmp_path, tools_common_dir=common_dir, is_windows=True)
    assert gh_root.name == "ghidra_11.4_PUBLIC"

    # Cutter: Cutter-v2.10.0 > Cutter-v2.9.0
    win_dir = tmp_path / "windows"
    (win_dir / "Cutter" / "Cutter-v2.9.0").mkdir(parents=True)
    (win_dir / "Cutter" / "Cutter-v2.10.0").mkdir(parents=True)
    cutter_root = toolchain.find_cutter_root(tmp_path, tools_windows_dir=win_dir)
    assert cutter_root.name == "Cutter-v2.10.0"

    # Rizin: rizin-v0.10.0 > rizin-v0.9.0
    rz_root = tmp_path / "rizin_standalone"
    rz9 = rz_root / "rizin-v0.9.0" / "rz-bin.exe"
    rz10 = rz_root / "rizin-v0.10.0" / "rz-bin.exe"
    rz9.parent.mkdir(parents=True)
    rz10.parent.mkdir(parents=True)
    rz9.write_bytes(b"MZ")
    rz10.write_bytes(b"MZ")
    found_rz = toolchain.find_rizin_exe(
        ["rz-bin.exe"],
        "rz-bin",
        standalone_root=rz_root,
        cutter_root=tmp_path / "no-cutter",
        which_fn=lambda _: None,
    )
    assert found_rz == rz10

    # IDA: IDA Pro 10.0 > IDA Pro 9.1
    pf_dir = tmp_path / "ProgramFiles"
    ida9 = pf_dir / "IDA Pro 9.1" / "idat64.exe"
    ida10 = pf_dir / "IDA Pro 10.0" / "idat64.exe"
    ida9.parent.mkdir(parents=True)
    ida10.parent.mkdir(parents=True)
    ida9.write_bytes(b"MZ")
    ida10.write_bytes(b"MZ")
    monkeypatch.delenv("REVERSELAB_IDA_EXE", raising=False)
    monkeypatch.delenv("IDA_HOME", raising=False)
    monkeypatch.setenv("ProgramFiles", str(pf_dir))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "no-pf86"))
    found_ida, ida_src = toolchain.describe_ida_executable(
        is_windows=True,
        which_fn=lambda _: None,
        include_registry=False,
    )
    assert found_ida == ida10
    assert ida_src == "IDA Pro 10.0"

    # resolve_registry_path breaks equal-mtime ties with natural version ordering
    reg_bins = tmp_path / "tools" / "bin"
    reg_bins.mkdir(parents=True)
    t9 = reg_bins / "tool-v9.exe"
    t10 = reg_bins / "tool-v10.exe"
    t9.write_bytes(b"MZ")
    t10.write_bytes(b"MZ")
    same_mtime = 1_700_000_000.0
    os.utime(t9, (same_mtime, same_mtime))
    os.utime(t10, (same_mtime, same_mtime))
    assert toolchain.resolve_registry_path("tools/bin/tool-v*.exe", tmp_path) == t10.resolve()

    # Corrupt JSON and non-dict JSON return None cleanly
    reg_file = tmp_path / "tools" / "ai-tool-registry.json"
    reg_file.write_text("{not valid json", encoding="utf-8")
    assert toolchain.resolve_tool_by_id("demo.tool", tmp_path) is None

    reg_file.write_text("[]", encoding="utf-8")
    assert toolchain.find_tool_entry("demo.tool", tmp_path) is None
    assert toolchain.resolve_tool_by_id("demo.tool", tmp_path) is None
