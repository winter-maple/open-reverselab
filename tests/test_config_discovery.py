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
