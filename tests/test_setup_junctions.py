from __future__ import annotations

import json
from pathlib import Path
from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[1]
setup_junctions = load_script_module("scripts/misc/setup_junctions.py", "setup_junctions_test")


def test_manifest_file_exists_and_is_valid():
    manifest_path = ROOT / "scripts" / "misc" / "junctions_manifest.json"
    assert manifest_path.is_file()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 100
    for entry in data:
        assert "link" in entry
        assert "base" in entry
        assert "target_rel" in entry
        assert entry["base"] in {"tools", "data", "relative"}


def test_check_junctions_on_mock_tree(tmp_path, monkeypatch):
    tools_root = tmp_path / "tools_root"
    data_root = tmp_path / "data_root"
    tools_root.mkdir()
    data_root.mkdir()

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(setup_junctions, "ROOT", repo)

    manifest = [
        {"link": "tools/subtool", "base": "tools", "target_rel": "subtool"},
        {"link": "cases/case1", "base": "data", "target_rel": "cases/case1"},
    ]

    # First check: links do not exist
    res = setup_junctions.check_junctions(manifest, tools_root, data_root)
    assert res["total"] == 2
    assert res["valid_count"] == 0
    assert res["missing_link_count"] == 2

    # Create junctions
    c_res = setup_junctions.create_junctions(manifest, tools_root, data_root)
    assert c_res["created_count"] == 2
    assert c_res["failed_count"] == 0

    # Second check: should now be valid
    res2 = setup_junctions.check_junctions(manifest, tools_root, data_root)
    assert res2["valid_count"] == 2
    assert res2["missing_link_count"] == 0
