from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]
setup_junctions = load_script_module("scripts/misc/setup_junctions.py", "setup_junctions_test")

SKELETON_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.tools.json"
LOCAL_MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.json"


def test_tools_skeleton_is_valid_and_has_no_data_entries():
    """Tracked skeleton carries only public tool entries; data entries must stay local."""
    assert SKELETON_PATH.is_file()
    data = json.loads(SKELETON_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 30
    for entry in data:
        assert set(entry) == {"link", "base", "target_rel"}
        assert entry["base"] in {"tools", "relative"}


def test_local_manifest_when_present_is_valid_full_manifest():
    """junctions_manifest.json is machine-local; when generated it must be a valid full manifest."""
    if not LOCAL_MANIFEST_PATH.is_file():
        pytest.skip("local manifest is generated per machine (setup_junctions.py --write-manifest)")
    data = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 30
    for entry in data:
        assert set(entry) == {"link", "base", "target_rel"}
        assert entry["base"] in {"tools", "data", "relative"}
    assert any(entry["base"] == "data" for entry in data)


def test_load_skeleton_filters_data_entries(tmp_path):
    """A legacy full manifest passed as skeleton must not leak its (stale) data entries."""
    legacy = tmp_path / "full_manifest.json"
    legacy.write_text(
        json.dumps(
            [
                {"link": "tools/android/jadx", "base": "tools", "target_rel": "android/jadx"},
                {"link": "cases/private-case-name", "base": "data", "target_rel": "cases/private-case-name"},
            ]
        ),
        encoding="utf-8",
    )
    assert setup_junctions.load_skeleton(legacy) == [
        {"link": "tools/android/jadx", "base": "tools", "target_rel": "android/jadx"},
    ]


def _make_data_root(tmp_path: Path) -> Path:
    """Fake DATA_ROOT covering every convention mode plus the known exceptions."""
    data_root = tmp_path / "data_root"
    # cases: flat children; stray files must never produce entries
    (data_root / "cases" / "case-a").mkdir(parents=True)
    (data_root / "cases" / "case-b").mkdir()
    (data_root / "cases" / "notes.txt").write_text("file, not a case", encoding="utf-8")
    # exports: children category, whole category, unknown category (defaults to whole)
    (data_root / "exports" / "android" / "report-1").mkdir(parents=True)
    (data_root / "exports" / "android" / "meta.json").write_text("file child ignored", encoding="utf-8")
    (data_root / "exports" / "ctf" / "never-linked-child").mkdir(parents=True)
    (data_root / "exports" / "brand-new").mkdir(parents=True)
    # patches: whole category
    (data_root / "patches" / "android").mkdir(parents=True)
    # projects: children, whole, and an empty children dir (projects/misc-style: zero entries)
    (data_root / "projects" / "general" / "esp-framework").mkdir(parents=True)
    (data_root / "projects" / "misc").mkdir(parents=True)
    (data_root / "projects" / "custom-project").mkdir(parents=True)
    # samples: children + whole
    (data_root / "samples" / "android" / "apk-x").mkdir(parents=True)
    (data_root / "samples" / "custom-sample").mkdir(parents=True)
    # work: repo-root junction target
    (data_root / "work").mkdir()
    return data_root


def test_synthesize_data_entries_follows_conventions(tmp_path):
    entries = setup_junctions.synthesize_data_entries(_make_data_root(tmp_path))
    assert entries == [
        {"link": "cases/case-a", "base": "data", "target_rel": "cases/case-a"},
        {"link": "cases/case-b", "base": "data", "target_rel": "cases/case-b"},
        {"link": "exports/android/report-1", "base": "data", "target_rel": "exports/android/report-1"},
        {"link": "exports/brand-new", "base": "data", "target_rel": "exports/brand-new"},
        {"link": "exports/ctf", "base": "data", "target_rel": "exports/ctf"},
        {"link": "patches/android", "base": "data", "target_rel": "patches/android"},
        {"link": "projects/custom-project", "base": "data", "target_rel": "projects/custom-project"},
        {"link": "projects/general/esp-framework", "base": "data", "target_rel": "projects/general/esp-framework"},
        {"link": "samples/android/apk-x", "base": "data", "target_rel": "samples/android/apk-x"},
        {"link": "samples/custom-sample", "base": "data", "target_rel": "samples/custom-sample"},
        {"link": "work", "base": "data", "target_rel": "work"},
    ]


def test_synthesize_data_entries_skips_missing_root_and_missing_root_link(tmp_path):
    # Entire data root absent -> no entries (and no stray "work" root link).
    assert setup_junctions.synthesize_data_entries(tmp_path / "missing") == []
    # Data root present without a work dir -> no root-link entry.
    data_root = tmp_path / "partial"
    (data_root / "cases" / "case-a").mkdir(parents=True)
    assert setup_junctions.synthesize_data_entries(data_root) == [
        {"link": "cases/case-a", "base": "data", "target_rel": "cases/case-a"},
    ]


def test_build_effective_manifest_orders_and_writes_idempotently(tmp_path):
    data_root = _make_data_root(tmp_path)
    skeleton = [{"link": "tools/android/jadx", "base": "tools", "target_rel": "android/jadx"}]

    merged = setup_junctions.build_effective_manifest(skeleton, data_root)
    # Convention-top data entries first, skeleton in the middle, repo-root data links last.
    assert merged[0]["link"] == "cases/case-a"
    assert merged[-1]["link"] == "work"
    assert merged[-2] == skeleton[0]

    out = tmp_path / "junctions_manifest.json"
    setup_junctions.write_local_manifest(merged, out)
    first = out.read_text(encoding="utf-8")
    setup_junctions.write_local_manifest(setup_junctions.build_effective_manifest(skeleton, data_root), out)
    assert out.read_text(encoding="utf-8") == first
    assert json.loads(first)[0]["base"] == "data"
    assert json.loads(first)[-1]["link"] == "work"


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


def test_check_and_create_on_merged_view(tmp_path, monkeypatch):
    """--check/--create operate on skeleton + synthesized data entries without machine-specific paths."""
    tools_root = tmp_path / "tools_root"
    data_root = _make_data_root(tmp_path)
    tools_root.mkdir()

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(setup_junctions, "ROOT", repo)

    skeleton = [{"link": "tools/subtool", "base": "tools", "target_rel": "subtool"}]
    manifest = setup_junctions.build_effective_manifest(skeleton, data_root)
    assert len(manifest) == 12  # 1 tool + 11 synthesized data entries

    res = setup_junctions.check_junctions(manifest, tools_root, data_root)
    assert res["total"] == 12
    assert res["missing_link_count"] == 12

    c_res = setup_junctions.create_junctions(manifest, tools_root, data_root)
    assert c_res["created_count"] == 12
    assert c_res["failed_count"] == 0

    res2 = setup_junctions.check_junctions(manifest, tools_root, data_root)
    assert res2["valid_count"] == 12
    assert res2["missing_link_count"] == 0


def test_local_conventions_override_merges_cleanly(tmp_path):
    cfg = tmp_path / "junction-conventions.json"
    cfg.write_text(
        json.dumps(
            {
                "tools_root": str(tmp_path / "custom-tools"),
                "data_root": str(tmp_path / "custom-data"),
                "data_top_conventions": {
                    "samples": {"custom-children": "children"},
                },
            }
        ),
        encoding="utf-8",
    )
    loaded = setup_junctions.load_local_conventions(cfg)
    merged = setup_junctions.effective_data_conventions(loaded)
    assert merged["samples"]["custom-children"] == "children"
    assert merged["samples"]["android"] == "children"

    data_root = tmp_path / "custom-data"
    (data_root / "samples" / "custom-children" / "child-1").mkdir(parents=True)
    entries = setup_junctions.synthesize_data_entries(data_root, conventions=merged)
    assert entries == [
        {
            "link": "samples/custom-children/child-1",
            "base": "data",
            "target_rel": "samples/custom-children/child-1",
        }
    ]


def test_synthesize_whole_top_and_json_write_manifest_purity(tmp_path, monkeypatch, capsys):
    data_root = tmp_path / "data_root"
    (data_root / "archives" / "nested").mkdir(parents=True)
    entries = setup_junctions.synthesize_data_entries(data_root, conventions={"archives": "whole"})
    assert entries == [{"link": "archives", "base": "data", "target_rel": "archives"}]

    # --json + --check + --write-manifest must emit pure JSON without trailing plain text.
    repo = tmp_path / "repo"
    repo.mkdir()
    skeleton = tmp_path / "skeleton.json"
    skeleton.write_text("[]", encoding="utf-8")
    local_manifest = tmp_path / "local_manifest.json"
    monkeypatch.setattr(setup_junctions, "ROOT", repo)
    monkeypatch.setattr(setup_junctions, "LOCAL_MANIFEST_PATH", local_manifest)
    monkeypatch.setattr(
        "sys.argv",
        [
            "setup_junctions.py",
            "--check",
            "--write-manifest",
            "--json",
            "--manifest",
            str(skeleton),
            "--tools-root",
            str(tmp_path / "tools"),
            "--data-root",
            str(data_root),
        ],
    )
    setup_junctions.main()
    parsed = json.loads(capsys.readouterr().out)
    assert "manifest_written" in parsed
    assert local_manifest.is_file()


def test_setup_junctions_rejects_traversal_and_nested_junction_mutation(tmp_path, monkeypatch):
    tools_root = tmp_path / "tools_root"
    data_root = tmp_path / "data_root"
    tools_root.mkdir()
    data_root.mkdir()

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(setup_junctions, "ROOT", repo)

    # Traversal / absolute paths / unknown bases are rejected in both check and create
    bad_manifest = [
        {"link": "../escape", "base": "tools", "target_rel": "ok"},
        {"link": "tools/good", "base": "tools", "target_rel": "../../outside"},
        {"link": "tools/abs", "base": "tools", "target_rel": str(tmp_path / "outside")},
        {"link": "tools/badbase", "base": "unknown", "target_rel": "sub"},
    ]
    c_res = setup_junctions.create_junctions(bad_manifest, tools_root, data_root)
    assert c_res["created_count"] == 0
    assert c_res["failed_count"] == 4
    assert not (tmp_path / "escape").exists()

    chk = setup_junctions.check_junctions(bad_manifest, tools_root, data_root)
    assert chk["wrong_target_count"] == 4

    # Creating a nested junction inside an existing junction must be refused so external roots are never mutated
    nested_manifest = [
        {"link": "tools/parent", "base": "tools", "target_rel": "parent"},
        {"link": "tools/parent/child", "base": "relative", "target_rel": "tools/other"},
    ]
    nested_res = setup_junctions.create_junctions(nested_manifest, tools_root, data_root)
    assert nested_res["created_count"] == 1
    assert nested_res["failed_count"] == 1
    assert "nested junction" in nested_res["failed"][0]["error"]
    assert not (tools_root / "parent" / "child").exists()

    # Unknown non-dict convention string does not crash synthesize_data_entries
    (data_root / "weird" / "sub").mkdir(parents=True)
    assert setup_junctions.synthesize_data_entries(data_root, conventions={"weird": "invalid-mode"}) == []


def test_tools_skeleton_has_no_nested_relative_junctions():
    data = json.loads(SKELETON_PATH.read_text(encoding="utf-8"))
    links = [entry["link"].strip("/") for entry in data]
    for entry in data:
        if entry["base"] == "relative":
            link = entry["link"].strip("/")
            assert not any(
                link.startswith(parent + "/") for parent in links if parent != link
            ), f"nested relative junction inside another junction: {entry}"


def test_setup_junctions_rejects_non_list_skeleton_and_malformed_entries(tmp_path, monkeypatch):
    bad_skeleton = tmp_path / "bad.json"
    bad_skeleton.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON array"):
        setup_junctions.load_skeleton(bad_skeleton)

    mixed_skeleton = tmp_path / "mixed.json"
    mixed_skeleton.write_text(
        json.dumps(["bad", 123, {"link": "tools/a", "base": "tools", "target_rel": "a"}]),
        encoding="utf-8",
    )
    assert setup_junctions.load_skeleton(mixed_skeleton) == [
        {"link": "tools/a", "base": "tools", "target_rel": "a"}
    ]

    repo = tmp_path / "repo"
    tools_root = tmp_path / "tools"
    data_root = tmp_path / "data"
    repo.mkdir()
    tools_root.mkdir()
    data_root.mkdir()
    monkeypatch.setattr(setup_junctions, "ROOT", repo)

    malformed = [
        {"link": "tools/missing_keys"},
        {"base": "tools", "target_rel": "no_link"},
        "not-a-dict",  # type: ignore[list-item]
    ]
    chk = setup_junctions.check_junctions(malformed, tools_root, data_root)
    assert chk["wrong_target_count"] == 3
    crt = setup_junctions.create_junctions(malformed, tools_root, data_root)
    assert crt["failed_count"] == 3

    nested_out = tmp_path / "sub" / "junctions_manifest.json"
    setup_junctions.write_local_manifest([], nested_out)
    assert nested_out.is_file()
