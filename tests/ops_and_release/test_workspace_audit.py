from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from conftest import load_script_module


workspace_audit = load_script_module("scripts/misc/workspace_audit.py", "workspace_audit_test")


def test_directory_usage_groups_files_by_top_level(tmp_path):
    (tmp_path / "exports").mkdir()
    (tmp_path / "exports" / "capture.bin").write_bytes(b"a" * 7)
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "summary.md").write_bytes(b"b" * 3)

    rows = {row["path"]: row for row in workspace_audit.directory_usage(tmp_path)}

    assert rows["exports"]["files"] == 1
    assert rows["exports"]["bytes"] == 7
    assert rows["notes"]["bytes"] == 3


def test_find_legacy_aliases_distinguishes_migrations_from_junctions(tmp_path, monkeypatch):
    (tmp_path / "exports" / "apk-reverse").mkdir(parents=True)
    pe_alias = tmp_path / "projects" / "pe-reverse"
    pe_alias.mkdir(parents=True)
    monkeypatch.setattr(workspace_audit, "is_link_or_junction", lambda path: Path(path) == pe_alias)

    aliases = workspace_audit.find_legacy_aliases(tmp_path)

    assert {(item["path"], item["kind"]) for item in aliases} == {
        ("exports/apk-reverse", "directory"),
        ("projects/pe-reverse", "junction"),
    }
    assert {item["canonical_path"] for item in aliases} == {
        "exports/android",
        "projects/windows",
    }
    assert workspace_audit.legacy_board_migrations(aliases) == [
        {
            "path": "exports/apk-reverse",
            "canonical_path": "exports/android",
            "kind": "directory",
        }
    ]


def test_directory_usage_and_legacy_aliases_handle_real_junction(tmp_path):
    import sys

    if sys.platform != "win32":
        pytest.skip("NTFS junction test requires Windows")

    import _winapi

    external = tmp_path / "external"
    external.mkdir()
    (external / "huge.bin").write_bytes(b"Z" * 4096)

    ws = tmp_path / "ws"
    (ws / "exports" / "android").mkdir(parents=True)
    (ws / "exports" / "local.bin").write_bytes(b"a" * 10)
    _winapi.CreateJunction(str(external), str(ws / "exports" / "ext_mount"))
    _winapi.CreateJunction(str(ws / "exports" / "android"), str(ws / "exports" / "apk-reverse"))

    rows = {row["path"]: row for row in workspace_audit.directory_usage(ws)}
    assert rows["exports"]["bytes"] == 10
    assert rows["exports"]["files"] == 1

    aliases = workspace_audit.find_legacy_aliases(ws)
    assert aliases == [
        {
            "path": "exports/apk-reverse",
            "canonical_path": "exports/android",
            "kind": "junction",
        }
    ]


def test_find_root_local_files_keeps_known_local_navigation_files(tmp_path):
    (tmp_path / "README.md").write_text("tracked", encoding="utf-8")
    (tmp_path / ".env").write_text("local", encoding="utf-8")
    (tmp_path / "LOCAL-WORKSPACE.md").write_text("local", encoding="utf-8")
    (tmp_path / "scratch.js").write_text("local", encoding="utf-8")

    result = workspace_audit.find_root_local_files(tmp_path, {"README.md"})

    assert result == ["scratch.js"]


def test_find_root_local_files_excludes_explicitly_ignored_names(tmp_path):
    (tmp_path / "README.md").write_text("tracked", encoding="utf-8")
    (tmp_path / "session.log").write_text("local", encoding="utf-8")
    (tmp_path / "scratch.js").write_text("local", encoding="utf-8")

    result = workspace_audit.find_root_local_files(
        tmp_path, {"README.md"}, {"session.log"}
    )

    assert result == ["scratch.js"]


def test_build_report_lists_git_ignored_root_files_as_information(tmp_path):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text("/session.log\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", ".gitignore"], check=True
    )
    (tmp_path / "session.log").write_text("local", encoding="utf-8")
    (tmp_path / "scratch.js").write_text("local", encoding="utf-8")

    report = workspace_audit.build_report(tmp_path, include_usage=False)

    assert report["ignored_root_local_files"] == ["session.log"]
    assert report["root_local_files"] == ["scratch.js"]


def test_has_actionable_findings_requires_a_clean_report():
    clean = {
        "untracked": {"count": 0},
        "root_local_files": [],
        "ignored_root_local_files": ["session.log"],
        "legacy_board_aliases": [],
        "git_errors": [],
    }
    dirty = {
        **clean,
        "legacy_board_aliases": [{"path": "exports/apk-reverse", "kind": "directory"}],
    }
    compatibility_only = {
        **clean,
        "legacy_board_aliases": [{"path": "exports/apk-reverse", "kind": "junction"}],
    }

    assert not workspace_audit.has_actionable_findings(clean)
    assert workspace_audit.has_actionable_findings(dirty)
    assert not workspace_audit.has_actionable_findings(compatibility_only)


def test_render_text_separates_migration_and_compatibility_aliases():
    report = {
        "overall": "WARN",
        "directory_usage": [],
        "untracked": {"count": 0, "by_top_level": {}},
        "root_local_files": [],
        "ignored_root_local_files": ["session.log"],
        "legacy_board_aliases": [
            {
                "path": "notes/apk-reverse",
                "canonical_path": "notes/android",
                "kind": "directory",
            },
            {
                "path": "exports/apk-reverse",
                "canonical_path": "exports/android",
                "kind": "junction",
            },
        ],
        "git_errors": [],
    }

    output = workspace_audit.render_text(report, limit=12)

    assert "Legacy board migration candidates:" in output
    assert "Compatibility board aliases:" in output
    assert "Ignored root local files: session.log" in output
    assert "notes/apk-reverse -> notes/android" in output
    assert "exports/apk-reverse -> exports/android" in output


def test_render_text_clamps_negative_limit():
    report = {
        "overall": "WARN",
        "directory_usage": [{"path": "exports", "mib": 1.0, "files": 2}],
        "untracked": {"count": 0, "by_top_level": {}},
        "root_local_files": ["scratch.js", "other.js"],
        "ignored_root_local_files": ["session.log"],
        "legacy_board_aliases": [],
        "git_errors": [],
    }
    output = workspace_audit.render_text(report, limit=-1)
    assert "exports" not in output
    assert "scratch.js" not in output
    assert "session.log" not in output

