"""Regression tests for scripts/misc/check_dead_links.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_module():
    path = ROOT / "scripts" / "misc" / "check_dead_links.py"
    spec = importlib.util.spec_from_file_location("check_dead_links_mod", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_scan_detects_dead_link_and_missing_anchor(tmp_path: Path) -> None:
    mod = _load_module()
    (tmp_path / "good.md").write_text("# 标题\n\n[ok](#标题)\n", encoding="utf-8")
    (tmp_path / "bad.md").write_text(
        "# Doc\n\n[missing](nope.md)\n[bad anchor](#does-not-exist)\n",
        encoding="utf-8",
    )
    md_files, dead = mod.scan_markdown_links(tmp_path)
    assert len(md_files) == 2
    assert len(dead) == 2
    assert any("nope.md" in item[1] for item in dead)
    assert any("#does-not-exist" in item[1] for item in dead)


def test_safe_walk_skips_private_and_non_skill_tools_dirs(tmp_path: Path) -> None:
    mod = _load_module()
    (tmp_path / "README.md").write_text("# Root\n", encoding="utf-8")
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab" / "broken.md").write_text("[x](missing.md)\n", encoding="utf-8")
    (tmp_path / "tools" / "ctf-website").mkdir(parents=True)
    (tmp_path / "tools" / "ctf-website" / "vendor.md").write_text("[x](missing.md)\n", encoding="utf-8")
    (tmp_path / "tools" / "skills").mkdir(parents=True)
    (tmp_path / "tools" / "skills" / "README.md").write_text("# Skills\n", encoding="utf-8")

    md_files, dead = mod.scan_markdown_links(tmp_path)
    rels = {p.relative_to(tmp_path).as_posix() for p in md_files}
    assert rels == {"README.md", "tools/skills/README.md"}
    assert dead == []


def test_main_returns_nonzero_when_dead_links_found(tmp_path: Path, monkeypatch) -> None:
    mod = _load_module()
    (tmp_path / "bad.md").write_text("[broken](missing.md)\n", encoding="utf-8")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    assert mod.main([]) == 1


def test_repo_tracked_markdown_has_zero_dead_links() -> None:
    mod = _load_module()
    md_files, dead = mod.scan_markdown_links(ROOT)
    assert len(md_files) > 200
    assert dead == [], f"Unexpected dead links: {dead[:10]}"
