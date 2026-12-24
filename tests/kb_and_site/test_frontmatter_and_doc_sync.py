"""Regression tests for shared frontmatter parsing and generated docs orchestration."""

from __future__ import annotations

import json
from pathlib import Path

from conftest import ROOT, load_script_module
from reverselab_core.frontmatter import (
    has_frontmatter,
    parse_frontmatter,
    split_frontmatter,
    strip_frontmatter,
)


def test_shared_frontmatter_handles_bom_crlf_and_embedded_dashes():
    doc = (
        "\ufeff---\r\n"
        'title: "Alpha --- Beta"\r\n'
        "title_en: 'Single Quoted'\r\n"
        "summary: >\r\n"
        "  Line one with --- inside\r\n"
        "  and line two.\r\n"
        "signals: [jwt, 'sql---i']\r\n"
        "---\r\n"
        "\r\n"
        "# Body Heading\r\n"
    )
    fm_raw, body = split_frontmatter(doc)
    assert fm_raw is not None
    assert "Alpha --- Beta" in fm_raw
    assert body.lstrip().startswith("# Body Heading")
    assert has_frontmatter(doc) is True
    assert strip_frontmatter(doc).startswith("# Body Heading")

    parsed = parse_frontmatter(doc)
    assert parsed["title"] == "Alpha --- Beta"
    assert parsed["title_en"] == "Single Quoted"
    assert "Line one with --- inside" in parsed["summary"]
    assert parsed["signals"] == ["jwt", "sql---i"]


def test_generate_llms_txt_respects_env_url_word_boundary_and_crlf(tmp_path, monkeypatch):
    llms = load_script_module("scripts/misc/generate_llms_txt.py", "llms_p2_test")
    monkeypatch.setenv("VITEPRESS_SITE_URL", "https://mirror.example.org/")

    assert llms._resolve_site_url() == "https://mirror.example.org"
    long_summary = "Reverse engineering workflow for " + ("authentication " * 20)
    truncated = llms._truncate_summary(long_summary, max_len=60)
    assert len(truncated) <= 60
    assert truncated.endswith("…")
    assert not truncated[:-1].endswith("authen")

    assert llms._comparable("Generated: 2026-01-01\r\nhello\r\n") == llms._comparable(
        "Generated: 2026-12-31\nhello\n"
    )
    single_quoted = "---\ntitle: 'Single Title'\n---\n# Heading\n"
    assert llms._get_frontmatter_field(single_quoted, "title") == "Single Title"


def test_sync_generated_docs_check_and_fix_orchestration(tmp_path, monkeypatch, capsys):
    sync_mod = load_script_module("scripts/misc/sync_generated_docs.py", "sync_gen_docs_p2_test")
    calls: list[tuple[str, list[str]]] = []

    def fake_run_step(name: str, cmd: list[str], cwd: Path = ROOT) -> dict:
        calls.append((name, list(cmd)))
        return {"name": name, "cmd": cmd, "ok": True, "returncode": 0, "stdout": "OK", "stderr": ""}

    monkeypatch.setattr(sync_mod, "_run_step", fake_run_step)
    monkeypatch.setattr(
        sync_mod,
        "_check_sidebar_outputs",
        lambda root=ROOT: {"name": "gen_vitepress_sidebar", "ok": True, "returncode": 0, "stdout": "OK", "stderr": ""},
    )

    rc = sync_mod.main(["--check", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "check"
    assert payload["ok"] is True
    assert [s["name"] for s in payload["steps"]] == [
        "sync_kb_index_signals",
        "generate_llms_txt",
        "gen_vitepress_sidebar",
        "check_doc_counts",
    ]
    assert "--check" in calls[0][1]
    assert "--check" in calls[1][1]

    calls.clear()
    rc2 = sync_mod.main(["--fix", "--json"])
    assert rc2 == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["mode"] == "fix"
    assert any(name == "gen_vitepress_sidebar" for name, _ in calls)
    assert any("--fix" in cmd for name, cmd in calls if name == "check_doc_counts")


def test_add_frontmatter_guards_scalar_list_fields_and_applies_atomically(tmp_path):
    af_mod = load_script_module("scripts/misc/add_frontmatter.py", "add_frontmatter_b29_test")
    fm = af_mod.format_frontmatter({"id": "demo", "signals": "jwt", "tags": 123, "keywords": ["a", "b"]})
    assert 'signals: ["jwt"]' in fm
    assert "tags: []" in fm
    assert 'keywords: ["a", "b"]' in fm

    doc = tmp_path / "note.md"
    doc.write_text("# Demo\n\nBody.\n", encoding="utf-8")
    assert af_mod.apply_frontmatter(doc, fm) is True
    assert doc.read_text(encoding="utf-8").startswith("---\n")
    assert af_mod.apply_frontmatter(doc, fm) is False


def test_sync_generated_docs_sidebar_check_handles_generator_errors_and_missing_outputs(tmp_path):
    sync_mod = load_script_module("scripts/misc/sync_generated_docs.py", "sync_gen_docs_b29_test")
    fake_root = tmp_path / "repo"
    script_dir = fake_root / "scripts" / "misc"
    script_dir.mkdir(parents=True)
    (fake_root / "site" / ".vitepress").mkdir(parents=True)

    (script_dir / "gen_vitepress_sidebar.py").write_text(
        "OUT_DIR = None\ndef main():\n    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )
    res_err = sync_mod._check_sidebar_outputs(root=fake_root)
    assert res_err["ok"] is False
    assert "boom" in res_err["stderr"]

    (script_dir / "gen_vitepress_sidebar.py").write_text(
        "OUT_DIR = None\ndef main():\n    return 0\n",
        encoding="utf-8",
    )
    res_missing = sync_mod._check_sidebar_outputs(root=fake_root)
    assert res_missing["ok"] is False
    assert "MISSING_GENERATED:" in res_missing["stdout"]

