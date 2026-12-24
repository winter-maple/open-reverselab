from conftest import load_script_module


def load_module():
    return load_script_module("scripts/misc/new_task.py", "new_task_test")


def test_slugify_keeps_portable_names():
    module = load_module()
    assert module.slugify("JWT Lab #1") == "jwt-lab-1"
    assert module.slugify("  APK_case.test  ") == "apk_case.test"
    assert module.slugify("!!!") == "task"


def test_manifest_for_has_resume_fields():
    module = load_module()
    manifest = module.manifest_for("ctf-website", "JWT Lab", "jwt-lab")
    assert manifest["schema"] == "reverselab.ctf_website.ai_manifest.v1"
    assert manifest["schema_version"] == 1
    assert manifest["case"] == "jwt-lab"
    assert manifest["board"] == "ctf-website"
    assert manifest["autopilot"]["rounds"] == []
    assert manifest["evidence"] == []
    assert manifest["loop_status"]["status"] == "CONTINUE"
    assert "case" in manifest["paths"]
    assert any("AI-USAGE.md" in action for action in manifest["next_actions"])


def test_slugify_avoids_windows_reserved_names_and_create_task_preflights_note(tmp_path, monkeypatch):
    import pytest

    module = load_module()
    assert module.slugify("CON") == "task-con"
    assert module.slugify("NUL.txt") == "task-nul.txt"

    monkeypatch.setattr(module, "ROOT", tmp_path)
    note_dir = tmp_path / "notes" / "windows"
    note_dir.mkdir(parents=True)
    (note_dir / "preexisting.md").write_text("existing note\n", encoding="utf-8")

    with pytest.raises(FileExistsError):
        module.create_task("windows", "preexisting", overwrite=False)
    assert not (tmp_path / "cases" / "preexisting" / "ai_manifest.json").exists()

