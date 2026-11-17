"""Regression tests for P0 audit fixes (data safety, shell injection, broken tools, gates)."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

from conftest import load_script_module, patch_android_everywhere

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "ctf-website"))

from reverselab_mcp import config, paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.input_guard import _describe_validation_error  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    android_mumu,
    crypto_unpack,
    mutations,
    sigma_stub,
    unpack_intake,
    web_ctf,
    workflow,
    workspace_crud,
    yara_stub,
)

inspect_electron = load_script_module("scripts/electron/inspect_electron.py", "inspect_electron_p0")
ctf_autopilot = load_script_module("scripts/ctf-website/ctf_autopilot.py", "ctf_autopilot_p0")
public_release_check = load_script_module("scripts/misc/public_release_check.py", "public_release_check_p0")


def test_workspace_copy_enforces_script_protection_and_self_overwrite_safety(tmp_path, monkeypatch):
    notes_dir = tmp_path / "notes"
    scripts_dir = tmp_path / "scripts"
    (scripts_dir / "misc").mkdir(parents=True)
    notes_dir.mkdir(parents=True)
    src = notes_dir / "note.md"
    src.write_text("# important note", encoding="utf-8")

    monkeypatch.setattr(workspace_crud, "NOTES_DIR", notes_dir)
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", scripts_dir)
    monkeypatch.setattr(workspace_crud, "ARTIFACT_ROOTS", [notes_dir, scripts_dir])
    monkeypatch.setattr(workspace_crud, "PROTECTED_SCRIPT_DIRS", [scripts_dir / "misc"])
    monkeypatch.setattr(workspace_crud, "ALLOWED_SCRIPT_OVERRIDE_DIRS", [])

    # Must refuse overwriting protected scripts via workspace_copy_artifact
    with pytest.raises(ToolError, match="protected core script path"):
        workspace_crud.workspace_copy_artifact(
            str(src), str(scripts_dir / "misc" / "triage_target.py"), overwrite=True
        )

    # Must refuse top-level scripts/ overwrite
    with pytest.raises(ToolError, match="protected core script path"):
        workspace_crud.workspace_copy_artifact(
            str(src), str(scripts_dir / "top_level.ps1"), overwrite=True
        )

    # Self-move and self-copy with overwrite=True must NOT delete the source file
    with pytest.raises(ToolError, match="onto itself"):
        workspace_crud.workspace_move_artifact(str(src), str(src), overwrite=True)
    assert src.read_text(encoding="utf-8") == "# important note"

    with pytest.raises(ToolError, match="onto itself"):
        workspace_crud.workspace_copy_artifact(str(src), str(src), overwrite=True)
    assert src.read_text(encoding="utf-8") == "# important note"


def test_workspace_and_mutations_refuse_junction_mount_delete(tmp_path, monkeypatch):
    exports_dir = tmp_path / "exports"
    mount = exports_dir / "ctf"
    mount.mkdir(parents=True)

    monkeypatch.setattr(workspace_crud, "ARTIFACT_ROOTS", [exports_dir])
    monkeypatch.setattr(workspace_crud, "is_junction_path", lambda p: Path(p) == mount)
    with pytest.raises(ToolError, match="junction/symlink mount point"):
        workspace_crud.workspace_delete_artifact(str(mount), dry_run=False)
    assert mount.exists()

    monkeypatch.setattr(mutations, "is_junction_path", lambda p: Path(p) == mount)
    with pytest.raises(ToolError, match="junction/symlink mount point"):
        mutations.delete_generated_artifact(str(mount), dry_run=False)
    assert mount.exists()


def test_relative_paths_anchor_to_reverse_root_not_cwd(tmp_path, monkeypatch):
    repo_root = tmp_path / "repo"
    other_cwd = tmp_path / "other_cwd"
    sample = repo_root / "samples" / "demo.bin"
    sample.parent.mkdir(parents=True)
    sample.write_bytes(b"MZ\x90\x00")
    other_cwd.mkdir()

    monkeypatch.setattr(config, "REVERSE_ROOT", repo_root)
    monkeypatch.setattr(paths, "REVERSE_ROOT", repo_root)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [repo_root])
    monkeypatch.chdir(other_cwd)

    assert paths.resolve_file("samples/demo.bin") == sample.resolve()


def test_android_shell_single_quotes_prevent_expansion_and_validate_pkg(monkeypatch):
    captured = []
    patch_android_everywhere(
        monkeypatch,
        "_adb",
        lambda args, **kw: (captured.append(args) or (0, "/data/user/0/com.example.app\n", "")),
    )

    # Dollar-sign inner class path in _list_remote_tree must be single-quoted
    android_mumu._transfer._list_remote_tree("/data/data/com.app/files/Foo$Bar$(id)")
    assert "'/data/data/com.app/files/Foo$Bar$(id)'" in captured[-1][-1]

    # Package name injection must be rejected
    with pytest.raises(ToolError, match="invalid Android package_name"):
        android_mumu._transfer._package_private_dirs("com.evil;id")

    with pytest.raises(ToolError, match="invalid subdir name"):
        android_mumu._transfer._snapshot_package_subdirs("com.example.app", subdirs=["../etc"])


def test_ctf_autopilot_round_accepts_data_root_and_omits_bogus_flag(tmp_path, monkeypatch):
    data_root = tmp_path / "lab-data"
    manifest = data_root / "cases" / "demo" / "ai_manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"case": "demo"}), encoding="utf-8")

    monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))
    assert ctf_autopilot.resolve_manifest_path(str(manifest)) == manifest.resolve()

    monkeypatch.setattr(web_ctf, "ALLOWED_ROOTS", [web_ctf.REVERSE_ROOT, data_root])
    seen_cmd = {}

    class DummyProc:
        returncode = 0
        stdout = json.dumps({"status": "ok"})
        stderr = ""

    def fake_run(cmd, **kwargs):
        seen_cmd["cmd"] = cmd
        return DummyProc()

    monkeypatch.setattr(web_ctf.subprocess, "run", fake_run)
    res = web_ctf.ctf_autopilot_round(str(manifest), max_actions=2)
    assert "error" not in res
    assert "--budget-seconds" not in seen_cmd["cmd"]


def test_frida_crypto_evidence_reads_sidecar_buffers_and_escapes_replay_docstring(tmp_path, monkeypatch):
    exports = tmp_path / "exports"
    frida_dir = exports / "android" / "pkg" / "frida"
    art_dir = exports / "android" / "pkg" / "artifacts"
    frida_dir.mkdir(parents=True)
    art_dir.mkdir(parents=True)

    plaintext = b"0123456789abcdef"
    (frida_dir / "run.buf0000.bin").write_bytes(plaintext)
    run_json = frida_dir / "run.json"
    run_json.write_text("{}", encoding="utf-8")

    recipe_manifest = {
        "summary": {
            "frida_run": {
                "output_path": str(run_json),
                "result": {
                    "messages": [
                        {
                            "type": "send",
                            "payload": {
                                "event": 'Cipher.doFinal\n"""\nimport os',
                                "algorithm": 'AES/ECB/NoPadding"""\nraise SystemExit(99)',
                                "buffer_role": "crypto_input",
                            },
                            "data_file": "run.buf0000.bin",
                            "data_size": len(plaintext),
                            "data_hex_preview": plaintext[:4].hex(),
                        }
                    ]
                },
            }
        }
    }
    recipe_path = art_dir / "recipe.json"
    recipe_path.write_text(json.dumps(recipe_manifest), encoding="utf-8")

    monkeypatch.setattr(unpack_intake, "EXPORTS_ROOT", exports)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [tmp_path])
    messages = unpack_intake._messages_from_result(recipe_manifest)
    evidence = unpack_intake._crypto_evidence_from_messages(messages, source=recipe_path, data=recipe_manifest)
    assert len(evidence["inputs"]) == 1
    assert evidence["inputs"][0]["hex"] == plaintext.hex()

    script_src = unpack_intake._replay_script_text(evidence, str(recipe_path), "")
    compile(script_src, "<replay_scaffold>", "exec")


def test_frida_17_template_escaping_and_windows_probe(tmp_path, monkeypatch):
    rendered = android_mumu.android_frida_render_template(
        "native_export_log",
        json.dumps({"library_name": 'lib"quote.so', "export_name": "JNI_OnLoad"}),
    )
    assert 'var libraryName = "lib\\"quote.so";' in rendered["script_source"]
    assert "__rlReadUtf8" in rendered["script_source"]

    monkeypatch.setattr(crypto_unpack, "SCRIPTS_DIR", tmp_path / "scripts")
    probe_path = crypto_unpack._frida_script("demo.exe", "crypto", ["GetProcAddress"])
    probe_js = probe_path.read_text(encoding="utf-8")
    assert "ptr.readUtf8String" in probe_js
    assert "findExportCompat" in probe_js
    assert "0x10000" in probe_js


def test_sigma_and_yara_accept_refined_categories():
    refined_doc = {
        "refined_categories": {
            "urls": [{"value": "http://c2.example.test/gate", "sources": [{"source_type": "binary_string"}]}],
            "file_paths": [{"value": r"C:\ProgramData\evil\drop.dll", "sources": [{"source_type": "procmon"}]}],
        }
    }
    assert len(sigma_stub._ioc_items(refined_doc, "file_paths")) == 1
    collected = yara_stub._collect_ioc_strings(refined_doc)
    assert any("http://c2.example.test/gate" in item["value"] for item in collected)


def test_padded_asar_archive_alignment_and_plain_node_dir(tmp_path):
    pkg = '{"name":"real-asar","version":"1.0.0","dependencies":{"electron":"^31.0.0"}}'
    js = 'console.log("aligned!");'
    # Force json_len % 4 != 0 so Chromium Pickle adds NUL padding bytes
    header_dict = {
        "files": {
            "package.json": {"size": len(pkg), "offset": "0"},
            "main.js": {"size": len(js), "offset": str(len(pkg))},
        }
    }
    header_json = json.dumps(header_dict, separators=(",", ":")).encode("utf-8")
    if len(header_json) % 4 == 0:
        header_dict["files"]["x"] = {"size": 0, "offset": str(len(pkg) + len(js))}
        header_json = json.dumps(header_dict, separators=(",", ":")).encode("utf-8")
    assert len(header_json) % 4 != 0

    aligned_len = (len(header_json) + 3) & ~3
    padding = b"\x00" * (aligned_len - len(header_json))
    asar_bytes = (
        struct.pack("<IIII", 4, aligned_len + 8, aligned_len + 4, len(header_json))
        + header_json
        + padding
        + pkg.encode("utf-8")
        + js.encode("utf-8")
    )
    asar_path = tmp_path / "padded.asar"
    asar_path.write_bytes(asar_bytes)

    report = inspect_electron.inspect_electron_app(str(asar_path))
    assert report["is_electron"] is True
    assert report["metadata"]["name"] == "real-asar"

    # Plain Vite/Node folder without electron must NOT be misclassified as Electron
    web_dir = tmp_path / "plain_web"
    web_dir.mkdir()
    (web_dir / "package.json").write_text('{"name":"vite-site","dependencies":{"react":"^19.0.0"}}', encoding="utf-8")
    assert inspect_electron.inspect_electron_app(str(web_dir))["is_electron"] is False


def test_input_guard_emits_explicit_alias_mapping_hint():
    err = Exception(
        "Error executing tool hash_file: 1 validation error for hash_fileArguments\n"
        "path\n"
        "  Field required [type=missing, input_value={'file_path': 'x'}, input_type=dict]"
    )
    detail = _describe_validation_error("hash_file", {"file_path": "x"}, err)
    assert "你传的是 'file_path'，这个工具要的是 'path'" in detail["remediation"]


def test_workflow_load_manifest_rejects_outside_reports(tmp_path, monkeypatch):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text('{"secret": true}', encoding="utf-8")

    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(paths, "DATA_ROOT", None)
    with pytest.raises(ToolError, match="outside allowed roots"):
        workflow._load_manifest(str(outside))
