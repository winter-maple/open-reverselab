"""Regression tests for final low-priority codebase review cleanup items."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[2]


def test_mcp_effects_alignment_for_electron_rizin_and_audit():
    from reverselab_mcp.effects import EFFECTS, annotation_flags

    assert EFFECTS["analyze_electron_app"].get("may_discard_data") is True
    assert annotation_flags("analyze_electron_app")["destructiveHint"] is True

    assert EFFECTS["rizin_assemble_bytes"].get("idempotent") is True
    assert annotation_flags("rizin_assemble_bytes")["idempotentHint"] is True

    assert not EFFECTS["mcp_update_audit"].get("writes_filesystem")
    assert EFFECTS["mcp_update_audit"].get("launches_process") is True
    assert EFFECTS["mcp_update_audit"].get("accesses_network") is True


def test_ioc_extract_has_no_dead_domain_regex():
    from reverselab_mcp.tools import ioc_extract

    assert not hasattr(ioc_extract, "DOMAIN_RE")


def test_sigma_dump_yaml_preserves_empty_containers():
    from reverselab_mcp.tools.sigma_stub import _dump_yaml

    assert _dump_yaml({}) == ["{}"]
    assert _dump_yaml([]) == ["[]"]

    rendered = "\n".join(
        _dump_yaml(
            {
                "title": "empty-containers",
                "tags": [],
                "detection": {"selection": {}, "items": [{}, []]},
            }
        )
    )
    assert "tags: []" in rendered
    assert "selection: {}" in rendered
    assert "- {}" in rendered
    assert "- []" in rendered


def test_debug_scripts_accepts_integer_image_base_and_entry(tmp_path, monkeypatch):
    from reverselab_mcp.errors import ToolError
    from reverselab_mcp.tools import debug_scripts

    summary = {
        "program": {"name": "demo.exe", "image_base": 0x140000000},
        "functions": [
            {"name": "main", "entry": 0x140001230, "signature": "int main()"},
            {"name": "helper", "entry": "0x140001500", "signature": "void helper()"},
        ],
    }
    summary_file = tmp_path / "demo_summary.json"
    summary_file.write_text(json.dumps(summary), encoding="utf-8")

    monkeypatch.setattr(debug_scripts, "_load_summary_data", lambda _p: (summary_file, summary))

    bps, _ = debug_scripts._build_function_breakpoints(
        str(summary_file),
        function_query="",
        function_addresses="0x140001230,140001500",
        function_limit=10,
    )
    assert [bp["rva"] for bp in bps] == ["0x1230", "0x1500"]
    assert [bp["expression"] for bp in bps] == [
        "bp mod.main()+0x1230",
        "bp mod.main()+0x1500",
    ]

    bad_summary = {"program": {"name": "demo.exe", "image_base": "not-hex"}, "functions": []}
    monkeypatch.setattr(debug_scripts, "_load_summary_data", lambda _p: (summary_file, bad_summary))
    with pytest.raises(ToolError, match="image_base"):
        debug_scripts._build_function_breakpoints(str(summary_file), "main", "", 5)


def test_unified_manifest_schema_between_new_task_and_ctf_intake(tmp_path):
    new_task = load_script_module("scripts/misc/new_task.py", "new_task_low_test")
    ctf_intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_low_test")
    loop_status = load_script_module("scripts/ctf-website/ctf_loop_status.py", "ctf_loop_status_low_test")

    rc = ctf_intake.main(["Demo Chal", "--root", str(tmp_path), "--no-date-prefix"])
    assert rc == 0
    intake_manifest = json.loads((tmp_path / "cases" / "demo-chal" / "ai_manifest.json").read_text(encoding="utf-8"))
    task_manifest = new_task.manifest_for("ctf-website", "Demo Chal", "demo-chal")

    shared_keys = {
        "schema",
        "schema_version",
        "case",
        "name",
        "slug",
        "board",
        "created_at",
        "target",
        "paths",
        "hypotheses",
        "next_actions",
        "next_round_focus",
        "attack_paths",
        "loop_status",
        "evidence",
        "dead_ends",
        "autopilot",
    }
    assert shared_keys <= set(intake_manifest)
    assert shared_keys <= set(task_manifest)
    assert intake_manifest["schema"] == task_manifest["schema"] == "reverselab.ctf_website.ai_manifest.v1"
    assert loop_status.evaluate_manifest(task_manifest)["status"] == "CONTINUE"


def test_av_evasion_scripts_utf8_and_cli_parsing(tmp_path):
    enc = load_script_module("scripts/windows/av-evasion/shellcode-encrypt.py", "sc_enc_low")
    obf = load_script_module("scripts/windows/av-evasion/shellcode-obfuscate.py", "sc_obf_low")
    patch = load_script_module("scripts/windows/av-evasion/shellcode-patch.py", "sc_patch_low")
    merge = load_script_module("scripts/windows/av-evasion/merge_loader.py", "sc_merge_low")

    raw_file = tmp_path / "payload.raw"
    raw_file.write_bytes(b"\x48\x31\xc0\x90" * 4)

    # --layers without explicit positional key must not treat "--layers" as key
    assert enc.main([str(raw_file), "--layers", "xor"]) == 0
    enc_c = tmp_path / "payload.raw_encrypted.c"
    key_c = tmp_path / "payload.raw_key.c"
    assert enc_c.exists() and key_c.exists()
    assert raw_file.read_bytes() == b"\x48\x31\xc0\x90" * 4

    # odd-length hex-like key must encode as UTF-8 instead of raising ValueError
    assert enc._parse_key("abc") == b"abc"
    assert enc._parse_key("0a0B") == b"\x0a\x0b"

    # non-.bin input must not overwrite source
    assert obf.main([str(raw_file), "uuid"]) == 0
    obf_c = tmp_path / "payload.raw_obfuscated_uuid.c"
    assert obf_c.exists()

    assert patch.main([str(raw_file), "0.0"]) == 0
    patched = tmp_path / "payload.raw_patched.bin"
    assert patched.exists() and patched != raw_file
    assert raw_file.read_bytes() == b"\x48\x31\xc0\x90" * 4

    # merge_loader supports -o without key_file and preserves UTF-8 comments
    out_c = tmp_path / "merged.c"
    assert merge.main([str(enc_c), "-o", str(out_c)]) == 0
    merged_text = out_c.read_text(encoding="utf-8")
    assert "encrypted_shellcode" in merged_text


def test_duplicate_empty_skeleton_dirs_removed_and_primary_kept():
    assert not (ROOT / "scripts" / "_shared" / "crypto_replay" / ".gitkeep").exists()
    assert not (ROOT / "scripts" / "windows" / "frida" / ".gitkeep").exists()
    assert (ROOT / "scripts" / "crypto_replay" / ".gitkeep").exists()
    assert (ROOT / "scripts" / "frida" / ".gitkeep").exists()


def test_docs_wording_and_casing_consistency():
    agents_text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "作者机器" not in agents_text
    assert "python3 scripts/" not in agents_text

    codex_text = (ROOT / "CODEX.md").read_text(encoding="utf-8")
    assert "open-reverseLab" not in codex_text


def test_av_evasion_input_validation_and_ascii_output(tmp_path, capsys):
    import pytest

    enc = load_script_module("scripts/windows/av-evasion/shellcode-encrypt.py", "sc_enc_val")
    patch = load_script_module("scripts/windows/av-evasion/shellcode-patch.py", "sc_patch_val")

    with pytest.raises(ValueError, match="empty"):
        enc.xor_encrypt(b"abc", b"")
    with pytest.raises(ValueError, match="empty"):
        enc.rc4_encrypt(b"abc", b"")
    with pytest.raises(ValueError, match="256"):
        enc.custom_sbox_encrypt(b"abc", b"\x00" * 10)

    raw_file = tmp_path / "sample.bin"
    raw_file.write_bytes(b"\x90" * 8)

    with pytest.raises(ValueError, match="empty"):
        enc.main([str(raw_file), ""])

    # Unknown layer after sbox must fail before writing _sbox.bin
    with pytest.raises(ValueError, match="Unknown encryption layer"):
        enc.main([str(raw_file), "deadbeef", "--layers", "sbox,bogus"])
    assert not (tmp_path / "sample_sbox.bin").exists()

    # Valid run emits ASCII -> and no Unicode arrow
    assert enc.main([str(raw_file), "deadbeef", "--layers", "xor,rc4,sbox"]) == 0
    out = capsys.readouterr().out
    assert "->" in out
    assert "\u2192" not in out

    # Invalid junk densities rejected cleanly
    for bad_density in (-0.1, 1.5, float("nan"), True):
        with pytest.raises(ValueError, match="density"):
            patch.inject_junk(b"\x90" * 4, bad_density)
    with pytest.raises(ValueError, match="density"):
        patch.main([str(raw_file), "1.5"])

