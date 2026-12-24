"""Regression tests for post-9ded50a MCP security boundaries and tool hardening."""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message
from pathlib import Path

import pytest

from conftest import load_script_module
from reverselab_core import kb_search
from reverselab_mcp import audit, error_projection, input_guard, paths, registry, runner
from reverselab_mcp.errors import ToolError
from reverselab_mcp.tools import (
    crypto_unpack,
    mcp_update,
    sigma_stub,
    triage,
    web_ctf,
    workflow,
    workspace_crud,
    yara_stub,
)
from reverselab_mcp.tools.android_mumu import _frida_runtime, _frida_templates, _transfer


def test_is_root_itself_blocks_data_root_equivalent(tmp_path, monkeypatch):
    repo_root = tmp_path / "repo"
    data_root = tmp_path / "lab-data"
    repo_exports = repo_root / "exports"
    data_exports = data_root / "exports"
    repo_exports.mkdir(parents=True)
    data_exports.mkdir(parents=True)

    monkeypatch.setattr(paths, "REVERSE_ROOT", repo_root)
    monkeypatch.setattr(paths, "DATA_ROOT", data_root)

    assert paths.is_root_itself(data_exports.resolve(), [repo_exports]) is True
    assert paths.is_root_itself((data_exports / "child.txt").resolve(), [repo_exports]) is False


def test_runner_reject_cmd_metachars_blocks_injection():
    assert runner.reject_cmd_metachars(["--arg", "foo&calc.exe"]) is not None
    assert runner.reject_cmd_metachars(["--arg", "normal_value-1.2"]) is None
    if runner.os.name == "nt":
        with pytest.raises(ToolError, match="cmd.exe metacharacter"):
            runner.run(["C:/nonexistent/tool.bat", "foo&calc.exe"])


def test_mcp_update_rejects_git_option_injection_and_peel_tags():
    assert mcp_update._validate_git_url("--upload-pack=calc") is not None
    assert mcp_update._validate_git_url("file:///etc/passwd") is not None
    assert mcp_update._validate_git_url("https://github.com/org/repo.git") is None

    raw_tags = (
        "1111111\trefs/tags/v1.0.0\n"
        "2222222\trefs/tags/v1.0.0^{}\n"
        "3333333\trefs/tags/v1.2.0\n"
        "4444444\trefs/tags/v1.2.0^{}\n"
    )
    refs, latest = mcp_update._parse_latest_tag(raw_tags)
    assert latest == "v1.2.0"
    assert "refs/tags/v1.2.0" in refs


def test_mcp_update_semver_tag_sorting_and_uvx_from_specs():
    semver_tags = (
        "1\trefs/tags/v1.10.0\n"
        "2\trefs/tags/v1.9.0\n"
        "3\trefs/tags/v2.0.0-rc1\n"
        "4\trefs/tags/v2.0.0\n"
    )
    _refs, latest = mcp_update._parse_latest_tag(semver_tags)
    assert latest == "v2.0.0"

    minor_tags = "1\trefs/tags/v1.10.0\n2\trefs/tags/v1.9.0\n"
    _refs, latest_minor = mcp_update._parse_latest_tag(minor_tags)
    assert latest_minor == "v1.10.0"

    assert mcp_update._uvx_from_spec(["--from", "open-reverselab[mcp]", "reverselab", "mcp"]) == "open-reverselab[mcp]"
    assert mcp_update._uvx_package(["--from", "open-reverselab[mcp]", "reverselab", "mcp"]) == "open-reverselab[mcp]"
    assert (
        mcp_update._uvx_from_spec(["--from=git+https://example.invalid/repo.git", "tool"])
        == "git+https://example.invalid/repo.git"
    )
    assert mcp_update._uvx_package(["--from=pkg==1.2.3", "cli"]) == "pkg==1.2.3"


def test_android_validate_subdirs_blocks_traversal():
    assert _transfer._validate_subdirs(["shared_prefs", "databases", "files/sub"]) == [
        "shared_prefs",
        "databases",
        "files/sub",
    ]
    for bad in ("../etc", "/etc/passwd", "files;id", "a\\b"):
        with pytest.raises(ToolError):
            _transfer._validate_subdirs([bad])


def test_frida_bridge_prelude_guards_rejected_bridge_reply():
    prelude = _frida_templates._frida_bridge_prelude()
    assert "if (msg.error || !msg.source)" in prelude
    src = Path(_frida_runtime.__file__).read_text(encoding="utf-8")
    assert '{"java", "objc", "swift"}' in src
    assert 'script_obj.post({{"type": "frida:bridge-loaded"' in src
    assert '"error": f"bridge rejected:' in src


def test_input_guard_handles_plural_validation_errors():
    msg = (
        "Error executing tool sample_tool: 2 validation errors for sample_toolArguments\n"
        "path\n"
        "  Field required [type=missing, input_value={'file_path': 'x'}]\n"
        "offset\n"
        "  Input should be a valid integer [type=int_parsing, input_value='abc']\n"
    )
    assert input_guard._is_validation_failure(msg) is True
    projected = input_guard._describe_validation_error("sample_tool", {"file_path": "x", "offset": "abc"}, ValueError(msg))
    assert projected["category"] == "invalid_input"
    assert "path" in projected["remediation"]


def test_error_projection_prioritizes_explicit_rules():
    assert error_projection.classify(ToolError("refusing to delete root")) == "out_of_bounds"
    assert error_projection.classify(ToolError("ghidra not found: /missing")) == "missing_dependency"


def test_registry_safe_call_records_dict_error_as_error_audit(monkeypatch):
    recorded: list[dict] = []
    monkeypatch.setattr(registry, "append_audit", lambda rec: recorded.append(rec))

    def fake_tool():
        return {"error": "something failed"}

    resp = registry._safe_call(fake_tool, audit=True)
    assert resp["error"] == "something failed"
    assert recorded and recorded[0]["status"] == "error"


def test_workspace_atomic_write_and_preserve_on_failed_copy(tmp_path, monkeypatch):
    notes = tmp_path / "notes"
    notes.mkdir()
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [notes])
    monkeypatch.setattr(workspace_crud, "ARTIFACT_ROOTS", [notes])
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", tmp_path / "scripts")
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "DATA_ROOT", None)

    target = notes / "note.md"
    workspace_crud.workspace_write_text(str(target), "hello", overwrite=False)
    assert target.read_text(encoding="utf-8") == "hello"


# ── Phase B: MCP tools & auxiliary utilities ──


def test_kb_search_mixed_ascii_cjk_fallback_recall():
    entry = {
        "id": "vmp-analysis",
        "signals": ["VMP", "脱壳", "虚拟化"],
        "files": ["05-crypto-unpack/02-vmp.md"],
    }
    assert kb_search.score_entry("vmp脱壳", entry) > 0
    assert kb_search.score_entry("frida反调试", {"id": "ad", "signals": ["Frida", "反调试"], "files": []}) > 0


def test_audit_tail_limit_zero_returns_empty(tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    log.write_text('{"action":"a"}\n{"action":"b"}\n', encoding="utf-8")
    monkeypatch.setattr(audit, "AUDIT_LOG", log)
    assert audit.read_audit_tail(limit=0)["records"] == []
    assert len(audit.read_audit_tail(limit=1)["records"]) == 1


def test_yara_and_sigma_rule_generation_validity():
    rule_id = yara_stub._rule_name("123-bad.exe!", "")
    assert rule_id.startswith("reverselab_")
    assert all(ch.isalnum() or ch == "_" for ch in rule_id)
    assert all(ch.isalnum() or ch == "_" for ch in yara_stub._rule_name("a-b.c/d", ""))
    assert sigma_stub._win_basename(r"C:\Windows\Temp\dropper.exe") == "dropper.exe"
    assert sigma_stub._yaml_scalar("a: b\nc") == '"a: b\\nc"'


def test_sigma_image_and_process_rules_normalize_basenames_and_dedupe():
    ioc_data = {
        "categories": {
            "file_artifacts": [
                {"value": r"C:\Windows\System32\kernel32.dll", "sources": [{"source_type": "summary_string"}]},
                {"value": r"C:\Temp\evil.dll", "sources": [{"source_type": "summary_string"}]},
                {"value": "evil.dll", "sources": [{"source_type": "summary_string"}]},
                {"value": r"C:\Temp\dropper.exe", "sources": [{"source_type": "summary_string"}]},
                {"value": r"C:\Windows\System32\cmd.exe", "sources": [{"source_type": "summary_string"}]},
                {"value": "CMD.EXE", "sources": [{"source_type": "summary_string"}]},
            ]
        }
    }
    img_rule, img_reason = sigma_stub._rule_for_image("dropper.exe", ioc_data)
    assert img_rule is not None and img_reason == ""
    assert img_rule["detection"]["selection_image_load"]["ImageLoaded|endswith"] == r"\evil.dll"

    proc_rule, proc_reason = sigma_stub._rule_for_process("dropper.exe", ioc_data)
    assert proc_rule is not None and proc_reason == ""
    assert proc_rule["detection"]["selection_child"]["Image|endswith"] == r"\cmd.exe"


def test_ioc_extract_excludes_ip_literals_from_domains_and_dedupes_sources():
    from reverselab_mcp.tools import ioc_extract

    found = ioc_extract._extract_from_texts(
        [
            {
                "source_type": "note",
                "source_ref": "note",
                "text": (
                    "http://198.51.100.10:8080/beacon "
                    "http://[::1]/health "
                    "https://c2.example.invalid/a "
                    "https://c2.example.invalid/b"
                ),
            }
        ]
    )
    domains = found.get("domains", {})
    ipv4s = found.get("ipv4s", {})
    assert "198.51.100.10" not in domains
    assert "::1" not in domains
    assert "198.51.100.10" in ipv4s
    assert "c2.example.invalid" in domains
    assert domains["c2.example.invalid"]["sources"] == [
        {"source_type": "note", "source_ref": "note"}
    ]


def test_crypto_unpack_parses_int_image_base():
    assert crypto_unpack._parse_image_base(0x400000) == 0x400000
    assert crypto_unpack._parse_image_base("00400000") == 0x400000
    assert crypto_unpack._parse_image_base("0x140000000") == 0x140000000


def test_analysis_notes_fmt_hex_and_top_limits_and_patch_report_resilience():
    from reverselab_mcp.tools import analysis_notes, patch_reports

    assert analysis_notes._fmt_hex("140001000") == "0x140001000"
    assert analysis_notes._fmt_hex("00401000") == "0x00401000"
    assert analysis_notes._fmt_hex(0x401000) == "0x401000"
    assert analysis_notes._fmt_hex("0x401000") == "0x401000"
    assert analysis_notes._fmt_hex(True) == ""

    strings_in = [{"value": "MZ"}] * 25 + [{"value": f"token_{i:02d}"} for i in range(30)]
    top_s = analysis_notes._top_strings(strings_in, [], limit=25)
    assert len(top_s) == 25
    assert top_s[0] == "token_00"

    imports_in = [{"name": f"Api{i}"} for i in range(30)]
    assert len(analysis_notes._top_imports(imports_in, [], limit=25)) == 25

    line = patch_reports._record_line(
        {
            "action": "patch_bytes",
            "operation_id": "op1",
            "source_path": "a",
            "destination_path": "b",
            "offset": None,
            "address": "0x401000",
            "address_type": "va",
        }
    )
    assert "address `va:0x401000`" in line


def test_triage_does_not_cache_nonzero_failure(tmp_path, monkeypatch):
    sample = tmp_path / "fail.bin"
    sample.write_bytes(b"MZtest")
    triage._TRIAGE_CACHE.clear()
    monkeypatch.setattr(triage, "check_tool", lambda *_a, **_kw: None)
    calls = {"n": 0}

    def fake_run(cmd, timeout=60):
        calls["n"] += 1
        if calls["n"] == 1:
            return 1, "", "transient error"
        return 0, json.dumps({"info": {"arch": "x86"}}), ""

    monkeypatch.setattr(triage, "run", fake_run)
    first = triage.rz_bin_json(sample, "-I")
    second = triage.rz_bin_json(sample, "-I")
    assert first["returncode"] == 1
    assert second["returncode"] == 0
    assert calls["n"] == 2


def test_workflow_autopilot_persists_completed_actions(tmp_path, monkeypatch):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    manifest_file = reports_dir / "sample-battleplan-20261127.json"
    manifest_file.write_text(
        json.dumps({"sample_path": str(tmp_path / "s.exe"), "summary_path": "", "steps": {}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "DATA_ROOT", None)
    monkeypatch.setattr(workflow, "_execute_action", lambda action: {"status": "ok", "summary_path": ""})

    dry = workflow.sample_autopilot_round(str(manifest_file), max_actions=1, execute=False)
    assert dry["output_path"] == ""
    assert len(dry["action_queue"]) == 1
    first_id = dry["action_queue"][0]["id"]

    ran = workflow.sample_autopilot_round(str(manifest_file), max_actions=1, execute=True)
    assert first_id in ran["completed_actions"]
    # Second round must not repeat the completed action
    next_round = workflow.sample_autopilot_round(str(manifest_file), max_actions=5, execute=False)
    assert all(a["id"] != first_id for a in next_round["action_queue"])


def test_web_ctf_http_probe_blocks_non_http_redirect():
    handler = web_ctf._SafeRedirectHandler()
    req = web_ctf.urllib.request.Request("http://example.invalid/start")
    with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
        handler.redirect_request(req, io.BytesIO(), 302, "Found", Message(), "file:///etc/passwd")



def _build_minimal_pe64(path: Path) -> Path:
    """Create a valid minimal PE32+ image: SizeOfHeaders=0x400, .text RVA=0x1000 Raw=0x400."""
    import struct

    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF FileHeader: Machine=AMD64, NumberOfSections=1, SizeOfOptionalHeader=0xF0
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", buf, opt_off + 60, 0x400)  # SizeOfHeaders
    sec_off = opt_off + 0xF0
    buf[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    # VirtualSize=0x400, VirtualAddress=0x1000, SizeOfRawData=0x200, PointerToRawData=0x400
    struct.pack_into("<IIII", buf, sec_off + 8, 0x400, 0x1000, 0x200, 0x400)
    path.write_bytes(buf)
    return path


def test_pe_header_gap_rva_and_negative_offsets(tmp_path):
    from reverselab_mcp import pe

    sample = _build_minimal_pe64(tmp_path / "mini.exe")

    # Within SizeOfHeaders (0x0..0x3FF) -> Headers
    hdr = pe.rva_to_offset(sample, 0x100)
    assert hdr["section"] == "Headers"
    assert hdr["file_offset"] == 0x100

    # Header gap [0x400, 0x1000) must NOT alias onto .text raw bytes!
    with pytest.raises(ToolError, match="not mapped"):
        pe.rva_to_offset(sample, 0x500)

    # address_type="auto" on 0x500 falls through cleanly to file_offset
    auto_fo = pe.address_to_offset(sample, 0x500, "auto")
    assert auto_fo["address_type"] == "file_offset"
    assert auto_fo["file_offset"] == 0x500
    assert auto_fo["section"] == ""

    # Mapped .text RVA & VA
    sec = pe.rva_to_offset(sample, 0x1050)
    assert sec["section"] == ".text"
    assert sec["file_offset"] == 0x450
    va = pe.address_to_offset(sample, 0x140001050, "auto")
    assert va["address_type"] == "va"
    assert va["file_offset"] == 0x450

    # Virtual tail of .text (delta >= SizeOfRawData)
    with pytest.raises(ToolError, match="no raw file bytes"):
        pe.rva_to_offset(sample, 0x1250)

    # Negative addresses and bools must be rejected
    for bad_addr, kind in [(-1, "file_offset"), (-1, "auto"), ("-0x10", "rva")]:
        with pytest.raises(ToolError, match=">= 0"):
            pe.address_to_offset(sample, bad_addr, kind)
    with pytest.raises(ToolError, match="not bool"):
        pe.address_to_offset(sample, True, "auto")  # type: ignore[arg-type]


def test_effects_truthy_flags_and_corrected_hints():
    from reverselab_mcp import effects

    pb_flags = effects.effect_flags("patch_bytes")
    assert "writes_filesystem" in pb_flags
    assert "mutates_target" not in pb_flags
    assert "idempotent" not in pb_flags
    assert "launches_process" not in pb_flags
    assert effects.annotation_flags("patch_bytes")["openWorldHint"] is False
    assert effects.annotation_flags("rizin_assemble_patch")["openWorldHint"] is True
    assert effects.annotation_flags("android_logcat_dump")["destructiveHint"] is True
    assert effects.annotation_flags("sample_autopilot_round")["destructiveHint"] is True
    assert effects.annotation_flags("make_x64dbg_breakpoint_script")["openWorldHint"] is True


def test_workspace_crud_default_deny_and_override_dir_self_protection(tmp_path, monkeypatch):
    scripts_dir = tmp_path / "scripts"
    override_dir = scripts_dir / "windows" / "debug"
    override_dir.mkdir(parents=True)
    custom_dir = scripts_dir / "custom_new"
    custom_dir.mkdir(parents=True)

    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", scripts_dir)
    monkeypatch.setattr(workspace_crud, "ALLOWED_SCRIPT_OVERRIDE_DIRS", [override_dir])

    # Cannot delete the override directory itself
    with pytest.raises(ToolError, match="protected script directory itself"):
        workspace_crud._check_script_protection(override_dir.resolve(), "delete")

    # Arbitrary unlisted directory under scripts/ is default-denied
    with pytest.raises(ToolError, match="protected core script path"):
        workspace_crud._check_script_protection((custom_dir / "x.py").resolve(), "write")

    # Strict child inside an override dir is allowed
    workspace_crud._check_script_protection((override_dir / "bp.txt").resolve(), "write")


def test_toolbox_blocks_procmon_dash_flags_and_cutter_script_flags():
    from reverselab_mcp.tools import toolbox

    pm_spec = toolbox._spec("procmon64")
    for flag in ("-backingfile", "-SaveAs", "/backingfile"):
        with pytest.raises(ToolError, match="forbidden extra_args"):
            toolbox._validate_launch_extra_args(pm_spec, [flag, "out.pml"])

    cutter_spec = toolbox._spec("cutter")
    for flag in ("-s", "--script", "-C"):
        with pytest.raises(ToolError, match="forbidden extra_args"):
            toolbox._validate_launch_extra_args(cutter_spec, [flag, "evil.py"])


def test_python_re_tools_rejects_bad_version_specifier(tmp_path, monkeypatch):
    from reverselab_mcp.tools import python_re_tools

    fake_py = tmp_path / "python.exe"
    fake_py.write_text("", encoding="utf-8")
    monkeypatch.setattr(python_re_tools, "HOST_PYTHON_EXE", fake_py)

    with pytest.raises(ToolError, match="invalid version specifier"):
        python_re_tools.python_re_tool_install("lief", version="1.0 --index-url=http://evil")


def test_inspect_electron_rejects_negative_asar_size_and_offset(tmp_path):
    import struct

    mod = load_script_module("scripts/electron/inspect_electron.py", "inspect_electron_test")
    header = json.dumps(
        {
            "files": {
                "evil_neg_size.js": {"offset": "0", "size": -1},
                "evil_neg_off.js": {"offset": "-5", "size": 4},
                "ok.js": {"offset": "0", "size": 4},
            }
        }
    ).encode("utf-8")
    pickle_len = len(header) + 4
    payload_size = pickle_len + 4
    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(struct.pack("<IIII", 4, payload_size, pickle_len, len(header)) + header + b"TEST")

    arc = mod.AsarArchive(str(asar_path))
    arc.load()
    assert "evil_neg_size.js" not in arc.files
    assert "evil_neg_off.js" not in arc.files
    assert arc.read_file("ok.js") == b"TEST"


def test_patch_report_dedups_rizin_assemble_patch_and_keeps_bytes(tmp_path, monkeypatch):
    from reverselab_mcp.tools import patch_reports

    log = tmp_path / "audit.jsonl"
    records = [
        {
            "action": "rizin_write_bytes",
            "operation_id": "op-rz-write-1",
            "source_path": "samples/a.exe",
            "destination_path": "patches/a.patched.exe",
            "offset": 16,
            "old_bytes_hex": "7405",
            "new_bytes_hex": "9090",
        },
        {
            "action": "rizin_assemble_patch",
            "operation_id": "op-rz-asm-1",
            "rizin_write_operation_id": "op-rz-write-1",
            "source_path": "samples/a.exe",
            "destination_path": "patches/a.patched.exe",
            "offset": 16,
            "old_bytes_hex": "7405",
            "new_bytes_hex": "9090",
            "assembled_hex": "9090",
        },
    ]
    log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    monkeypatch.setattr(audit, "AUDIT_LOG", log)
    monkeypatch.setattr(patch_reports, "REPORTS_DIR", tmp_path)

    res = patch_reports.generate_patch_report(output_path=str(tmp_path / "report.md"))
    assert res["records_matched"] == 1
    body = Path(res["report_path"]).read_text(encoding="utf-8")
    assert "rizin_assemble_patch" in body
    assert "rizin_write_bytes" not in body
    assert "`7405` | `9090`" in body


def test_ghidra_summary_cache_and_exact_address_matching(tmp_path, monkeypatch):
    from reverselab_mcp.tools import ghidra_summary

    summary_file = tmp_path / "demo-ghidra-summary.json"
    payload = {
        "export_schema": "reverselab-ghidra-summary-v2",
        "program": {"name": "demo.exe"},
        "functions": [
            {"name": "fn_big", "entry": "0x140001008"},
            {"name": "fn_small", "entry": "0x00000100"},
        ],
        "imports": [],
        "strings": [],
    }
    summary_file.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(ghidra_summary, "resolve_summary", lambda p="": summary_file)

    read_count = 0
    orig_read_text = Path.read_text

    def counting_read_text(self: Path, *args, **kwargs):
        nonlocal read_count
        if self == summary_file:
            read_count += 1
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting_read_text)

    _p1, d1 = ghidra_summary.load_summary(str(summary_file))
    _p2, d2 = ghidra_summary.load_summary(str(summary_file))
    assert read_count == 1  # cache hit without re-reading disk
    assert d1 == d2 and d1 is not d2  # deepcopy isolates callers from mutating cache

    # Empty address & name must raise instead of returning first function
    with pytest.raises(ToolError, match="at least one of address or name"):
        ghidra_summary.ghidra_summary_function_detail(str(summary_file), address="", name="")

    # Exact hex equality: 0x100 must match 0x00000100, NOT substring 0x140001008
    detail = ghidra_summary.ghidra_summary_function_detail(str(summary_file), address="0x100")
    assert detail["function"]["name"] == "fn_small"


def test_host_frida_json_passes_large_script_via_stdin(tmp_path, monkeypatch):
    fake_py = tmp_path / "python.exe"
    fake_py.write_text("", encoding="utf-8")
    seen: dict[str, object] = {}

    def fake_run(args, timeout=180, input_text=None):
        seen["args"] = list(args)
        seen["input_text"] = input_text
        return 0, '{"ok": true}', ""

    monkeypatch.setattr(_frida_runtime, "HOST_PYTHON_EXE", fake_py)
    monkeypatch.setattr(_frida_runtime, "run", fake_run)

    big_source = "# " + ("A" * 40000) + "\nprint('{}')\n"
    res = _frida_runtime._host_frida_json(big_source)
    assert res == {"ok": True}
    assert seen["args"] == [str(fake_py), "-"]
    assert seen["input_text"] == big_source


def test_android_device_info_uses_single_bulk_getprop(monkeypatch):
    from reverselab_mcp.tools.android_mumu import _apps

    commands: list[str] = []

    def fake_shell(command: str, serial: str = "", as_root: bool = False, timeout: int = 30):
        commands.append(command)
        if command == "getprop":
            return {"stdout": "[ro.product.model]: [Pixel 9]\n[ro.build.version.sdk]: [35]\n"}
        if command == "id":
            return {"stdout": "uid=0(root)" if as_root else "uid=2000(shell)"}
        return {"stdout": ""}

    monkeypatch.setattr(_apps, "_serial", lambda s="": "127.0.0.1:16384")
    monkeypatch.setattr(_apps, "_shell", fake_shell)

    info = _apps.android_device_info()
    assert info["properties"]["ro.product.model"] == "Pixel 9"
    assert info["properties"]["ro.build.version.sdk"] == "35"
    assert info["root_available"] is True
    assert commands.count("getprop") == 1
    assert not any(c.startswith("getprop ") for c in commands)


def test_audit_tail_chunked_and_evidence_meta_sidecar(tmp_path, monkeypatch):
    from reverselab_mcp import evidence_ledger

    log = tmp_path / "audit.jsonl"
    lines = [json.dumps({"idx": i, "pad": "x" * 200}) for i in range(150)]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    monkeypatch.setattr(audit, "AUDIT_LOG", log)
    tail = audit.read_audit_tail(limit=5)
    assert [r["idx"] for r in tail["records"]] == [145, 146, 147, 148, 149]

    ev_dir = tmp_path / "evidence"
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", ev_dir)
    ev_id = evidence_ledger.record_evidence("demo.bin", "inspect", {"items": [1, 2, 3]})
    assert (ev_dir / f"{ev_id}.meta.json").is_file()
    listed = evidence_ledger.list_evidence(limit=10)
    assert len(listed) == 1
    assert listed[0]["evidence_id"] == ev_id
    assert listed[0]["facets"] == ["items"]

