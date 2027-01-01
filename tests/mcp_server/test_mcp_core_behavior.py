"""Behavior-level tests for previously uncovered MCP tool modules.

Exercises real logic across triage, ioc_extract, yara_stub, sigma_stub,
procmon_filters, analysis_notes, debug_scripts, ghidra_headless, workflow,
unpack_intake, and cli_smoke using isolated synthetic fixtures under tmp_path.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

from conftest import patch_android_everywhere  # noqa: E402
from reverselab_mcp import cli_smoke, config, paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    analysis_notes,
    android_mumu,
    debug_scripts,
    ghidra_headless,
    ghidra_summary,
    ioc_extract,
    procmon_filters,
    sigma_stub,
    triage,
    unpack_intake,
    workflow,
    yara_stub,
)


def _minimal_pe_bytes(extra_strings: bytes = b"") -> bytes:
    """Build a tiny, structurally valid 64-bit PE image for carving and hashing tests."""
    e_lfanew = 0x80
    buf = bytearray(0x400 + len(extra_strings))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    # COFF header: AMD64, 1 section, opt_size=0xF0
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders
    sec = opt + 0xF0
    buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    if extra_strings:
        buf[0x200 : 0x200 + len(extra_strings)] = extra_strings
    return bytes(buf)


def _minimal_dex_bytes() -> bytes:
    size = 0x120
    buf = bytearray(size)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 0x20, size)
    struct.pack_into("<I", buf, 0x24, 0x70)
    return bytes(buf)


def _synthetic_summary(sample_name: str = "demo.exe") -> dict[str, Any]:
    return {
        "export_schema": "reverselab-ghidra-summary-v2",
        "program": {
            "name": sample_name,
            "executable_format": "Portable Executable (PE)",
            "language": "x86:LE:64:default",
            "compiler": "visualstudio:unknown",
            "image_base": "0x140000000",
            "entry_points": ["0x140001000"],
        },
        "counts": {"functions": 2, "imports": 5, "strings": 6, "exports": 0},
        "sections": [
            {"name": ".text", "start": "0x140001000", "size": 4096, "r": True, "w": False, "x": True},
        ],
        "functions": [
            {
                "name": "entry",
                "address": "0x140001000",
                "size": 120,
                "callers": [],
                "callees": ["beacon_loop"],
                "strings": ["https://c2.example.invalid/gate"],
            },
            {
                "name": "beacon_loop",
                "address": "0x140001100",
                "size": 240,
                "callers": ["entry"],
                "callees": ["WinHttpSendRequest", "CreateFileW"],
                "strings": ["HKCU\\Software\\DemoAgent\\Run", "Global\\DemoMutex42"],
            },
        ],
        "imports": [
            {"library": "WINHTTP.dll", "name": "WinHttpSendRequest", "address": "0x140005000"},
            {"library": "KERNEL32.dll", "name": "CreateFileW", "address": "0x140005008"},
            {"library": "ADVAPI32.dll", "name": "RegSetValueExW", "address": "0x140005010"},
            {"library": "KERNEL32.dll", "name": "VirtualAlloc", "address": "0x140005018"},
            {"library": "KERNEL32.dll", "name": "IsDebuggerPresent", "address": "0x140005020"},
        ],
        "strings": [
            {"address": "0x140003000", "value": "https://c2.example.invalid/gate"},
            {"address": "0x140003040", "value": "203.0.113.42"},
            {"address": "0x140003060", "value": "HKCU\\Software\\DemoAgent\\Run"},
            {"address": "0x1400030a0", "value": "C:\\ProgramData\\DemoAgent\\drop.bin"},
            {"address": "0x1400030f0", "value": "UniqueSignatureMarker_ReverseLab_99"},
            {"address": "0x140003140", "value": "Global\\DemoMutex42"},
        ],
        "exports": [],
    }


@pytest.fixture
def isolated_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Redirect all MCP sample/export/note/report roots into tmp_path."""
    dirs = {
        "root": tmp_path,
        "samples": tmp_path / "samples",
        "exports": tmp_path / "exports",
        "triage": tmp_path / "exports" / "triage",
        "ghidra": tmp_path / "exports" / "ghidra",
        "ghidra_projects": tmp_path / "projects" / "ghidra",
        "ioc": tmp_path / "exports" / "ioc",
        "yara": tmp_path / "exports" / "yara",
        "sigma": tmp_path / "exports" / "sigma",
        "procmon_filters": tmp_path / "exports" / "procmon_filters",
        "debug_scripts": tmp_path / "exports" / "debug_scripts",
        "unpack": tmp_path / "exports" / "unpack",
        "unpacked_samples": tmp_path / "samples" / "unpacked",
        "notes": tmp_path / "notes",
        "reports": tmp_path / "reports",
        "scripts": tmp_path / "scripts",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)

    allowed = (tmp_path.resolve(),)
    monkeypatch.setattr(config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(config, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "GHIDRA_EXPORTS_DIR", dirs["ghidra"])
    monkeypatch.setattr(triage, "EXPORTS_DIR", dirs["triage"])
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", dirs["ghidra"])
    monkeypatch.setattr(ghidra_headless, "GHIDRA_EXPORTS_DIR", dirs["ghidra"])
    monkeypatch.setattr(ghidra_headless, "GHIDRA_PROJECTS_DIR", dirs["ghidra_projects"])
    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(ioc_extract, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", dirs["yara"])
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", dirs["sigma"])
    monkeypatch.setattr(procmon_filters, "PROCMON_FILTERS_DIR", dirs["procmon_filters"])
    monkeypatch.setattr(analysis_notes, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(debug_scripts, "DEBUG_SCRIPTS_DIR", dirs["debug_scripts"])
    monkeypatch.setattr(workflow, "REPORTS_DIR", dirs["reports"])
    monkeypatch.setattr(workflow, "DEBUG_SCRIPTS_DIR", dirs["debug_scripts"])
    monkeypatch.setattr(unpack_intake, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(unpack_intake, "UNPACK_EXPORTS_DIR", dirs["unpack"])
    monkeypatch.setattr(unpack_intake, "UNPACKED_SAMPLES_DIR", dirs["unpacked_samples"])
    monkeypatch.setattr(unpack_intake, "SCRIPTS_DIR", dirs["scripts"])
    return dirs


def test_triage_hash_and_wrappers(isolated_workspace: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    sample = isolated_workspace["samples"] / "demo.exe"
    sample.write_bytes(_minimal_pe_bytes(b"UniqueMarkerString\x00"))

    h1 = triage.hash_file(str(sample))
    h2 = triage.hashes(sample)
    assert h1["sha256"].lower() == hashlib.sha256(sample.read_bytes()).hexdigest()
    assert h1["sha256"] == h2["sha256"]

    monkeypatch.setattr(triage, "check_tool", lambda _p, _n: None)

    def fake_run(args: list[str], timeout: int = 60, **_kwargs: Any) -> tuple[int, str, str]:
        if "-I" in args:
            return 0, json.dumps({"info": {"arch": "x86", "bits": 64, "bintype": "pe", "subsys": "Windows CUI"}}), ""
        if "-S" in args:
            return 0, json.dumps({"sections": [{"name": ".text", "size": 512}]}), ""
        if "-i" in args:
            return 0, json.dumps({"imports": [{"name": "CreateFileW", "libname": "KERNEL32.dll"}]}), ""
        if "-zz" in args:
            return 0, "000 0x00001000 0x00001000 18 19 (.text) ascii UniqueMarkerString\n", ""
        return 0, json.dumps({"detects": [{"filetype": "PE64"}]}), ""

    monkeypatch.setattr(triage, "run", fake_run)
    assert triage.die_scan(str(sample))["returncode"] == 0
    assert triage.rizin_bin_info(str(sample))["stdout"]["info"]["bits"] == 64
    assert len(triage.rizin_sections(str(sample))["stdout"]["sections"]) == 1
    assert len(triage.rizin_imports(str(sample))["stdout"]["imports"]) == 1
    assert len(triage.rizin_strings(str(sample))["stdout"]["strings"]) == 1

    tri = triage.triage_pe(str(sample), write_markdown=True)
    assert tri["hashes"]["sha256"] == h1["sha256"]
    assert Path(tri["markdown_path"]).is_file()


def test_ioc_yara_sigma_procmon_notes_debug_pipeline(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_workspace["samples"] / "demo.exe"
    sample.write_bytes(_minimal_pe_bytes())
    summary_file = isolated_workspace["ghidra"] / "demo-ghidra-summary.json"
    summary_file.write_text(json.dumps(_synthetic_summary(), indent=2), encoding="utf-8")

    # Prevent triage fallback from requiring real external binaries during note/rule generation
    monkeypatch.setattr(
        triage,
        "triage_pe",
        lambda path, write_markdown=False: {
            "hashes": triage.hashes(Path(path)),
            "die": {"returncode": 0, "stdout": {}},
            "rizin_info": {"returncode": 0, "stdout": {"info": {"arch": "x86", "bits": 64, "bintype": "pe"}}},
            "sections": {"returncode": 0, "stdout": {"sections": []}},
            "imports": {"returncode": 0, "stdout": {"imports": []}},
            "strings": {"returncode": 0, "stdout": {"strings": []}},
        },
    )
    monkeypatch.setattr(
        triage,
        "rizin_imports",
        lambda path, limit=5000: {
            "returncode": 0,
            "imports": [
                {"name": "WinHttpSendRequest", "libname": "winhttp.dll"},
                {"name": "IsDebuggerPresent", "libname": "kernel32.dll"},
                {"name": "CreateFileW", "libname": "kernel32.dll"},
            ],
        },
    )

    ioc_res = ioc_extract.extract_iocs_from_summary(summary_path=str(summary_file), sample_path=str(sample))
    assert Path(ioc_res["json_path"]).is_file()
    assert Path(ioc_res["markdown_path"]).is_file()
    ioc_payload = json.loads(Path(ioc_res["json_path"]).read_text(encoding="utf-8"))
    cats = ioc_payload["categories"]
    assert any("c2.example.invalid" in item["value"] for item in cats["urls"])
    assert any(item["value"] == "203.0.113.42" for item in cats["ipv4s"])

    refined = ioc_extract.refine_ioc_sources(ioc_res["json_path"])
    assert Path(refined["json_path"]).is_file()

    yara_res = yara_stub.make_yara_stub(
        sample_path=str(sample),
        summary_path=str(summary_file),
        ioc_json_path=ioc_res["json_path"],
        rule_name="demo_agent",
    )
    yara_path = Path(yara_res["rule_path"])
    assert yara_path.is_file()
    yara_text = yara_path.read_text(encoding="utf-8")
    assert "rule reverselab_demo_agent" in yara_text
    assert "condition:" in yara_text

    sigma_res = sigma_stub.make_sigma_stub(
        sample_path=str(sample),
        summary_path=str(summary_file),
        ioc_json_path=ioc_res["json_path"],
        rule_name="demo_agent",
    )
    sigma_path = Path(sigma_res["yaml_path"])
    assert sigma_path.is_file()
    docs = list(yaml.safe_load_all(sigma_path.read_text(encoding="utf-8")))
    assert docs and all(isinstance(d, dict) and "detection" in d for d in docs if d)

    pm_res = procmon_filters.make_procmon_filters(sample_path=str(sample), summary_path=str(summary_file))
    assert Path(pm_res["csv_path"]).is_file()
    assert Path(pm_res["output_path"]).is_file()

    note_res = analysis_notes.triage_to_notes(sample_path=str(sample), summary_path=str(summary_file), overwrite=True)
    note_path = Path(note_res["output_path"])
    assert note_path.is_file()
    assert "## 1. Basic Info" in note_path.read_text(encoding="utf-8")

    dbg_res = debug_scripts.make_x64dbg_breakpoint_script(
        sample_path=str(sample),
        summary_path=str(summary_file),
        presets="network,antidebug",
    )
    dbg_path = Path(dbg_res["output_path"])
    assert dbg_path.is_file()
    assert "WinHttpSendRequest" in dbg_path.read_text(encoding="utf-8")


def test_ghidra_headless_analyze_mocked_and_metachar_guard(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_workspace["samples"] / "demo.exe"
    sample.write_bytes(_minimal_pe_bytes())

    fake_bat = isolated_workspace["root"] / "analyzeHeadless.bat"
    fake_bat.write_text("@echo off\n", encoding="utf-8")
    fake_script_dir = isolated_workspace["root"] / "ghidra_scripts"
    fake_script_dir.mkdir()
    (fake_script_dir / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")

    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_script_dir)

    def fake_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        out_tmp = Path(args[idx + 1])
        summary = _synthetic_summary()
        summary["run_id"] = args[idx + 5]
        summary["target_sha256"] = args[idx + 6]
        out_tmp.write_text(json.dumps(summary), encoding="utf-8")
        return 0, "analysis done", ""

    monkeypatch.setattr(ghidra_headless, "run", fake_run)
    res = ghidra_headless.ghidra_headless_analyze(str(sample))
    assert res["returncode"] == 0
    assert Path(res["summary_path"]).is_file()
    assert res["summary"]["counts"]["functions"] == 2

    bad_sample = isolated_workspace["samples"] / "bad&calc.exe"
    bad_sample.write_bytes(_minimal_pe_bytes())
    with pytest.raises(ToolError, match="unsafe path/project"):
        ghidra_headless.ghidra_headless_analyze(str(bad_sample))


def test_workflow_sample_full_workup_and_autopilot_round(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_workspace["samples"] / "demo.exe"
    sample.write_bytes(_minimal_pe_bytes())
    summary_file = isolated_workspace["ghidra"] / "demo-ghidra-summary.json"
    summary_file.write_text(json.dumps(_synthetic_summary()), encoding="utf-8")

    monkeypatch.setattr(
        triage,
        "triage_pe",
        lambda path, write_markdown=False: {
            "hashes": triage.hashes(Path(path)),
            "die": {"returncode": 0, "stdout": {}},
            "rizin_info": {"returncode": 0, "stdout": {"info": {"arch": "x86", "bits": 64, "bintype": "pe"}}},
            "sections": {"returncode": 0, "stdout": {"sections": []}},
            "imports": {"returncode": 0, "stdout": {"imports": []}},
            "strings": {"returncode": 0, "stdout": {"strings": []}},
        },
    )
    monkeypatch.setattr(
        triage,
        "rizin_imports",
        lambda path, limit=5000: {
            "returncode": 0,
            "imports": [
                {"name": "WinHttpSendRequest", "libname": "winhttp.dll"},
                {"name": "IsDebuggerPresent", "libname": "kernel32.dll"},
                {"name": "CreateFileW", "libname": "kernel32.dll"},
            ],
        },
    )

    workup = workflow.sample_full_workup(
        sample_path=str(sample),
        summary_path=str(summary_file),
        run_ghidra=False,
        generate_rules=True,
        overwrite_note=True,
    )
    assert Path(workup["battleplan_path"]).is_file()
    assert Path(workup["manifest_path"]).is_file()
    assert workup["steps"]["ioc_extract"]["status"] == "ok"

    round_res = workflow.sample_autopilot_round(manifest_path=workup["manifest_path"], max_actions=2, execute=False)
    assert round_res["manifest_path"] == workup["manifest_path"]
    assert isinstance(round_res["action_queue"], list)


def test_workflow_partial_summary_preservation_and_autopilot_failed_workup_retry(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_workspace["samples"] / "demo_partial.exe"
    sample.write_bytes(_minimal_pe_bytes())
    partial_summary = isolated_workspace["ghidra"] / "demo_partial-ghidra-summary.json"
    partial_summary.write_text(json.dumps(_synthetic_summary("demo_partial.exe")), encoding="utf-8")

    monkeypatch.setattr(
        triage,
        "triage_pe",
        lambda path, write_markdown=False: {
            "hashes": triage.hashes(Path(path)),
            "die": {"returncode": 0, "stdout": {}},
            "rizin_info": {"returncode": 0, "stdout": {"info": {"arch": "x86", "bits": 64, "bintype": "pe"}}},
            "sections": {"returncode": 0, "stdout": {"sections": []}},
            "imports": {"returncode": 0, "stdout": {"imports": []}},
            "strings": {"returncode": 0, "stdout": {"strings": []}},
        },
    )
    monkeypatch.setattr(
        triage,
        "rizin_imports",
        lambda path, limit=5000: {"returncode": 0, "stdout": {"imports": []}},
    )
    # 1. Partial static_headless_analyze (even with non-zero returncode) must preserve summary_path,
    # count partial_count, include summary_path in artifact_paths, and avoid empty error lines.
    monkeypatch.setattr(
        workflow.static_analysis,
        "static_headless_analyze",
        lambda *_a, **_kw: {
            "status": "partial",
            "returncode": 1,
            "analysis_timed_out": True,
            "summary_path": str(partial_summary),
            "summary": _synthetic_summary("demo_partial.exe"),
        },
    )
    partial_workup = workflow.sample_full_workup(
        sample_path=str(sample),
        summary_path="",
        run_ghidra=True,
        generate_rules=False,
        overwrite_note=True,
    )
    assert partial_workup["summary_path"] == str(partial_summary)
    assert partial_workup["partial_count"] == 1
    assert str(partial_summary) in partial_workup["artifact_paths"]
    bp_text = Path(partial_workup["battleplan_path"]).read_text(encoding="utf-8")
    assert str(partial_summary) in bp_text
    assert "- `ghidra_headless`: `partial`" in bp_text
    assert "  - error: ``" not in bp_text

    # 2. sample_autopilot_round must NOT mark run_ghidra_full_workup completed when workup fails
    # to produce a valid summary_path; once a valid summary is produced, it marks completed.
    manifest_file = isolated_workspace["reports"] / "demo_partial-battleplan-20261221-000000.json"
    manifest_file.write_text(
        json.dumps(
            {
                "sample_path": str(sample),
                "summary_path": "",
                "steps": {},
                "completed_actions": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        workflow,
        "sample_full_workup",
        lambda **_kw: {
            "sample_path": str(sample),
            "summary_path": "",
            "ok_count": 1,
            "partial_count": 0,
            "error_count": 2,
            "skipped_count": 1,
            "steps": {"ghidra_headless": {"status": "error", "error": "backend failed"}},
        },
    )
    failed_round = workflow.sample_autopilot_round(manifest_path=str(manifest_file), max_actions=1, execute=True)
    assert "run_ghidra_full_workup" not in failed_round["completed_actions"]
    persisted_after_fail = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert "run_ghidra_full_workup" not in persisted_after_fail.get("completed_actions", [])

    monkeypatch.setattr(
        workflow,
        "sample_full_workup",
        lambda **_kw: {
            "sample_path": str(sample),
            "summary_path": str(partial_summary),
            "ok_count": 5,
            "partial_count": 1,
            "error_count": 0,
            "skipped_count": 0,
            "steps": {"ghidra_headless": {"status": "partial"}},
        },
    )
    ok_round = workflow.sample_autopilot_round(manifest_path=str(manifest_file), max_actions=1, execute=True)
    assert "run_ghidra_full_workup" in ok_round["completed_actions"]
    assert ok_round["summary_path"] == str(partial_summary)


def test_unpack_intake_carve_parse_solve_replay_postprocess(isolated_workspace: dict[str, Path]) -> None:
    # 1. Carve both embedded PE and DEX from a synthetic memory dump
    pe_blob = _minimal_pe_bytes()
    dex_blob = _minimal_dex_bytes()
    dump = isolated_workspace["exports"] / "memdump.bin"
    dump.write_bytes(b"\x90" * 64 + pe_blob + b"\x00" * 32 + dex_blob)

    carve = unpack_intake.carve_payloads_from_dump(
        str(dump),
        output_subdir="demo",
        import_to_samples=True,
        run_triage=False,
    )
    kinds = {c["kind"] for c in carve["candidates"]}
    assert kinds == {"pe", "dex"}
    assert Path(carve["manifest_path"]).is_file()

    # 2. Frida crypto evidence -> parse, solve (HMAC-SHA256 match), replay scaffold, postprocess
    key = b"0123456789abcdef"
    plaintext = b"hello-reverselab-crypto"
    expected_mac = hmac.new(key, plaintext, hashlib.sha256).digest()
    frida_json = isolated_workspace["exports"] / "frida-run.json"
    frida_json.write_text(
        json.dumps(
            {
                "messages": [
                    {
                        "type": "send",
                        "payload": {
                            "event": "SecretKeySpec",
                            "algorithm": "HmacSHA256",
                            "buffer_role": "crypto_key",
                            "key_hex_preview": key.hex(),
                        },
                        "data_hex": key.hex(),
                    },
                    {
                        "type": "send",
                        "payload": {"event": "Mac.doFinal", "algorithm": "HmacSHA256", "buffer_role": "mac_input"},
                        "data_hex": plaintext.hex(),
                    },
                    {
                        "type": "send",
                        "payload": {"event": "Mac.doFinal", "algorithm": "HmacSHA256", "buffer_role": "mac_output"},
                        "data_hex": expected_mac.hex(),
                    },
                    {
                        "type": "send",
                        "payload": {"event": "DexClassLoader", "dex_path": "/data/local/tmp/payload.dex"},
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    parsed = unpack_intake.parse_android_crypto_unpack_result(str(frida_json))
    assert "/data/local/tmp/payload.dex" in parsed["dex_paths"]

    solved = unpack_intake.solve_crypto_from_evidence(str(frida_json), output_subdir="demo", carve_matches=False)
    assert solved["match_count"] >= 1
    assert any(m["label"] == "hmac-sha256" for m in solved["matches"])

    replay = unpack_intake.make_crypto_replay_scaffold(str(frida_json), algorithm_hint="HmacSHA256")
    replay_src = Path(replay["script_path"]).read_text(encoding="utf-8")
    assert "ALGORITHM_HINT = 'HmacSHA256'" in replay_src
    compile(replay_src, replay["script_path"], "exec")

    post = unpack_intake.postprocess_frida_crypto_result(
        str(frida_json),
        output_subdir="demo",
        include_replay=True,
        extract_buffers=True,
        carve=False,
    )
    assert Path(post["manifest_path"]).is_file()
    assert all(step["status"] == "ok" for step in post["steps"])


def test_solve_crypto_from_evidence_supports_flat_jsonl_and_rejects_corrupt(
    isolated_workspace: dict[str, Path],
) -> None:
    key = b"reverselab-jsonl-hmac-key"
    plaintext = b"uid=7&role=analyst"
    expected_mac = hmac.new(key, plaintext, hashlib.sha256).digest()
    trace_jsonl = isolated_workspace["exports"] / "frida_flat_trace.jsonl"
    trace_jsonl.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": 1766400000,
                        "stage": "mac_init",
                        "api": "javax.crypto.Mac.init",
                        "algorithm_hint": "HmacSHA256",
                        "key_hex": key.hex(),
                    }
                ),
                json.dumps(
                    {
                        "ts": 1766400001,
                        "stage": "mac_doFinal",
                        "api": "javax.crypto.Mac.doFinal",
                        "input_hex": plaintext.hex(),
                        "output_hex": expected_mac.hex(),
                    }
                ),
                json.dumps(
                    {
                        "ts": 1766400002,
                        "stage": "noise",
                        "api": "java.security.MessageDigest.digest",
                        "input_hex": b"ignored".hex(),
                        "output_hex": hashlib.md5(b"ignored", usedforsecurity=False).digest().hex(),
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    solved = unpack_intake.solve_crypto_from_evidence(str(trace_jsonl), output_subdir="jsonl-demo", carve_matches=False)
    assert solved["match_count"] >= 1
    assert any(m["label"] == "hmac-sha256" and m["hex"] == expected_mac.hex() for m in solved["matches"])

    corrupt_jsonl = isolated_workspace["exports"] / "corrupt.jsonl"
    corrupt_jsonl.write_text('{"ok": 1}\n{not-json\n', encoding="utf-8")
    with pytest.raises(ValueError, match="JSONL line 2"):
        unpack_intake.solve_crypto_from_evidence(str(corrupt_jsonl), carve_matches=False)

    non_obj_jsonl = isolated_workspace["exports"] / "non_obj.jsonl"
    non_obj_jsonl.write_text('{"ok": 1}\n[1, 2]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="JSONL line 2 is not a JSON object"):
        unpack_intake.solve_crypto_from_evidence(str(non_obj_jsonl), carve_matches=False)


def test_cli_smoke_self_test(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sample = isolated_workspace["samples"] / "tiny.bin"
    sample.write_bytes(_minimal_pe_bytes())
    monkeypatch.setattr(triage, "check_tool", lambda _p, _n: None)
    monkeypatch.setattr(triage, "run", lambda _args, timeout=60, **_kw: (0, "{}", ""))
    rc = cli_smoke._self_test(str(sample))
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["hash_file"]["sha256"].lower() == hashlib.sha256(sample.read_bytes()).hexdigest()


def test_cli_smoke_import_is_lazy_and_dispatch_noop() -> None:
    import argparse
    import subprocess
    import sys

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, reverselab_mcp.cli_smoke; "
                "mods = [m for m in sys.modules if m.startswith('reverselab_mcp.tools')]; "
                "assert not mods, mods"
            ),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout

    parser = argparse.ArgumentParser()
    cli_smoke.register_smoke_args(parser)
    args = parser.parse_args([])
    assert cli_smoke.dispatch_smoke_args(args) is None


def test_android_app_baseline_recipe_mocked(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    android_out = isolated_workspace["exports"] / "android"
    android_out.mkdir(parents=True, exist_ok=True)
    patch_android_everywhere(
        monkeypatch,
        "_app_output_path",
        lambda pkg, subdir, stem, suffix=".json", explicit="": android_out / f"{pkg}-{subdir}-{stem}{suffix}",
    )
    patch_android_everywhere(monkeypatch, "android_clear_logcat", lambda *_a, **_kw: {"returncode": 0})
    patch_android_everywhere(monkeypatch, "android_start_package", lambda *_a, **_kw: {"returncode": 0})
    patch_android_everywhere(
        monkeypatch,
        "android_current_activity",
        lambda *_a, **_kw: {"resumed": ["com.demo.app/.MainActivity"], "top": ["com.demo.app/.MainActivity"]},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_package_paths",
        lambda pkg, *_a, **_kw: {"package_name": pkg, "paths": ["/data/app/base.apk"]},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_package_info",
        lambda pkg, *_a, **_kw: {"package_name": pkg, "version_name": "1.0", "output_path": str(android_out / "pkg.txt")},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_logcat_dump",
        lambda *_a, **_kw: {"stdout": "com.demo.app: started\n", "returncode": 0, "output_path": str(android_out / "log.txt")},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_frida_status",
        lambda *_a, **_kw: {"running": True, "server_running": True},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_frida_processes",
        lambda *_a, **_kw: {"processes": [{"pid": 1234, "name": "com.demo.app"}]},
    )
    monkeypatch.setattr(android_mumu._recipes.time, "sleep", lambda _sec: None)

    res = android_mumu.android_app_baseline(
        package_name="com.demo.app",
        serial="127.0.0.1:16384",
        launch=True,
        clear_logcat_first=True,
    )
    assert res["package_name"] == "com.demo.app"
    assert Path(res["output_path"]).is_file()
    saved = json.loads(Path(res["output_path"]).read_text(encoding="utf-8"))
    assert saved["package_name"] == "com.demo.app"
    assert saved["frida_processes"]["processes"][0]["name"] == "com.demo.app"


def test_ida_failure_summary_path_ghidra_tmp_cleanup_and_solver_bounds(
    isolated_workspace: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reverselab_mcp.tools import ida_headless
    from reverselab_mcp.tools.unpack_intake import _solver

    sample = isolated_workspace["samples"] / "demo.exe"
    sample.write_bytes(_minimal_pe_bytes())

    # 1. ida_headless_analyze returns empty summary_path when IDA fails to publish output
    fake_ida = isolated_workspace["root"] / "idat64.exe"
    fake_ida.write_bytes(b"MZ")
    fake_script = isolated_workspace["root"] / "export_summary.py"
    fake_script.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: fake_ida)
    monkeypatch.setattr(ida_headless, "IDA_SCRIPT", fake_script)
    monkeypatch.setattr(ida_headless, "IDA_EXPORTS_DIR", isolated_workspace["ghidra"])
    monkeypatch.setattr(ida_headless, "IDA_PROJECTS_DIR", isolated_workspace["root"] / "projects" / "ida")
    monkeypatch.setattr(ida_headless, "run", lambda _cmd, timeout=1800, **_kw: (1, "", "analysis error"))

    ida_res = ida_headless.ida_headless_analyze(str(sample))
    assert ida_res["returncode"] == 1
    assert ida_res["summary_path"] == ""

    # 2. ghidra_headless_analyze removes Java unique-suffix .tmp files in finally
    fake_bat = isolated_workspace["root"] / "analyzeHeadless.bat"
    fake_bat.write_text("@echo off\n", encoding="utf-8")
    fake_script_dir = isolated_workspace["root"] / "ghidra_scripts"
    fake_script_dir.mkdir(exist_ok=True)
    (fake_script_dir / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_script_dir)

    created_java_tmps: list[Path] = []

    def fake_ghidra_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        out_tmp = Path(args[idx + 1])
        java_tmp = out_tmp.parent / f"{out_tmp.name}.java123.tmp"
        java_tmp.write_text("partial", encoding="utf-8")
        created_java_tmps.append(java_tmp)
        return 1, "", "failed mid-write"

    monkeypatch.setattr(ghidra_headless, "run", fake_ghidra_run)
    gh_res = ghidra_headless.ghidra_headless_analyze(str(sample), overwrite=True)
    assert gh_res["summary_path"] == ""
    assert created_java_tmps and not created_java_tmps[0].exists()

    # 3. Crypto solver skips >1 MiB inputs and enforces candidate cap
    oversized_candidates, oversized_errors = _solver._crypto_transform_candidates(
        keys=[b"0123456789abcdef"],
        ivs=[],
        inputs=[b"A" * (_solver._MAX_SOLVE_INPUT_BYTES + 10)],
    )
    assert oversized_candidates == []
    assert not any("failed:" in err for err in oversized_errors)
    many_hashes = _solver._hash_candidates(
        keys=[f"key-{i}".encode() for i in range(100)],
        inputs=[f"in-{i}".encode() for i in range(100)],
    )
    assert len(many_hashes) == _solver._MAX_SOLVE_CANDIDATES
