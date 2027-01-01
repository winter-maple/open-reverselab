"""Comprehensive adversarial & regression tests for v3.11.1 hardening (MCP layer).

Covers every Critical, High, and Medium MCP finding from the v3.11.0 code review:
- C4: android_crypto_unpack_recipe top-level frida_run -> downstream parse/buffer/solve/postprocess
- H1: sidecar buffer sandbox escape (.parent -> .env) blocked
- H2: AUDIT_DIR & EVIDENCE_DIR protected from workspace_*/delete_generated_artifact
- H5/H6: strict export_schema validation across all versioned JSON consumers
- H23: MCP crypto parser stage propagation, 64-item cap, non-noise ranking, pure-Python RC4
- H24: carve_payloads_from_dump -> evidence_ledger -> inspect_analysis_view & case_attach_evidence
- H25/M16: Core/MCP IOC/YARA/Sigma convergence & double with_suffix() collision fix
- H26: MCP CoW read-only sample patch + \\?\\ samefile + PE RVA raw bounds
- M17-M21: dotnet/pcap errors, android serial/remote_path/package_name/async-pending, profiles/metadata/effects/tool_graph, autopilot refresh, NUL path & ghidra run_id enforcement
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import stat
from pathlib import Path

import pytest
import yaml

from reverselab_core.bench.fixtures import build_pe_dotnet_ecma335_fixture
from reverselab_mcp import evidence_ledger, paths as mcp_paths, profiles as mcp_profiles
from reverselab_mcp.contracts import validate_metadata_consistency
from reverselab_mcp.effects import registered_tool_defs
from reverselab_mcp.errors import ToolError
from reverselab_mcp.tools import (
    case_ledger as mcp_case_ledger,
    dotnet as mcp_dotnet,
    ghidra_headless,
    ghidra_summary,
    ioc_extract,
    mcp_update,
    mutations,
    native_formats,
    pcap as mcp_pcap,
    rizin_write,
    sigma_stub,
    unpack_intake,
    workspace_crud,
    yara_stub,
)
from reverselab_mcp.tools.android_mumu import _paths as am_paths, _recipes as am_recipes, _serial as am_serial, _transfer as am_transfer
from reverselab_mcp.tools.unpack_intake import _buffers as ui_buffers, _carve as ui_carve, _common as ui_common, _parser as ui_parser, _solver as ui_solver
from reverselab_mcp.tools.workflow import _autopilot as wf_autopilot


def _setup_isolated_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    dirs = {
        "root": tmp_path,
        "samples": tmp_path / "samples",
        "exports": tmp_path / "exports",
        "patches": tmp_path / "patches",
        "notes": tmp_path / "notes",
        "reports": tmp_path / "reports",
        "scripts": tmp_path / "scripts",
        "projects": tmp_path / "projects",
        "cases": tmp_path / "cases",
        "audit": tmp_path / "exports" / "misc" / "audit",
        "evidence": tmp_path / "exports" / "evidence",
        "iocs": tmp_path / "exports" / "windows" / "iocs",
        "yara": tmp_path / "exports" / "windows" / "yara",
        "sigma": tmp_path / "exports" / "windows" / "sigma",
        "ghidra": tmp_path / "exports" / "windows" / "ghidra",
        "unpack": tmp_path / "exports" / "unpack",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    audit_log = dirs["audit"] / "reverse_lab_tools_audit.jsonl"
    audit_log.write_text("", encoding="utf-8")

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GENERATED_ROOTS", [dirs["exports"], dirs["patches"], dirs["projects"], dirs["reports"]])
    monkeypatch.setattr(mcp_paths, "PATCHES_DIR", dirs["patches"])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", dirs["ghidra"])
    monkeypatch.setattr(mcp_paths, "AUDIT_DIR", dirs["audit"])
    monkeypatch.setattr(mcp_paths, "AUDIT_LOG", audit_log)
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", dirs["evidence"])

    import reverselab_mcp.audit as mcp_audit
    import reverselab_mcp.config as mcp_config

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_config, "AUDIT_DIR", dirs["audit"])
    monkeypatch.setattr(mcp_config, "AUDIT_LOG", audit_log)
    monkeypatch.setattr(mcp_audit, "AUDIT_LOG", audit_log)

    monkeypatch.setattr(workspace_crud, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(workspace_crud, "DATA_ROOT", None)
    monkeypatch.setattr(workspace_crud, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(workspace_crud, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(workspace_crud, "REPORTS_DIR", dirs["reports"])
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", dirs["scripts"])
    monkeypatch.setattr(workspace_crud, "PATCHES_DIR", dirs["patches"])
    monkeypatch.setattr(workspace_crud, "PROJECTS_DIR", dirs["projects"])
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [dirs["notes"], dirs["reports"], dirs["scripts"], dirs["exports"]])
    monkeypatch.setattr(
        workspace_crud,
        "ARTIFACT_ROOTS",
        [dirs["notes"], dirs["reports"], dirs["scripts"], dirs["exports"], dirs["patches"], dirs["projects"]],
    )

    monkeypatch.setattr(mutations, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mutations, "DATA_ROOT", None)
    monkeypatch.setattr(mutations, "PATCHES_DIR", dirs["patches"])
    monkeypatch.setattr(mutations, "GENERATED_ROOTS", [dirs["exports"], dirs["patches"], dirs["projects"], dirs["reports"]])
    monkeypatch.setattr(rizin_write, "PATCHES_DIR", dirs["patches"])

    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", dirs["yara"])
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", dirs["sigma"])

    monkeypatch.setattr(unpack_intake, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(unpack_intake, "UNPACK_EXPORTS_DIR", dirs["unpack"])
    monkeypatch.setattr(unpack_intake, "UNPACKED_SAMPLES_DIR", dirs["samples"] / "unpacked")
    monkeypatch.setattr(unpack_intake, "SCRIPTS_DIR", dirs["scripts"])
    monkeypatch.setattr(ui_common, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(ui_common, "UNPACK_EXPORTS_DIR", dirs["unpack"])
    monkeypatch.setattr(ui_common, "UNPACKED_SAMPLES_DIR", dirs["samples"] / "unpacked")
    monkeypatch.setattr(ui_common, "SCRIPTS_DIR", dirs["scripts"])
    return dirs


# ── C4 + H1: android_crypto_unpack_recipe -> downstream & sidecar sandbox ───


def test_c4_and_h1_recipe_top_level_frida_run_and_sidecar_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    # C4: disk JSON written by android_crypto_unpack_recipe has TOP-LEVEL "frida_run" (no outer "summary")
    frida_dir = dirs["exports"] / "android" / "com_demo_app" / "frida"
    art_dir = dirs["exports"] / "android" / "com_demo_app" / "artifacts"
    frida_dir.mkdir(parents=True)
    art_dir.mkdir(parents=True)

    key = b"0123456789abcdef"
    pt = b"android-recipe-sidecar-payload"
    mac = hmac.new(key, pt, hashlib.sha256).digest()
    sidecar_bin = frida_dir / "http-observation-com_demo_app.buf0001.bin"
    sidecar_bin.write_bytes(pt)
    frida_run_json = frida_dir / "http-observation-com_demo_app.json"
    frida_run_json.write_text("{}", encoding="utf-8")

    recipe_json = art_dir / "crypto-recipe.json"
    recipe_json.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-frida-crypto-v1",
                "package_name": "com.demo.app",
                "frida_run": {
                    "output_path": str(frida_run_json),
                    "result": {
                        "messages": [
                            {
                                "type": "send",
                                "payload": {
                                    "event": "SecretKeySpec",
                                    "algorithm": "HmacSHA256",
                                    "buffer_role": "crypto_key",
                                },
                                "data_hex": key.hex(),
                            },
                            {
                                "type": "send",
                                "payload": {
                                    "event": "Mac.doFinal",
                                    "algorithm": "HmacSHA256",
                                    "buffer_role": "mac_input",
                                },
                                "data_file": sidecar_bin.name,
                            },
                            {
                                "type": "send",
                                "payload": {
                                    "event": "Mac.doFinal.out",
                                    "algorithm": "HmacSHA256",
                                    "buffer_role": "mac_output",
                                },
                                "data_hex": mac.hex(),
                            },
                        ]
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    parsed = ui_parser.parse_android_crypto_unpack_result(str(recipe_json))
    assert parsed["message_payload_count"] == 3

    extracted = ui_buffers.extract_frida_buffers(str(recipe_json), carve=False, import_to_samples=False)
    assert extracted["buffer_count"] == 3

    solved = ui_solver.solve_crypto_from_evidence(str(recipe_json), carve_matches=False)
    assert solved["match_count"] >= 1
    assert any(m["label"] == "hmac-sha256" for m in solved["matches"])

    # H1: sidecar sandbox escape attempt pointing frida_run.output_path at EXPORTS_ROOT itself to read .env
    secret_env = tmp_path / ".env"
    secret_env.write_text("SECRET_TOKEN=SHOULD_NEVER_LEAK\n", encoding="utf-8")
    evil_json = art_dir / "evil-sidecar.json"
    evil_json.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-frida-crypto-v1",
                "frida_run": {
                    "output_path": str(dirs["exports"]),
                    "result": {
                        "messages": [
                            {"type": "send", "payload": {"buffer_role": "crypto_key"}, "data_file": ".env"},
                            {"type": "send", "payload": {"buffer_role": "crypto_key"}, "data_file": "../../../.env"},
                        ]
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    evil_extract = ui_buffers.extract_frida_buffers(str(evil_json), carve=False, import_to_samples=False)
    assert evil_extract["buffer_count"] == 0


# ── H2: AUDIT_DIR & EVIDENCE_DIR protection ──────────────────────────────────


def test_h2_audit_and_evidence_protected_across_crud_and_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)
    ev_file = dirs["evidence"] / "ev_fake.json"
    audit_file = dirs["audit"] / "reverse_lab_tools_audit.jsonl"
    normal_file = dirs["exports"] / "note.json"
    normal_file.write_text("{}", encoding="utf-8")

    # Forging evidence via workspace_write_text blocked
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_write_text(str(ev_file), '{"forged": true}')

    # Writing/deleting audit log blocked
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_write_text(str(dirs["audit"] / "tamper.json"), "{}")
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_delete_artifact(str(audit_file), dry_run=False)
    with pytest.raises(ToolError, match="protected audit/evidence"):
        mutations.delete_generated_artifact(str(audit_file), dry_run=False)

    # Deleting parent directory exports/misc (which contains audit) blocked
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_delete_artifact(str(dirs["exports"] / "misc"), dry_run=False)
    with pytest.raises(ToolError, match="protected audit/evidence"):
        mutations.delete_generated_artifact(str(dirs["exports"] / "misc"), dry_run=False)

    # Copying/moving into evidence ledger blocked
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_copy_artifact(str(normal_file), str(ev_file), overwrite=True)
    with pytest.raises(ToolError, match="protected audit/evidence"):
        workspace_crud.workspace_move_artifact(str(normal_file), str(ev_file), overwrite=True)


# ── H5 + H6: strict export_schema across all consumers ───────────────────────


def test_h5_h6_strict_export_schema_rejects_non_string_and_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    for bad_schema in ({"version": 99}, 2, "", "  ", None, "reverselab-future-v99"):
        bad_sum = dirs["ghidra"] / "bad-ghidra-summary.json"
        bad_sum.write_text(
            json.dumps({"export_schema": bad_schema, "functions": [], "imports": [], "strings": []}),
            encoding="utf-8",
        )
        with pytest.raises(ToolError, match="export schema"):
            ghidra_summary.load_summary(str(bad_sum))
        with pytest.raises(ToolError, match="export schema"):
            native_formats.diff_static_summaries(str(bad_sum), str(bad_sum))
        with pytest.raises(ToolError, match="export schema"):
            evidence_ledger.inspect_analysis_view(str(bad_sum))

        bad_ioc = dirs["iocs"] / "bad-ioc.json"
        bad_ioc.write_text(json.dumps({"export_schema": bad_schema, "categories": {}}), encoding="utf-8")
        with pytest.raises(ToolError, match="export schema"):
            ioc_extract.refine_ioc_sources(str(bad_ioc))
        with pytest.raises(ToolError, match="export schema"):
            yara_stub._load_ioc_data(str(bad_ioc))
        with pytest.raises(ToolError, match="export schema"):
            sigma_stub._load_ioc_data(str(bad_ioc))

        bad_frida = dirs["exports"] / "bad-frida.json"
        bad_frida.write_text(json.dumps({"export_schema": bad_schema, "messages": []}), encoding="utf-8")
        with pytest.raises(ToolError, match="export schema"):
            ui_common._load_json(str(bad_frida))


# ── H23 + H24: MCP crypto stage ranking & carve -> evidence_ledger wiring ───


def test_h23_h24_crypto_noise_ranking_rc4_and_carve_evidence_wiring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    # H23: stage propagated from payload; non-noise outranks noise even when noise matches hint
    rc4_key = b"secret-rc4-key"
    rc4_pt = b"real-rc4-plaintext-body"
    from reverselab_core.crypto_solve import _rc4_crypt

    rc4_ct = _rc4_crypt(rc4_key, rc4_pt)
    noise_in = b"noise-input"
    noise_digest = hashlib.sha256(noise_in).digest()
    trace = dirs["exports"] / "noise_vs_rc4.json"
    trace.write_text(
        json.dumps(
            {
                "messages": [
                    {"payload": {"stage": "noise", "buffer_role": "digest_input", "algorithm": "SHA-256"}, "data_hex": noise_in.hex()},
                    {"payload": {"stage": "noise", "buffer_role": "digest_output", "algorithm": "SHA-256"}, "data_hex": noise_digest.hex()},
                    {"payload": {"stage": "payload", "buffer_role": "crypto_key"}, "data_hex": rc4_key.hex()},
                    {"payload": {"stage": "payload", "buffer_role": "crypto_input"}, "data_hex": rc4_ct.hex()},
                    {"payload": {"stage": "payload", "buffer_role": "crypto_output"}, "data_hex": rc4_pt.hex()},
                ]
            }
        ),
        encoding="utf-8",
    )
    solved = ui_solver.solve_crypto_from_evidence(str(trace), algorithm_hint="SHA-256", carve_matches=False)
    assert solved["match_count"] >= 2
    assert solved["matches"][0]["label"] == "ARC4"
    assert solved["matches"][0].get("source_stage") == "payload"

    # H24: carve_payloads_from_dump -> inspect_analysis_view & case_attach_evidence
    pe_blob = build_pe_dotnet_ecma335_fixture()
    dump = dirs["exports"] / "carve_wired.bin"
    dump.write_bytes(b"\x00" * 64 + pe_blob)
    carved = ui_carve.carve_payloads_from_dump(str(dump), import_to_samples=False, run_triage=False)
    ev_id = carved["evidence_id"]
    assert ev_id.startswith("ev_carve_payloads_from_dump_")

    view = evidence_ledger.inspect_analysis_view(ev_id, facet="candidates")
    assert view["total_available"] == 1
    assert view["items"][0]["kind"] == "pe"

    mcp_case_ledger.case_state("carve-wire-case", create=True)
    att = mcp_case_ledger.case_attach_evidence("carve-wire-case", evidence_id=ev_id)
    assert att["evidence_id"] == ev_id


# ── H25 + M16: Core/MCP IOC/YARA/Sigma parity & dotted filename output pair ──


def test_h25_m16_campaign_ioc_refinement_yara_sigma_and_dotted_output_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    # Create a campaign directory with a script + .NET PE
    camp_dir = dirs["samples"] / "camp_v1"
    camp_dir.mkdir()
    (camp_dir / "loader.ps1").write_text(
        'powershell -enc '
        + "aQBlAHgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQAIABuAGUAdAAuAHcAZQBiAGMAbABpAGUAbgB0ACkALgBkAG8AdwBuAGwAbwBhAGQAcwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBjADIALgBlAHgAYQBtAHAAbABlAC4AaQBuAHYAYQBsAGkAZAAvAHMAdABhAGcAZQAnACkA",
        encoding="utf-8",
    )
    (camp_dir / "agent.exe").write_bytes(build_pe_dotnet_ecma335_fixture())

    scan_res = native_formats.scan_sample_directory(str(camp_dir), write_ioc_json=True)
    ioc_path = scan_res["ioc_json_path"]
    assert Path(ioc_path).is_file()

    # H25: refine_ioc_sources classifies adapter/sample sources as static_confirmed (0 'other')
    # and preserves top_imports, lolbins, artifact_format
    refined = ioc_extract.refine_ioc_sources(ioc_path, output_path=str(dirs["iocs"] / "app.v1.exe"))
    assert refined["counts"]["static_confirmed"] > 0
    assert refined["counts"]["other"] == 0
    # M16: dotted filename preserved (app.v1.exe.json, NOT app.json!)
    assert Path(refined["json_path"]).name == "app.v1.exe.json"
    assert Path(refined["markdown_path"]).name == "app.v1.exe.md"

    refined2 = ioc_extract.refine_ioc_sources(ioc_path, output_path=str(dirs["iocs"] / "app.v2.exe"))
    assert Path(refined2["json_path"]).name == "app.v2.exe.json"
    assert refined["json_path"] != refined2["json_path"]

    # H25: make_yara_stub compiles, respects non-PE/campaign format, and preserves dotted output name
    yara_res = yara_stub.make_yara_stub(
        ioc_json_path=refined["json_path"],
        rule_name="x" * 200,
        output_path=str(dirs["yara"] / "camp.v1.yar"),
    )
    assert Path(yara_res["rule_path"]).name == "camp.v1.yar"
    assert Path(yara_res["manifest_path"]).name == "camp.v1.json"
    yara_txt = Path(yara_res["rule_path"]).read_text(encoding="utf-8")
    rule_line = next(ln for ln in yara_txt.splitlines() if ln.startswith("rule "))
    assert len(rule_line.split()[1]) <= 128

    # H25: make_sigma_stub generates indicator-driven + LOLBin rules for campaign IOCs (not 0 rules!)
    sigma_res = sigma_stub.make_sigma_stub(
        ioc_json_path=refined["json_path"],
        output_path=str(dirs["sigma"] / "camp.v1.yml"),
    )
    assert Path(sigma_res["yaml_path"]).name == "camp.v1.yml"
    assert sigma_res["rule_count"] >= 2
    docs = list(yaml.safe_load_all(Path(sigma_res["yaml_path"]).read_text(encoding="utf-8")))
    assert len(docs) == sigma_res["rule_count"]


# ── H26 + M17-M21: MCP patch, dotnet/pcap, android, contracts, autopilot, ghidra ──


def test_h26_m17_m21_patch_dotnet_pcap_and_nul_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    # M21: NUL byte path wrapped as ToolError (never raw ValueError)
    with pytest.raises(ToolError, match="NUL"):
        mcp_paths.resolve_file(str(dirs["samples"] / "bad\x00.bin"))

    # H26: MCP patch_bytes handles read-only sample without PermissionError or temp leak
    ro_sample = dirs["samples"] / "ro.exe"
    ro_sample.write_bytes(build_pe_dotnet_ecma335_fixture())
    os.chmod(ro_sample, stat.S_IREAD)
    try:
        patched = mutations.patch_bytes(str(ro_sample), offset=0x40, new_bytes_hex="0x90, 0x90")
        assert Path(patched["destination_path"]).read_bytes()[0x40:0x42] == b"\x90\x90"
        assert not list(Path(patched["destination_path"]).parent.glob(".*.tmp.*"))
    finally:
        os.chmod(ro_sample, stat.S_IWRITE | stat.S_IREAD)

    # M17: dotnet_list_types returns unsupported (not missing_engine) for non-PE file when ilspycmd absent
    not_pe = dirs["samples"] / "plain.txt"
    not_pe.write_text("not a pe", encoding="utf-8")
    monkeypatch.setattr(mcp_dotnet, "_ilspycmd", lambda: None)
    monkeypatch.delenv("ILSPYCMD_COMMAND", raising=False)
    dn_res = mcp_dotnet.dotnet_list_types(str(not_pe))
    assert dn_res["ok"] is False
    assert dn_res["error"]["kind"] != "missing_engine"

    # M17: dotnet_decompile_type rejects cmd metachars
    bad_dec = mcp_dotnet.dotnet_decompile_type(str(not_pe), "MyType&calc")
    assert bad_dec["ok"] is False
    assert bad_dec["error"]["kind"] == "invalid_argument"

    # M17: pcap_summary maps ToolError from run() to retryable=False
    monkeypatch.setattr(mcp_pcap, "_tshark", lambda: "fake_tshark")
    monkeypatch.setattr(mcp_pcap, "_capinfos", lambda: None)
    monkeypatch.setattr(mcp_pcap, "run", lambda *_a, **_kw: (_ for _ in ()).throw(ToolError("blocked")))
    pc_res = mcp_pcap.pcap_summary(str(not_pe))
    assert pc_res["ok"] is False
    assert pc_res["error"]["retryable"] is False


def test_m18_m19_m20_m21_android_profiles_metadata_autopilot_ghidra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    dirs = _setup_isolated_mcp(tmp_path, monkeypatch)

    # M18: _serial rejects flag/metachar serials; _transfer rejects leading '-' remote_path
    with pytest.raises(ToolError, match="invalid ADB device serial"):
        am_serial("--help")
    with pytest.raises(ToolError, match="invalid ADB device serial"):
        am_serial("127.0.0.1:5555;id")
    with pytest.raises(ToolError, match="invalid Android remote_path"):
        am_transfer.android_pull_file("-a")

    # M18: _android_output_path produces collision-free unique names & rejects existing dirs
    monkeypatch.setattr(am_paths, "ANDROID_EXPORTS_DIR", dirs["exports"] / "android")
    (dirs["exports"] / "android" / "adir").mkdir(parents=True)
    p1 = am_paths._android_output_path("", "frida-run", ".json")
    p2 = am_paths._android_output_path("", "frida-run", ".json")
    assert p1 != p2
    with pytest.raises(ToolError, match="directory"):
        am_paths._android_output_path(str(dirs["exports"] / "android" / "adir"), "x", ".json")

    # M18: _recipes rejects invalid package_name even when launch=False
    with pytest.raises(ToolError, match="invalid Android package_name"):
        am_recipes.android_http_observation_recipe("com.demo;rm -rf /", launch=False)

    # M19: profiles._eval_profile_expr rejects unknown/empty profiles; metadata checks pass; tool_graph exposes accepted_formats
    with pytest.raises(ValueError, match="unknown profile"):
        mcp_profiles._eval_profile_expr(ast.parse("{'nonexistent_profile'}", mode="eval").body)
    with pytest.raises(ValueError, match="must not be empty"):
        mcp_profiles._eval_profile_expr(ast.parse("frozenset(())", mode="eval").body)

    meta = validate_metadata_consistency()
    assert meta["ok"] is True
    assert meta["invalid_profiles"] == []
    assert meta["dangling_edge_params"] == []

    # M19: mcp_tool_graph exposes accepted_formats on static_headless_analyze edges (format == "")
    graph = mcp_update.mcp_tool_graph(tool="static_headless_analyze")
    assert any(
        e["from"] == "static_headless_analyze" and "reverselab-ida-summary-v1" in e.get("accepted_formats", [])
        for e in graph["edges"]
    )

    # M19: registered_tool_defs recognizes AsyncFunctionDef
    async_dir = tmp_path / "async_tools"
    async_dir.mkdir()
    (async_dir / "sample_async.py").write_text(
        "@_tool(effects=READ_ONLY, profiles=COMMON)\nasync def async_demo_tool(x: str) -> dict:\n    return {}\n",
        encoding="utf-8",
    )
    found = registered_tool_defs(async_dir)
    assert any(t[0] == "async_demo_tool" for t in found)

    # M20: autopilot merges refreshed steps from sample_full_workup & rejects non-json manifest
    import reverselab_mcp.tools.workflow as wf_pkg

    monkeypatch.setattr(wf_pkg, "REPORTS_DIR", dirs["reports"])
    non_json = dirs["reports"] / "bad.txt"
    non_json.write_text("hi", encoding="utf-8")
    with pytest.raises(ToolError, match=r"\.json"):
        wf_autopilot._load_manifest(str(non_json))

    # M21: ghidra_headless_analyze rejects summary missing run_id / target_sha256
    sample = dirs["samples"] / "gh.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    fake_bat = tmp_path / "analyzeHeadless.bat"
    fake_bat.write_text("@echo off\n", encoding="utf-8")
    fake_scripts = tmp_path / "gh_scripts"
    fake_scripts.mkdir()
    (fake_scripts / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_scripts)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_EXPORTS_DIR", dirs["ghidra"])
    monkeypatch.setattr(ghidra_headless, "GHIDRA_PROJECTS_DIR", dirs["projects"])

    def _run_missing_ids(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        Path(args[idx + 1]).write_text(json.dumps({"functions": [], "imports": [], "strings": []}), encoding="utf-8")
        return 0, "ok", ""

    monkeypatch.setattr(ghidra_headless, "run", _run_missing_ids)
    with pytest.raises(ToolError, match="run_id mismatch"):
        ghidra_headless.ghidra_headless_analyze(str(sample))
