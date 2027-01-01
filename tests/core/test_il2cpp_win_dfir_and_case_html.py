"""Comprehensive unit, adversarial, CLI, and MCP tests for v3.13.0 features:
  - Unity IL2CPP `global-metadata.dat` & Flutter Dart AOT Snapshot adapter
  - Windows DFIR binary forensic adapter (`regf`, `.evtx`, `.pf` SCCA & MAM XPRESS Huffman)
  - Interactive single-file offline HTML Case investigation report (XSS/CSP/quarantine/CLI/MCP)
"""

from __future__ import annotations

import ctypes
import io
import json
import plistlib
import struct
import sys
import zipfile
from pathlib import Path

import pytest

from reverselab_core import cli
from reverselab_core.adapters.apk import inspect_apk
from reverselab_core.adapters.il2cpp import (
    DART_SNAPSHOT_MAGIC,
    inspect_il2cpp_metadata,
    inspect_il2cpp_metadata_bytes,
)
from reverselab_core.adapters.macho import inspect_macho
from reverselab_core.adapters.win_dfir import (
    decompress_xpress_huff,
    inspect_windows_dfir,
    inspect_windows_dfir_bytes,
)
from reverselab_core.bench.fixtures import (
    _build_minimal_axml,
    _build_minimal_dex,
    build_il2cpp_global_metadata_fixture,
    build_macho_arm64_fixture,
    build_win_dfir_evtx_fixture,
    build_win_dfir_prefetch_fixture,
    build_win_dfir_regf_fixture,
)
from reverselab_core.binary_diff import diff_binary_artifacts
from reverselab_core.case_ledger import attach_evidence, render_case_report_html, upsert_claim
from reverselab_core.ioc import extract_iocs_from_artifact, render_sigma_stub, render_yara_stub
from reverselab_core.manifest import build_base_manifest
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop


def _build_flutter_snapshot_blob() -> bytes:
    ver_hash = b"8ee4ef7a67df9845fba331734198a953"
    features = b"product no-dwarf_stack_traces_mode compressed-pointers null-safety arm64-sysv\x00"
    hdr = DART_SNAPSHOT_MAGIC + struct.pack("<Qq", 4096, 3) + ver_hash + features
    body = (
        b"\x00" * 32
        + b"3.4.3 (stable) "
        + b"package:flutter/widgets.dart\x00"
        + b"package:acme_wallet/crypto/signer.dart\x00"
        + b"package:acme_wallet/net/api_client.dart\x00"
        + b"https://flutter-api.example.invalid/v1/session\x00"
        + b"ssl_crypto_x509_session_verify_cert_chain\x00"
    )
    return b"\x00" * 64 + hdr + body


def test_il2cpp_global_metadata_v29_and_encrypted_and_flutter_snapshot(tmp_path: Path) -> None:
    # 1. Valid v29 global-metadata.dat
    raw_meta = build_il2cpp_global_metadata_fixture()
    res = inspect_il2cpp_metadata_bytes(raw_meta, name="global-metadata.dat")
    assert res["is_il2cpp_metadata"] is True
    assert res["metadata_version"] == 29
    assert "Assembly-CSharp.dll" in res["user_assemblies"]
    assert "UnityEngine.CoreModule.dll" not in res["user_assemblies"]
    assert "Game.Net.AuthClient::DecryptConfig" in res["suspicious_methods"]
    assert "Game.Security.CryptoManager::VerifyLicense" in res["suspicious_methods"]
    assert "https://game-c2.example.invalid/api/v3/handshake" in res["urls"]
    assert "AES_KEY=BENCH-IL2CPP-SECRET-2027" in res["high_signal_literals"]
    assert res["table_strides"]["type_definition"] == 88
    assert res["table_strides"]["method_definition"] == 32

    # Auto-detect by magic even without extension
    no_ext = tmp_path / "meta_blob_no_ext"
    no_ext.write_bytes(raw_meta)
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert len(builtins) >= 17
    assert detect_adapter_for_file(no_ext, builtins) == builtins["il2cpp"]

    # 2. Encrypted/XORed global-metadata.dat
    enc_meta = bytes(b ^ 0xA5 for b in raw_meta)
    enc_path = tmp_path / "global-metadata.dat"
    enc_path.write_bytes(enc_meta)
    assert detect_adapter_for_file(enc_path, builtins) == builtins["il2cpp"]
    enc_res = inspect_il2cpp_metadata(enc_path)
    assert enc_res["is_il2cpp_metadata"] is False
    assert enc_res["encrypted_or_obfuscated"] is True
    assert enc_res["format"] == "il2cpp_metadata_encrypted"
    assert any(u["scope"] == "il2cpp_metadata" for u in enc_res["unknowns"])

    # 3. Flutter Dart AOT snapshot
    dart_blob = _build_flutter_snapshot_blob()
    dart_res = inspect_il2cpp_metadata_bytes(dart_blob, name="libapp.so")
    assert dart_res["is_flutter_snapshot"] is True
    snap = dart_res["flutter_snapshot"]
    assert snap["primary_kind"] == "FullAOT"
    assert snap["primary_version_hash"] == "8ee4ef7a67df9845fba331734198a953"
    assert "acme_wallet" in snap["app_packages"]
    assert "flutter" in snap["framework_packages"]
    assert "package:acme_wallet/crypto/signer.dart" in snap["app_dart_uris"]
    assert "3.4.3" in snap["dart_sdk_versions"]
    assert "ssl_crypto_x509_session_verify_cert_chain" in snap["tls_pinning_hints"]
    assert "https://flutter-api.example.invalid/v1/session" in dart_res["urls"]
    assert any(u["scope"] == "flutter_aot" for u in dart_res["unknowns"])


def test_il2cpp_and_flutter_auto_nested_in_apk_and_ipa(tmp_path: Path) -> None:
    # APK with bundled global-metadata.dat & Flutter libapp.so
    apk_path = tmp_path / "unity_flutter.apk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "AndroidManifest.xml",
            _build_minimal_axml("com.example.unity", "android.permission.INTERNET", ".MainActivity"),
        )
        zf.writestr("classes.dex", _build_minimal_dex())
        zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", build_il2cpp_global_metadata_fixture())
        zf.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF" + b"\x00" * 60 + _build_flutter_snapshot_blob())
    apk_path.write_bytes(buf.getvalue())

    apk_res = inspect_apk(apk_path)
    assert apk_res["il2cpp_metadata"]["is_il2cpp_metadata"] is True
    assert apk_res["il2cpp_metadata"]["metadata_version"] == 29
    assert "Assembly-CSharp.dll" in apk_res["il2cpp_metadata"]["user_assemblies"]
    assert apk_res["flutter_snapshot"]["primary_version_hash"] == "8ee4ef7a67df9845fba331734198a953"

    # iOS IPA with bundled Data/Managed/Metadata/global-metadata.dat
    ipa_path = tmp_path / "unity_ios.ipa"
    ibuf = io.BytesIO()
    plist_data = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.unityios",
            "CFBundleName": "UnityDemo",
            "CFBundleExecutable": "UnityDemo",
            "CFBundleShortVersionString": "1.0",
        }
    )
    with zipfile.ZipFile(ibuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/UnityDemo.app/Info.plist", plist_data)
        zf.writestr("Payload/UnityDemo.app/UnityDemo", build_macho_arm64_fixture())
        zf.writestr("Payload/UnityDemo.app/Data/Managed/Metadata/global-metadata.dat", build_il2cpp_global_metadata_fixture())
    ipa_path.write_bytes(ibuf.getvalue())

    ipa_res = inspect_macho(ipa_path)
    assert ipa_res["format"] == "ipa"
    assert ipa_res["il2cpp_metadata"]["is_il2cpp_metadata"] is True
    assert "Game.Net.AuthClient::DecryptConfig" in ipa_res["il2cpp_metadata"]["suspicious_methods"]


def test_win_dfir_regf_evtx_and_mam_prefetch_plus_bounds(tmp_path: Path) -> None:
    builtins = {p.name: p for p in get_builtin_adapters()}

    # 1. Registry hive (regf)
    reg_bytes = build_win_dfir_regf_fixture()
    reg_path = tmp_path / "hive_no_ext"
    reg_path.write_bytes(reg_bytes)
    assert detect_adapter_for_file(reg_path, builtins) == builtins["win_dfir"]
    reg_res = inspect_windows_dfir(reg_path)
    assert reg_res["artifact_type"] == "registry_hive"
    assert reg_res["registry"]["dirty_hive"] is False
    assert reg_res["persistence_entries"][0]["value_name"] == "BenchUpdater"
    assert reg_res["execution_artifacts"][0]["decoded_target"] == "C:\\ProgramData\\BenchTemp\\stage_loader.exe"
    assert reg_res["execution_artifacts"][0]["run_count"] == 5

    # Dirty hive flag check (seq1 != seq2)
    dirty_bytes = bytearray(reg_bytes)
    struct.pack_into("<I", dirty_bytes, 4, 99)
    dirty_res = inspect_windows_dfir_bytes(bytes(dirty_bytes), name="DIRTY.hiv")
    assert dirty_res["registry"]["dirty_hive"] is True
    assert any(u["scope"] == "regf_dirty" for u in dirty_res["unknowns"])

    # 2. Event Log (.evtx)
    evtx_bytes = build_win_dfir_evtx_fixture()
    evtx_path = tmp_path / "evtx_no_ext"
    evtx_path.write_bytes(evtx_bytes)
    assert detect_adapter_for_file(evtx_path, builtins) == builtins["win_dfir"]
    evtx_res = inspect_windows_dfir(evtx_path)
    assert evtx_res["artifact_type"] == "evtx"
    assert evtx_res["evtx"]["total_records"] == 2
    assert evtx_res["evtx"]["event_id_counts"] == {"7045": 1, "4104": 1}
    assert "powershell" in evtx_res["lolbins"]
    assert "https://dfir-c2.example.invalid/svc" in evtx_res["urls"]

    # 3. Prefetch (MAM\x04 compressed + raw SCCA)
    pf_bytes = build_win_dfir_prefetch_fixture()
    pf_path = tmp_path / "pf_no_ext"
    pf_path.write_bytes(pf_bytes)
    assert detect_adapter_for_file(pf_path, builtins) == builtins["win_dfir"]
    pf_res = inspect_windows_dfir(pf_path)
    assert pf_res["artifact_type"] == "prefetch"
    assert pf_res["prefetch"]["compressed_mam"] is True
    assert pf_res["prefetch"]["executable_name"] == "STAGE_LOADER.EXE"
    assert pf_res["prefetch"]["run_count"] == 5
    assert len(pf_res["prefetch"]["suspicious_paths"]) == 2

    # Oversized MAM decompressed header rejected fail-closed
    with pytest.raises(ValueError, match="out of bounds"):
        decompress_xpress_huff(b"\x00" * 260, 32 * 1024 * 1024)
    with pytest.raises(ValueError, match="uncompressed size"):
        inspect_windows_dfir_bytes(b"MAM\x04" + struct.pack("<I", 64 * 1024 * 1024) + b"\x00" * 32)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ntdll.RtlCompressBuffer cross-check")
def test_xpress_huff_matches_windows_ntdll_both_directions() -> None:
    ntdll = ctypes.WinDLL("ntdll")
    ws_b, ws_f = ctypes.c_ulong(0), ctypes.c_ulong(0)
    assert ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws_b), ctypes.byref(ws_f)) == 0

    # Direction A: Windows ntdll compresses 80 KiB multi-chunk payload -> pure Python decompresses identically
    payload = (b"\\VOLUME{abc}\\WINDOWS\\SYSTEM32\\NTDLL.DLL\x00" * 1000) + (b"X" * 600) + bytes(range(256)) * 160
    src = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
    dst = (ctypes.c_ubyte * (len(payload) * 2 + 8192))()
    ws_c = (ctypes.c_ubyte * ws_b.value)()
    comp_sz = ctypes.c_ulong(0)
    assert ntdll.RtlCompressBuffer(4, src, len(payload), dst, len(dst), 4096, ctypes.byref(comp_sz), ws_c) == 0
    assert decompress_xpress_huff(bytes(dst[: comp_sz.value]), len(payload)) == payload

    # Direction B: Our portable MAM fixture -> Windows ntdll decompresses identically
    pf = build_win_dfir_prefetch_fixture()
    uncomp_sz = int.from_bytes(pf[4:8], "little")
    out_buf = (ctypes.c_ubyte * uncomp_sz)()
    in_buf = (ctypes.c_ubyte * (len(pf) - 8)).from_buffer_copy(pf[8:])
    ws_d = (ctypes.c_ubyte * ws_f.value)()
    final_sz = ctypes.c_ulong(0)
    assert ntdll.RtlDecompressBufferEx(4, out_buf, uncomp_sz, in_buf, len(in_buf), ctypes.byref(final_sz), ws_d) == 0
    assert bytes(out_buf[: final_sz.value])[4:8] == b"SCCA"


def test_offline_html_case_report_xss_escaping_csp_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    xss = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    manifest = build_base_manifest(
        board="windows",
        case="xss-audit-case",
        name="xss-audit-case",
        slug="xss-audit-case",
        paths={"case_dir": "cases/xss-audit-case", "manifest": "cases/xss-audit-case/ai_manifest.json"},
        target={"sample": xss},
    )
    attach_evidence(
        manifest,
        evidence_id="ev_html_001",
        summary=f"Summary with {xss}",
        operation="inspect_windows_dfir",
        source="reverselab",
        artifact_path="samples/ntuser.hiv",
    )
    upsert_claim(
        manifest,
        kind="hypothesis",
        action="add",
        text=f"Confirmed persistence {xss}",
        status="confirmed",
        evidence_ids=["ev_html_001"],
        confidence="high",
    )
    # Tamper an unbacked confirmed hypothesis to verify quarantine banner
    manifest["hypotheses"].append({"id": "hyp_tampered", "statement": "Forged claim", "status": "confirmed", "evidence_ids": []})

    html_doc = render_case_report_html(manifest)
    assert "Content-Security-Policy" in html_doc
    assert "default-src 'none'" in html_doc
    assert "<script>alert(" not in html_doc
    assert "<img src=x" not in html_doc
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_doc
    assert "ev_html_001" in html_doc
    assert "QUARANTINED" in html_doc
    assert "INTEGRITY WARNING" in html_doc

    # CLI end-to-end: create -> attach -> confirm -> --report-html <file> --json
    assert cli.main(["case", "html-cli-case", "--root", str(tmp_path), "--create", "--board", "windows"]) == 0
    capsys.readouterr()
    assert (
        cli.main(
            [
                "case",
                "html-cli-case",
                "--root",
                str(tmp_path),
                "--attach-evidence",
                "ev_cli_999",
                "--summary",
                "Prefetch MAM parsed",
            ]
        )
        == 0
    )
    capsys.readouterr()
    html_out = tmp_path / "reports" / "case.html"
    assert (
        cli.main(
            [
                "case",
                "html-cli-case",
                "--root",
                str(tmp_path),
                "--report-html",
                str(html_out),
                "--json",
            ]
        )
        == 0
    )
    out_json = json.loads(capsys.readouterr().out)
    assert Path(out_json["html_report_path"]).is_file()
    assert out_json["html_bytes"] == html_out.stat().st_size
    assert out_json["html_bytes"] > 1000
    assert "ANTI-HALLUCINATION VERIFIED (0 violations)" in html_out.read_text(encoding="utf-8")

    # Verify inspect --case auto-attach, human output richness & cross-file file_artifacts correlation
    inc_dir = tmp_path / "l4_corr"
    inc_dir.mkdir()
    reg_p = inc_dir / "ntuser.hiv"
    pf_p = inc_dir / "STAGE.pf"
    evtx_p = inc_dir / "events.evtx"
    reg_p.write_bytes(build_win_dfir_regf_fixture())
    pf_p.write_bytes(build_win_dfir_prefetch_fixture())
    evtx_p.write_bytes(build_win_dfir_evtx_fixture())

    assert cli.main(["inspect", str(reg_p), "--case", "html-cli-case", "--root", str(tmp_path)]) == 0
    reg_human = capsys.readouterr().out
    assert "ev_inspect_win_dfir_" in reg_human
    assert "BenchUpdater" in reg_human
    assert "stage_loader.exe" in reg_human
    assert "case: html-cli-case" in reg_human

    assert cli.main(["inspect", str(evtx_p)]) == 0
    evtx_human = capsys.readouterr().out
    assert "BenchPersistSvc" in evtx_human

    assert cli.main(["scan", str(inc_dir), "--json"]) == 0
    scan_json = json.loads(capsys.readouterr().out)
    assert any(
        sh["category"] == "file_artifacts" and sh["value"].lower() == "stage_loader.exe"
        for sh in scan_json["shared_indicators"]
    )


def test_pipeline_ioc_diff_reloop_and_mcp_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    meta_a = tmp_path / "samples" / "global-metadata.dat"
    meta_a.parent.mkdir(parents=True, exist_ok=True)
    meta_a.write_bytes(build_il2cpp_global_metadata_fixture())

    pf_file = tmp_path / "samples" / "STAGE.pf"
    pf_file.write_bytes(build_win_dfir_prefetch_fixture())
    reg_file = tmp_path / "samples" / "NTUSER.hiv"
    reg_file.write_bytes(build_win_dfir_regf_fixture())

    # IOC + YARA/Sigma extraction
    ioc_il = extract_iocs_from_artifact(meta_a, include_entry_points=False)
    assert any(u["value"] == "https://game-c2.example.invalid/api/v3/handshake" for u in ioc_il["categories"]["urls"])
    yara_il = render_yara_stub(ioc_il)
    assert "0xFAB11BAF" in yara_il

    ioc_reg = extract_iocs_from_artifact(reg_file, include_entry_points=False)
    assert any(u["value"] == "https://dfir-c2.example.invalid/reg" for u in ioc_reg["categories"]["urls"])
    assert "0x66676572" in render_yara_stub(ioc_reg)
    assert "logsource:" in render_sigma_stub(ioc_reg)

    # Binary structural diff on il2cpp & regf
    bdiff = diff_binary_artifacts(meta_a, meta_a, include_entry_points=False)
    assert bdiff["identical_bytes"] is True
    assert bdiff["structural_diff"]["version_before"] == 29

    # Autonomous RE Loop on win_dfir & il2cpp
    loop_res = run_autonomous_re_loop(pf_file, workspace_root=tmp_path, case_slug="dfir-auto")
    assert "win_dfir" in loop_res["planned_adapters"]
    assert loop_res["board"] == "windows"

    # MCP tools integration (isolated workspace root)
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools.case_ledger import case_export_report
    from reverselab_mcp.tools.native_formats import inspect_il2cpp_metadata as mcp_il2cpp
    from reverselab_mcp.tools.native_formats import inspect_windows_dfir as mcp_win_dfir

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(mcp_config, "EXPORTS_DIR", tmp_path / "exports")
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    (tmp_path / "exports").mkdir(exist_ok=True)
    (tmp_path / "reports").mkdir(exist_ok=True)

    r1 = mcp_il2cpp(str(meta_a))
    assert r1["ok"] is True
    assert r1["metadata_version"] == 29
    assert r1["evidence_id"]

    r2 = mcp_win_dfir(str(pf_file))
    assert r2["ok"] is True
    assert r2["artifact_type"] == "prefetch"
    assert r2["evidence_id"]

    exp = case_export_report("dfir-auto", include_html=True)
    assert exp["ok"] is True
    assert exp["html_report_path"] and Path(exp["html_report_path"]).is_file()
    assert "default-src 'none'" in Path(exp["html_report_path"]).read_text(encoding="utf-8")
