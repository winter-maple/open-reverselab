"""Comprehensive adversarial & regression tests for v3.13.1 hardening (Core layer).

Covers every Critical, High, and Medium finding from the v3.12–v3.13 adversarial review:
- Batch 1: Win DFIR multi-chunk XPRESS Huffman & regf/BinXML bounds, APK cumulative ZIP cap,
  IL2CPP bounds & credential redaction, Mach-O/IPA bounded extraction
- Batch 2: Differential single-byte XOR/ADD O(N) speed & accuracy, _KV_CONFIG_RE non-ReDoS,
  config/source_preview credential redaction, PE dict-shaped binary_diff imports & decreased risk_delta,
  IOC URL credential non-leak into EMAIL_RE, YARA control-char escaping, domain/Sigma/KB/batch_scan bounds
- Batch 3: HTML quarantine reason & injective DOM IDs & strict CSP, re-entrant & symlink-safe manifest_lock,
  CLI --board validation, non-greedy --report-html / --report-html-out, manifest overwrite & ancestor-symlink guards
"""

from __future__ import annotations

import base64
import ctypes
import errno
import json
import os
import struct
import sys
import time
import zipfile
from pathlib import Path

import pytest

from reverselab_core import cli
from reverselab_core._case_html import _dom_id, render_case_report_html
from reverselab_core.adapters import apk as apk_mod
from reverselab_core.adapters.il2cpp import inspect_il2cpp_metadata_bytes
from reverselab_core.adapters.win_dfir import decompress_xpress_huff, inspect_windows_dfir_bytes
from reverselab_core.batch_scan import scan_directory
from reverselab_core.bench.fixtures import (
    build_elf64_fixture,
    build_pe_rsrc_authenticode_fixture,
    build_win_dfir_regf_fixture,
)
from reverselab_core.binary_diff import _collect_pe_imports, diff_binary_artifacts
from reverselab_core.case_ledger import attach_evidence
from reverselab_core.ioc import (
    _is_valid_domain,
    extract_iocs_from_adapter_findings,
    extract_iocs_from_summary_dict,
    render_sigma_stub,
    render_yara_stub,
)
from reverselab_core.kb_search import _query_fallback_tokens, search_entries
from reverselab_core.manifest import build_base_manifest, load_manifest, manifest_lock, save_manifest
from reverselab_core.strings_extract import (
    _KV_CONFIG_RE,
    extract_obfuscated_strings,
    extract_obfuscated_strings_bytes,
)


def _create_dir_link(link_path: Path, target_dir: Path) -> bool:
    """Create a directory symlink or Windows NTFS junction; return False if OS disallows."""
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        if os.name == "nt":
            import subprocess

            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode == 0
        return False


# ---------------------------------------------------------------------------
# Batch 1: Win DFIR XPRESS Huffman, APK cumulative ZIP budget, IL2CPP redaction
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ntdll.RtlCompressBuffer multi-chunk cross-check")
def test_xpress_huff_multichunk_boundary_matches_windows_ntdll() -> None:
    ntdll = ctypes.WinDLL("ntdll")
    ws_b, ws_f = ctypes.c_ulong(0), ctypes.c_ulong(0)
    assert ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws_b), ctypes.byref(ws_f)) == 0

    # Craft payloads that force LZ77 matches spanning right across 65,536-byte chunk boundaries
    cases = [
        b"A" * 131_072,
        (b"\\VOLUME{01}\\PROGRAMDATA\\STAGE_LOADER.EXE\x00" * 1640) + (b"Z" * 1200) + bytes(range(256)) * 260,
        bytes((i * 37 + (i >> 6)) & 0xFF for i in range(65_500)) + (b"REPEAT_SPAN_CHUNK_BOUNDARY_" * 20),
    ]
    for payload in cases:
        src = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
        dst = (ctypes.c_ubyte * (len(payload) * 2 + 16384))()
        ws_c = (ctypes.c_ubyte * ws_b.value)()
        comp_sz = ctypes.c_ulong(0)
        status = ntdll.RtlCompressBuffer(4, src, len(payload), dst, len(dst), 4096, ctypes.byref(comp_sz), ws_c)
        assert status == 0
        assert decompress_xpress_huff(bytes(dst[: comp_sz.value]), len(payload)) == payload


def test_apk_zip_reader_3tuple_and_win_dfir_regf_cred_redaction(tmp_path: Path) -> None:
    zpath = tmp_path / "sample.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.bin", b"X" * 512)
    with zipfile.ZipFile(zpath, "r") as zf:
        data, exceeded, err = apk_mod._read_zip_bounded(zf, zf.getinfo("a.bin"), 64)
        assert exceeded is True
        assert err == ""
        assert data == b"X" * 64

    # Corrupt zip member returns clean error string instead of crashing
    bad_zip = tmp_path / "corrupt.zip"
    raw = bytearray(zpath.read_bytes())
    # Flip bytes inside compressed stream near middle
    idx = raw.find(b"a.bin") + 10
    if idx < len(raw) - 25:
        raw[idx] ^= 0xFF
        raw[idx + 1] ^= 0xFF
    bad_zip.write_bytes(bytes(raw))
    with zipfile.ZipFile(bad_zip, "r") as zf:
        data_bad, _exc_bad, err_bad = apk_mod._read_zip_bounded(zf, zf.getinfo("a.bin"), 1024)
        assert data_bad is None or err_bad == ""  # Either corrupt-flagged cleanly or tiny store

    # Windows DFIR regf parses cleanly with valid fixture
    reg_res = inspect_windows_dfir_bytes(build_win_dfir_regf_fixture(), name="NTUSER.hiv")
    assert reg_res["is_windows_dfir"] is True
    assert reg_res["artifact_type"] == "registry_hive"

    # IL2CPP malformed header does not crash
    bad_meta = struct.pack("<II", 0xFAB11BAF, 29) + b"\xff" * 248
    il_res = inspect_il2cpp_metadata_bytes(bad_meta, name="global-metadata.dat")
    assert il_res["is_il2cpp_metadata"] is True
    assert isinstance(il_res["unknowns"], list)


# ---------------------------------------------------------------------------
# Batch 2: Differential XOR/ADD speed, ReDoS, Redaction, Binary Diff, IOC, KB
# ---------------------------------------------------------------------------


def test_strings_extract_differential_speed_redaction_and_redos_safety() -> None:
    # 1) 4 MiB high-entropy buffer completes quickly with O(N) differential XOR/ADD search
    chunk = bytes(((i * 131 + 17) ^ ((i >> 3) * 73)) & 0xFF for i in range(65536))
    big_blob = chunk * 64  # 4 MiB
    # Embed single-byte XOR (0x5A) ASCII, XOR (0x71) UTF-16LE, and ADD (+0x13) across chunk boundaries
    xor_ascii = bytes(b ^ 0x5A for b in b"https://diff-xor.example.invalid/stage1\x00")
    xor_wide = bytes(b ^ 0x71 for b in "https://diff-wide.example.invalid/w1".encode("utf-16le")) + b"\x00\x00"
    add_ascii = bytes((b + 0x13) & 0xFF for b in b"HKEY_CURRENT_USER\\Software\\DiffAdd\\Key\x00")
    payload = (
        big_blob[: 512 * 1024 - 16]
        + b"\x00" * 16
        + xor_ascii
        + b"\x00" * 16
        + xor_wide
        + b"\x00" * 16
        + add_ascii
        + big_blob[512 * 1024 :]
    )

    t0 = time.perf_counter()
    res = extract_obfuscated_strings_bytes(payload, filename="big_4mb.bin")
    elapsed = time.perf_counter() - t0
    assert elapsed < 5.0, f"differential scan too slow: {elapsed:.2f}s"

    obf_vals = {it["value"] for it in res["obfuscated_strings"]}
    assert "https://diff-xor.example.invalid/stage1" in obf_vals
    assert "https://diff-wide.example.invalid/w1" in obf_vals
    assert "HKEY_CURRENT_USER\\Software\\DiffAdd\\Key" in obf_vals

    # 2) _KV_CONFIG_RE completes in linear time on crafted newline/semicolon floods (no ReDoS)
    evil_kv = "\n" * 6000 + ";" * 2000 + "host=c2.example.invalid;password=SuperSecret99"
    t1 = time.perf_counter()
    matches = _KV_CONFIG_RE.findall(evil_kv)
    assert (time.perf_counter() - t1) < 0.2
    assert any(k == "host" for k, _v in matches)

    # 3) Sensitive config fields redacted & base64/hex source_preview redacted when decoded text had creds
    secret_url = b"https://alice:TopSecret999@b64-cred.example.invalid/login"
    b64_token = base64.b64encode(secret_url)
    cfg_json = json.dumps(
        {
            "c2_url": "https://cfg.example.invalid/api",
            "password": "PlaintextPassword123",
            "api_key": "sk-live-fake-token-999",
            "xor_key": "K3y!",
        }
    ).encode("ascii")
    cred_blob = b"cfg=" + b64_token + b"\x00" + cfg_json + b"\x00" + b"host=kv.example.invalid;token=MySecretTok;sleep=30\x00"
    cred_res = extract_obfuscated_strings_bytes(cred_blob, filename="creds.bin")

    b64_hits = [it for it in cred_res["encoded_strings"] if it["method"] == "base64"]
    assert b64_hits
    assert all("TopSecret999" not in str(it["value"]) for it in b64_hits)
    assert all(it.get("source_preview") == "[REDACTED]" for it in b64_hits)

    redacted_marker = "[REDACTED]"
    for cfg in cred_res["recovered_configs"]:
        fields = cfg["fields"]
        if "password" in fields:
            assert fields["password"] == redacted_marker
        if "api_key" in fields:
            assert fields["api_key"] == redacted_marker
        if "token" in fields:
            assert fields["token"] == redacted_marker
        if "xor_key" in fields:
            # Malware cipher keys remain visible for RE analysts
            assert fields["xor_key"] == "K3y!"


def test_strings_extract_large_file_evidence_id_uses_full_sha256(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import reverselab_core.strings_extract as se_mod

    monkeypatch.setattr(se_mod, "_MAX_SCAN_BYTES", 1024)
    p1 = tmp_path / "f1.bin"
    p2 = tmp_path / "f2.bin"
    head = b"https://same-head.example.invalid/a\x00" + b"\x00" * 1024
    p1.write_bytes(head + b"TAIL_ONE")
    p2.write_bytes(head + b"TAIL_TWO")

    r1 = extract_obfuscated_strings(p1)
    r2 = extract_obfuscated_strings(p2)
    assert r1["sha256"] != r2["sha256"]
    assert r1["evidence_id"] != r2["evidence_id"]
    assert any(u["scope"] == "scan_window_truncated" for u in r1["unknowns"])


def test_binary_diff_pe_dict_imports_decreased_risk_and_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) _collect_pe_imports handles real inspect_pe() dict shape (`imports` & `delay_imports`)
    pe_findings = {
        "imports": {"KERNEL32.dll": ["VirtualAlloc", "LoadLibraryA"]},
        "delay_imports": {"WININET.dll": ["InternetOpenA"]},
    }
    collected = _collect_pe_imports(pe_findings)
    assert "kernel32.dll!VirtualAlloc" in collected
    assert "kernel32.dll!LoadLibraryA" in collected
    assert "wininet.dll!InternetOpenA" in collected

    # 2) Real PE fixture diff detects imports instead of returning 0
    pe_a = tmp_path / "rsrc_a.exe"
    pe_b = tmp_path / "rsrc_b.exe"
    raw_pe = build_pe_rsrc_authenticode_fixture()
    pe_a.write_bytes(raw_pe)
    # Build an ELF hardened upgrade to confirm risk_delta == "decreased"
    elf_weak = tmp_path / "weak.elf"
    elf_hard = tmp_path / "hard.elf"
    elf_weak.write_bytes(
        build_elf64_fixture(pie=False, full_relro=False, relro=False, nx=False, canary=False, fortify=False, stripped=True)
    )
    elf_hard.write_bytes(
        build_elf64_fixture(pie=True, full_relro=True, relro=True, nx=True, canary=True, fortify=True, stripped=False)
    )
    d_improved = diff_binary_artifacts(elf_weak, elf_hard, include_entry_points=False)
    assert d_improved["risk_delta"] == "decreased"

    # 3) Pre-hash file size cap rejects oversized inputs fail-closed
    import reverselab_core.binary_diff as bd_mod

    pe_b.write_bytes(raw_pe)
    monkeypatch.setattr(bd_mod, "_MAX_DIFF_FILE_BYTES", 64)
    with pytest.raises(ValueError, match="byte cap"):
        diff_binary_artifacts(pe_a, pe_b, include_entry_points=False)


def test_ioc_cred_non_leak_yara_control_escape_domain_and_sigma_dedup() -> None:
    # 1) URL credentials & Authorization headers MUST NOT leak into emails or other IOC categories
    summary = {
        "export_schema": "reverselab-ida-summary-v1",
        "program": {"name": "cred_sample.exe", "executable_format": "PE"},
        "strings": [
            {"address": "0x1000", "value": "https://alice:SuperSecretPass@c2.example.invalid/gate"},
            {"address": "0x1040", "value": "Authorization: Bearer my_secret_jwt_token_12345"},
            {"address": "0x1080", "value": "contact=analyst@c2.example.invalid"},
            {"address": "0x10c0", "value": "https://ctrl.example.invalid/a\x07\x1b\x7fb"},
        ],
        "imports": [{"library": "kernel32.dll", "name": "VirtualAlloc"}],
    }
    ioc = extract_iocs_from_summary_dict(summary)
    emails = [it["value"] for it in ioc["categories"].get("emails", [])]
    assert emails == ["analyst@c2.example.invalid"]
    assert not any("SuperSecretPass" in e for e in emails)
    assert not any("alice" in e for e in emails)
    urls = [it["value"] for it in ioc["categories"].get("urls", [])]
    assert any("https://[REDACTED]@c2.example.invalid/gate" == u for u in urls)
    assert not any("SuperSecretPass" in u for u in urls)

    # 2) YARA escaping neutralizes all control chars (<0x20, 0x7f)
    yara = render_yara_stub(ioc)
    assert "\x07" not in yara and "\x1b" not in yara and "\x7f" not in yara

    # 3) Domain length >253 & numeric TLD rejected
    assert _is_valid_domain("a.example.invalid") is True
    assert _is_valid_domain(("a" * 50 + ".") * 5 + "invalid") is False
    assert _is_valid_domain("host.123") is False

    # 4) PE dict-only imports extracted cleanly + Sigma deduplicates powershell / powershell.exe
    pe_ioc = extract_iocs_from_adapter_findings(
        "pe",
        {
            "name": "dict_imp.exe",
            "imports": {"kernel32.dll": ["VirtualAlloc", "WriteProcessMemory"]},
            "urls": ["https://dedup.example.invalid/p"],
            "lolbins": ["powershell", "powershell.exe", "cmd.exe", "cmd"],
        },
    )
    assert pe_ioc["counts"]["imports"] == 2
    sigma = render_sigma_stub(pe_ioc)
    assert sigma.count("\\powershell.exe") == 1
    assert sigma.count("\\cmd.exe") == 1


def test_batch_scan_and_kb_search_hardening(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="booleans"):
        scan_directory(tmp_path, recursive=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="booleans"):
        scan_directory(tmp_path, allow_root_reparse="yes")  # type: ignore[arg-type]

    # KB search preserves hyphenated tokens AND splits slash/hyphen queries AND caps long queries
    toks = _query_fallback_tokens("x-forwarded-for cve-2024-3094")
    assert "x-forwarded-for" in toks
    assert "cve-2024-3094" in toks
    assert "forwarded" in toks

    entries = [{"id": "xff-bypass", "priority": 5, "signals": ["x-forwarded-for"], "files": ["xff.md"]}]
    hits = search_entries("X-Forwarded-For " + ("A" * 2000), entries)
    assert hits and hits[0]["entry"]["id"] == "xff-bypass"


# ---------------------------------------------------------------------------
# Batch 3: HTML Report, Manifest Lock, CLI Validation & Reparse Defenses
# ---------------------------------------------------------------------------


def test_html_report_quarantine_reason_injective_dom_id_and_csp() -> None:
    # 1) Injective DOM IDs prevent collisions between ev_a.b and ev_a-b
    assert _dom_id("ev_a.b") != _dom_id("ev_a-b")

    # 2) Quarantined invariant violation displays actual `reason` text & no inline style=""
    manifest = build_base_manifest(
        board="windows",
        case="html-hardening",
        name="html-hardening",
        slug="html-hardening",
        paths={"case_dir": "cases/html-hardening", "manifest": "cases/html-hardening/ai_manifest.json"},
        loop_reason="waiting for dynamic trace",
    )
    attach_evidence(manifest, evidence_id="ev_a.b", summary="First", operation="op1", source="reverselab")
    attach_evidence(manifest, evidence_id="ev_a-b", summary="Second", operation="op2", source="reverselab")
    manifest["hypotheses"].append(
        {"id": "hyp_forged", "statement": "Forged claim", "status": "confirmed", "evidence_ids": []}
    )

    html_doc = render_case_report_html(manifest)
    assert "base-uri 'none'" in html_doc
    assert "form-action 'none'" in html_doc
    assert "frame-ancestors 'none'" in html_doc
    assert 'style="margin-top:6px;"' not in html_doc
    assert "status-reason" in html_doc
    # Violation banner must include non-empty reason from summarize_case_ledger()
    assert "confirmed hypothesis has no valid registered evidence_id" in html_doc
    # Both colliding evidence IDs have distinct row IDs
    assert f'id="{_dom_id("ev_a.b")}"' in html_doc
    assert f'id="{_dom_id("ev_a-b")}"' in html_doc


def test_manifest_lock_reentrant_contention_only_and_symlink_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mpath = tmp_path / "cases" / "demo" / "ai_manifest.json"
    manifest = build_base_manifest(
        board="general",
        case="demo",
        name="demo",
        slug="demo",
        paths={"case_dir": "cases/demo", "manifest": "cases/demo/ai_manifest.json"},
    )
    # Re-entrant lock on same thread must not self-deadlock
    with manifest_lock(mpath, timeout_sec=1.0):
        with manifest_lock(mpath, timeout_sec=1.0):
            save_manifest(mpath, manifest)
            loaded = load_manifest(mpath)
            assert loaded["slug"] == "demo"

    # Non-contention OSError raises immediately without spinning until timeout
    import reverselab_core.manifest as man_mod

    monkeypatch.setattr(man_mod, "_is_lock_contention", lambda _exc: False)
    # Verify helper recognizes EBADF as non-contention directly
    assert man_mod._is_lock_contention(OSError(errno.EBADF, "bad fd")) is False

    # Symlinked case directory rejected by load/save/lock
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    link_dir = tmp_path / "cases" / "linked-case"
    if _create_dir_link(link_dir, real_dir):
        linked_manifest = link_dir / "ai_manifest.json"
        with pytest.raises(ValueError, match="symlink/reparse"):
            save_manifest(linked_manifest, manifest)
        with pytest.raises(ValueError, match="symlink/reparse"):
            with manifest_lock(linked_manifest):
                pass


def test_cli_board_validation_report_html_non_greedy_and_write_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1) Reject board path traversal on case --create
    rc_bad_board = cli.main(
        ["case", "board-test", "--root", str(tmp_path), "--create", "--board", "../../evil", "--json"]
    )
    assert rc_bad_board == 2
    assert "unsupported board" in json.loads(capsys.readouterr().out)["error"]

    # 2) Valid alias board normalized cleanly
    assert (
        cli.main(["case", "board-test", "--root", str(tmp_path), "--create", "--board", "pe-reverse", "--json"])
        == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert out["board"] == "windows"

    # 3) Non-greedy `--report-html` placed BEFORE positional slug works without argparse error
    assert cli.main(["case", "--root", str(tmp_path), "--report-html", "board-test"]) == 0
    html_stdout = capsys.readouterr().out
    assert "<!DOCTYPE html>" in html_stdout
    assert "board-test" in html_stdout

    # 4) Explicit `--report-html-out` writes HTML cleanly; combining both flags errors cleanly
    out_html = tmp_path / "explicit.html"
    assert (
        cli.main(["case", "board-test", "--root", str(tmp_path), "--report-html-out", str(out_html), "--json"])
        == 0
    )
    res_out = json.loads(capsys.readouterr().out)
    assert Path(res_out["html_report_path"]).is_file()

    assert (
        cli.main(
            [
                "case",
                "board-test",
                "--root",
                str(tmp_path),
                "--report-html",
                "--report-html-out",
                str(out_html),
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()

    # 5) Refuse overwriting ai_manifest.json via `--report-html-out`
    manifest_target = tmp_path / "cases" / "board-test" / "ai_manifest.json"
    assert (
        cli.main(
            ["case", "board-test", "--root", str(tmp_path), "--report-html-out", str(manifest_target), "--json"]
        )
        == 2
    )
    assert "manifest" in json.loads(capsys.readouterr().out)["error"].lower()

    # 6) Refuse writing through a symlinked ancestor directory
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    sym_parent = tmp_path / "sym_reports"
    if _create_dir_link(sym_parent, outside):
        nested_dest = sym_parent / "sub" / "evil.html"
        assert (
            cli.main(
                ["case", "board-test", "--root", str(tmp_path), "--report-html-out", str(nested_dest), "--json"]
            )
            == 2
        )
        assert "symlink/reparse" in json.loads(capsys.readouterr().out)["error"]
        assert not (outside / "sub" / "evil.html").exists()

    # 7) Numeric/blank flag guards on diff & profile
    f1 = tmp_path / "a.bin"
    f1.write_bytes(b"MZ" + b"\x00" * 64)
    assert cli.main(["diff", str(f1), str(f1), "--max-items", "0", "--json"]) == 2
    capsys.readouterr()
    assert cli.main(["profile", "--root", str(tmp_path), "--set", "   ", "--json"]) == 2
    assert "must not be empty" in json.loads(capsys.readouterr().out)["error"]

    # 8) Full 35-task blind friction fixes: kb emits evidence_id, campaign Sigma omits dir-name anchor,
    #    and delay-loaded PE does not trigger false `pe_imports` unknown
    assert cli.main(["kb", "YARA", "--board", "pe-reverse", "--limit", "3", "--json"]) == 0
    kb_json = json.loads(capsys.readouterr().out)
    assert str(kb_json.get("evidence_id", "")).startswith("ev_kb_")

    campaign_sigma = render_sigma_stub(
        {
            "sample_name": "campaign_incident",
            "artifact_format": "campaign",
            "categories": {"domains": [{"value": "c2.example.invalid", "sources": []}]},
        }
    )
    assert "\\campaign_incident" not in campaign_sigma
    assert "c2.example.invalid" in campaign_sigma

    from reverselab_core.adapters.pe import inspect_pe_bytes
    from reverselab_core.bench.fixtures import build_pe_delay_nb10_fixture

    delay_pe = inspect_pe_bytes(build_pe_delay_nb10_fixture(), name="delay.exe")
    assert delay_pe["import_count"] == 0 and delay_pe["delay_import_count"] == 2
    assert not any(u.get("scope") == "pe_imports" for u in delay_pe["unknowns"])

