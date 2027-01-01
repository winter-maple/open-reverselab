"""Tests for v3.11 PE .rsrc/Authenticode DER, Minidump (MDMP) adapter & universal carver."""

from __future__ import annotations

import gzip
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

from reverselab_core import cli
from reverselab_core.adapters.minidump import inspect_minidump, inspect_minidump_bytes
from reverselab_core.adapters.pe import inspect_pe, inspect_pe_bytes, parse_authenticode, parse_pe_resources
from reverselab_core.batch_scan import scan_directory
from reverselab_core.bench.fixtures import (
    _build_minimal_dex,
    build_elf64_fixture,
    build_macho_arm64_fixture,
    build_minidump_carve_fixture,
    build_pe_delay_nb10_fixture,
    build_pe_rsrc_authenticode_fixture,
)
from reverselab_core.carve import carve_payloads_bytes
from reverselab_core.ioc import extract_iocs_from_artifact, render_yara_stub
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop

ROOT = Path(__file__).resolve().parents[2]


def test_pe_resources_and_authenticode_masquerade_and_padding_bloat(tmp_path: Path) -> None:
    pe_bytes = build_pe_rsrc_authenticode_fixture()

    # Masquerading filename differs from RT_VERSION OriginalFilename ("bench_mimic_tool.exe")
    masq_path = tmp_path / "bench_svchost_lookalike.exe"
    masq_path.write_bytes(pe_bytes)
    res = inspect_pe(masq_path)

    rsrc = res["resources"]
    assert rsrc["present"] is True
    assert rsrc["entry_count"] == 3
    assert rsrc["version_info"]["OriginalFilename"] == "bench_mimic_tool.exe"
    assert rsrc["version_info"]["CompanyName"] == "BenchLab QA"
    assert rsrc["version_info"]["file_version_fixed"] == "3.1.4.159"
    assert rsrc["masquerade_suspected"] is True
    assert "bench_mimic_tool.exe" in rsrc["masquerade_detail"]

    mft = rsrc["manifest"]
    assert mft["present"] is True
    assert mft["execution_level"] == "requireAdministrator"
    assert mft["ui_access"] is False
    assert mft["auto_elevate"] is True
    assert mft["assembly_name"] == "BenchLab.MasqueradeProbe"

    assert len(rsrc["suspicious_resources"]) == 1
    assert rsrc["suspicious_resources"][0]["type"] == "RT_RCDATA"

    auth = res["authenticode"]
    assert auth["present"] is True
    assert auth["is_pkcs7"] is True
    assert auth["certificate_count"] == 1
    assert auth["signer_cn"] == "Bench Test Publisher"
    assert auth["signer_org"] == "BenchLab Security"
    assert "SHA-256" in auth["digest_algorithms"]
    assert auth["trailing_padding_bytes"] >= 64
    assert any(a.startswith("cert_table_padding_bloat:") for a in auth["anomalies"])

    scopes = {u["scope"] for u in res["unknowns"]}
    assert {"pe_authenticode", "pe_resources"} <= scopes

    # Matching filename must NOT trigger masquerade_suspected
    exact_res = inspect_pe_bytes(pe_bytes, name="bench_mimic_tool.exe")
    assert exact_res["resources"]["masquerade_suspected"] is False

    # Re-loop routes pe-resources-authenticode KB article
    loop = run_autonomous_re_loop(masq_path, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert any(h["id"] == "pe-resources-authenticode" for h in loop["kb_hits"])

    # Blind QA regression: XML manifest version="3.1.4.0" & schemas.microsoft.com must NOT leak into IOCs
    pe_ioc = extract_iocs_from_artifact(masq_path, include_entry_points=False)
    cats = pe_ioc["categories"]
    assert "3.1.4.0" not in [x["value"] for x in cats.get("ipv4s", [])]
    assert "schemas.microsoft.com" not in [x["value"] for x in cats.get("domains", [])]
    assert not any("schemas.microsoft.com" in x["value"] for x in cats.get("urls", []))


def test_pe_authenticode_and_resources_adversarial_edge_cases() -> None:
    # Non-PKCS#7 cert type & malformed DER
    bad_type = struct.pack("<IHH", 16, 0x0200, 0x0001) + (b"\x00" * 8)
    r1 = parse_authenticode(b"\x00" * 16 + bad_type, 16, len(bad_type))
    assert r1["present"] is True
    assert "non_pkcs7_cert_type:X509" in r1["anomalies"]

    bad_der = struct.pack("<IHH", 24, 0x0200, 0x0002) + (b"\xff" * 16)
    r2 = parse_authenticode(b"\x00" * 16 + bad_der, 16, len(bad_der))
    assert "malformed_der" in r2["anomalies"]

    trunc = parse_authenticode(b"\x00" * 20, 16, 4096)
    assert "truncated_security_dir" in trunc["anomalies"]

    # Cyclic resource directory must terminate safely without recursion error
    cyclic_rsrc = bytearray(64)
    struct.pack_into("<IIHHHH", cyclic_rsrc, 0, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", cyclic_rsrc, 16, 10, 0x80000000 | 0)  # points back to root!
    sec = [{"name": ".rsrc", "virtual_address": 0x1000, "virtual_size": 64, "raw_offset": 0, "raw_size": 64}]
    res = parse_pe_resources(bytes(cyclic_rsrc), 0x1000, 64, sec, 0)
    assert res["present"] is False and res["entry_count"] == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows system PE integration check")
def test_pe_resources_and_authenticode_on_real_python_exe() -> None:
    base_exe = Path(sys.base_prefix) / "python.exe"
    exe = base_exe if base_exe.is_file() else Path(sys.executable)
    if not exe.is_file():
        pytest.skip("python executable not found")
    res = inspect_pe(exe)
    assert res["is_pe"] is True
    assert res["resources"]["present"] is True
    assert res["resources"]["version_info"].get("OriginalFilename")


def test_minidump_adapter_rwx_unbacked_and_carve_integration(tmp_path: Path) -> None:
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert len(builtins) >= 15
    assert "minidump" in builtins

    dmp = tmp_path / "incident_capture.dmp"
    dmp.write_bytes(build_minidump_carve_fixture())
    assert detect_adapter_for_file(dmp, builtins) == builtins["minidump"]

    # Also auto-detect without extension via MDMP magic
    no_ext = tmp_path / "capture_no_ext"
    no_ext.write_bytes(build_minidump_carve_fixture())
    assert detect_adapter_for_file(no_ext, builtins) == builtins["minidump"]

    md = inspect_minidump(dmp)
    assert md["is_minidump"] is True
    assert md["system_info"]["arch"] == "x86_64"
    assert md["system_info"]["os_version"] == "10.0.22621"
    assert md["misc_info"]["pid"] == 4242
    assert md["exception"]["code_name"] == "STATUS_ACCESS_VIOLATION"
    assert md["module_count"] == 2
    assert [m["name"] for m in md["suspicious_modules"]] == ["bench_stage_loader.dll"]
    assert len(md["rwx_regions"]) == 1
    assert len(md["unbacked_exec_regions"]) == 1
    assert md["risk_level"] == "high"
    assert any("dump-c2.example.invalid" in s for s in md["high_signal_strings"])

    carved_kinds = {c["kind"] for c in md["carved_payloads"]}
    carved_encs = {c["encoding"] for c in md["carved_payloads"]}
    assert {"pe", "elf"} <= carved_kinds
    assert {"xor_single_byte", "zlib"} <= carved_encs
    assert all(c["is_unbacked_injection"] is True for c in md["carved_payloads"])

    # Direct IOC + MDMP YARA magic + autonomous RE loop
    ioc = extract_iocs_from_artifact(dmp, include_entry_points=False)
    assert ioc["artifact_format"] == "minidump"
    assert any("dump-c2.example.invalid" in u["value"] for u in ioc["categories"].get("urls", []))
    yara = render_yara_stub(ioc)
    assert "uint32(0) == 0x504D444D" in yara

    loop = run_autonomous_re_loop(dmp, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert any(h["id"] == "minidump-carving" for h in loop["kb_hits"])

    # Campaign directory scan integrates minidump + PE cleanly
    inc_dir = tmp_path / "inc"
    inc_dir.mkdir()
    (inc_dir / "crash.dmp").write_bytes(build_minidump_carve_fixture())
    (inc_dir / "probe.exe").write_bytes(build_pe_rsrc_authenticode_fixture())
    scan = scan_directory(inc_dir, include_entry_points=False)
    assert scan["counts"]["artifacts_analyzed"] == 2
    assert set(scan["counts"]["by_adapter"]) == {"minidump", "pe"}


def test_universal_carver_raw_xor_zlib_gzip_macho_zip_and_cli(tmp_path: Path, capsys) -> None:
    pe_raw = build_pe_delay_nb10_fixture()
    elf_raw = build_elf64_fixture()
    dex_raw = _build_minimal_dex()
    macho_raw = build_macho_arm64_fixture()

    # Build a small valid ZIP payload
    zpath = tmp_path / "inner.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("config.txt", "https://zip-carve.example.invalid/c2")
    zip_raw = zpath.read_bytes()

    xor_pe = bytes(b ^ 0xA3 for b in pe_raw)
    xor_dex = bytes(b ^ 0x37 for b in dex_raw)
    gz_elf = gzip.compress(elf_raw)
    zl_pe = zlib.compress(pe_raw)

    composite = (
        (b"\x00" * 64)
        + macho_raw
        + (b"\xCC" * 32)
        + zip_raw
        + (b"\x00" * 32)
        + xor_pe
        + (b"\x00" * 32)
        + xor_dex
        + (b"\x00" * 32)
        + gz_elf
        + (b"\x00" * 32)
        + zl_pe
    )
    dump_file = tmp_path / "composite_dump.bin"
    dump_file.write_bytes(composite)

    out_dir = tmp_path / "carved_out"
    rc = cli.main(
        [
            "carve",
            str(dump_file),
            "--xor",
            "--zlib",
            "--min-size",
            "100",
            "--out-dir",
            str(out_dir),
            "--inspect",
            "--case",
            "carve-case",
            "--root",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["evidence_id"].startswith("ev_carve_")
    assert payload["case_attachment"]["case"] == "carve-case"
    kinds = {c["kind"] for c in payload["candidates"]}
    encs = {c["encoding"] for c in payload["candidates"]}
    xkeys = {c["xor_key"] for c in payload["candidates"] if c["xor_key"]}
    assert {"macho", "zip", "pe", "dex", "elf"} <= kinds
    assert {"raw", "xor_single_byte", "gzip", "zlib"} <= encs
    assert {"0xa3", "0x37"} <= xkeys
    assert all(Path(c["carved_path"]).is_file() for c in payload["candidates"])

    # --skip-self skips outer PE at offset 0 while carving embedded overlay PE
    nested_pe = pe_raw + (b"\x00" * 64) + pe_raw
    skipped = carve_payloads_bytes(nested_pe, skip_offset_zero=True)
    assert skipped["candidate_count"] == 1
    assert skipped["candidates"][0]["offset"] == len(pe_raw) + 64

    # Human-readable CLI inspect for PE resources + Minidump (blind QA regressions)
    pe_masq = tmp_path / "cli_svchost.exe"
    pe_masq.write_bytes(build_pe_rsrc_authenticode_fixture())
    rc_pe = cli.main(["inspect", str(pe_masq)])
    assert rc_pe == 0
    pe_hr = capsys.readouterr().out
    assert "auto_elevate=True" in pe_hr and "RT_RCDATA/101" in pe_hr

    dmp = tmp_path / "cli_crash.dmp"
    dmp.write_bytes(build_minidump_carve_fixture())
    rc2 = cli.main(["inspect", str(dmp)])
    assert rc2 == 0
    hr_out = capsys.readouterr().out
    assert "STATUS_ACCESS_VIOLATION" in hr_out and "pid=4242" in hr_out
    assert "bench_stage_loader.dll" in hr_out and "xor_single_byte:0x5a" in hr_out

    # Malformed MDMP returns clean dict
    bad_md = inspect_minidump_bytes(b"MDMP" + b"\x00" * 28, name="bad.dmp")
    assert bad_md["is_minidump"] is True and bad_md["module_count"] == 0

    # Pure random/noise buffer yields 0 XOR/zlib false positives
    noise = b"".join(struct.pack("<I", (i * 2654435761) & 0xFFFFFFFF) for i in range(1024))
    clean = carve_payloads_bytes(noise, decode_xor=True, decompress_zlib=True)
    assert clean["candidate_count"] == 0


def test_mcp_carve_payloads_from_dump_xor_zlib_and_minidump(tmp_path: Path, monkeypatch) -> None:
    from reverselab_mcp.tools.unpack_intake import _carve, _common

    samples_dir = tmp_path / "samples"
    exports_dir = tmp_path / "exports" / "unpack"
    unpacked_dir = samples_dir / "unpacked"
    samples_dir.mkdir(parents=True)
    exports_dir.mkdir(parents=True)

    dmp_path = samples_dir / "mcp_crash.dmp"
    dmp_path.write_bytes(build_minidump_carve_fixture())

    monkeypatch.setattr(_carve, "_read_source", lambda p: (Path(p), Path(p).read_bytes()))
    monkeypatch.setattr(_carve, "_unpack_exports_dir", lambda: exports_dir)
    monkeypatch.setattr(_carve, "_unpacked_samples_dir", lambda: unpacked_dir)
    monkeypatch.setattr(_common, "_unpack_exports_dir", lambda: exports_dir)
    monkeypatch.setattr(_common, "_unpacked_samples_dir", lambda: unpacked_dir)

    res = _carve.carve_payloads_from_dump(
        str(dmp_path),
        output_subdir="mcp-mdmp",
        import_to_samples=True,
        run_triage=False,
        decode_xor=True,
        decompress_zlib=True,
    )
    assert res["evidence_id"].startswith("ev_carve_")
    assert Path(res["manifest_path"]).is_file()
    assert res["candidate_count"] >= 2
    assert res["minidump"]["misc_info"]["pid"] == 4242
    assert len(res["minidump"]["rwx_regions"]) == 1
    assert {"pe", "elf"} <= {c["kind"] for c in res["candidates"]}
    assert {"xor_single_byte", "zlib"} <= {c["encoding"] for c in res["candidates"]}
    assert any(c["xor_key"] == "0x5a" for c in res["candidates"])
