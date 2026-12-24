"""Tests for IDA-first static analysis backend, .NET/PCAP/WASM adapters, verify_engines, and evasion detector."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from pathlib import Path

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp import config, error_projection, paths, registry, static_config  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    dotnet,
    ghidra_headless,
    ghidra_summary,
    ida_headless,
    pcap,
    static_analysis,
    wasm,
)


def _build_pe(*, managed: bool = False, runtime_version: bytes = b"v4.0.30319\x00") -> bytes:
    """Build a minimal valid 64-bit PE, optionally with a CLI header + BSJB metadata root."""
    e_lfanew = 0x80
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes
    if managed:
        # COM descriptor directory (index 14) -> RVA 0x1000 (file offset 0x200), size 0x48
        struct.pack_into("<II", buf, opt + 112 + 14 * 8, 0x1000, 0x48)
    sec = opt + 0xF0
    buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x400, 0x1000, 0x400, 0x200)
    if managed:
        # CLI header at file offset 0x200 (RVA 0x1000)
        struct.pack_into("<I", buf, 0x200, 0x48)  # cb
        struct.pack_into("<II", buf, 0x208, 0x1100, 0x80)  # MetaData RVA/size
        struct.pack_into("<I", buf, 0x214, 0x06000001)  # EntryPointToken
        # BSJB metadata root at file offset 0x300 (RVA 0x1100)
        buf[0x300:0x304] = b"BSJB"
        struct.pack_into("<I", buf, 0x30C, len(runtime_version))
        buf[0x310 : 0x310 + len(runtime_version)] = runtime_version
    return bytes(buf)


@pytest.fixture
def isolated_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    samples = tmp_path / "samples"
    ghidra_exp = tmp_path / "exports" / "windows" / "ghidra"
    ghidra_proj = tmp_path / "projects" / "windows" / "ghidra"
    ida_exp = tmp_path / "exports" / "windows" / "ida"
    ida_proj = tmp_path / "projects" / "windows" / "ida-headless"
    for d in (samples, ghidra_exp, ghidra_proj, ida_exp, ida_proj):
        d.mkdir(parents=True, exist_ok=True)
    allowed = (tmp_path.resolve(),)
    monkeypatch.setattr(config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(config, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "GHIDRA_EXPORTS_DIR", ghidra_exp)
    monkeypatch.setattr(static_config, "IDA_EXPORTS_DIR", ida_exp)
    monkeypatch.setattr(static_config, "IDA_PROJECTS_DIR", ida_proj)
    monkeypatch.setattr(ida_headless, "IDA_EXPORTS_DIR", ida_exp)
    monkeypatch.setattr(ida_headless, "IDA_PROJECTS_DIR", ida_proj)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_EXPORTS_DIR", ghidra_exp)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_PROJECTS_DIR", ghidra_proj)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_exp)
    return {
        "root": tmp_path,
        "samples": samples,
        "ghidra_exp": ghidra_exp,
        "ida_exp": ida_exp,
        "ida_proj": ida_proj,
    }


def test_static_backend_status_and_ida_first_fallback(
    isolated_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_roots["samples"] / "target.exe"
    sample.write_bytes(_build_pe(managed=False))
    sha = hashlib.sha256(sample.read_bytes()).hexdigest().lower()

    # 1. Both missing -> structured missing_engine envelope
    monkeypatch.setattr(static_analysis, "find_ida_executable", lambda: None)
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: None)
    monkeypatch.setattr(static_analysis, "GHIDRA_HEADLESS_BAT", isolated_roots["root"] / "missing_ghidra.bat")
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", isolated_roots["root"] / "missing_ghidra.bat")
    status = static_analysis.static_backend_status()
    assert status["ida"]["available"] is False
    assert status["ghidra"]["available"] is False

    both_fail = static_analysis.static_headless_analyze(str(sample))
    assert both_fail["ok"] is False
    assert both_fail["error"]["kind"] == "missing_engine"
    assert len(both_fail["attempts"]) == 2

    # 2. IDA missing, Ghidra available -> automatic fallback succeeds and validates run_id + target_sha256
    fake_ghidra = isolated_roots["root"] / "analyzeHeadless.bat"
    fake_ghidra.write_text("@echo off\n", encoding="utf-8")
    fake_script_dir = isolated_roots["root"] / "gscripts"
    fake_script_dir.mkdir()
    (fake_script_dir / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_ghidra)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_script_dir)

    def fake_ghidra_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        out_path = Path(args[idx + 1])
        run_id = args[idx + 5]
        target_sha = args[idx + 6]
        out_path.write_text(
            json.dumps(
                {
                    "export_schema": "reverselab-ghidra-summary-v2",
                    "run_id": run_id,
                    "target_sha256": target_sha,
                    "analysis_complete": True,
                    "program": {"name": sample.name, "sha256": target_sha},
                    "functions": [],
                    "imports": [],
                    "strings": [],
                }
            ),
            encoding="utf-8",
        )
        return 0, "ok", ""

    monkeypatch.setattr(ghidra_headless, "run", fake_ghidra_run)
    fb = static_analysis.static_headless_analyze(str(sample), backend="auto")
    assert fb["status"] == "ok"
    assert fb["backend"] == "ghidra"
    assert fb["fallback_used"] is True
    assert fb["target_sha256"] == sha

    # 3. IDA available -> IDA-first succeeds & ghidra_summary_overview reads IDA summary seamlessly
    fake_ida = isolated_roots["root"] / "idat64.exe"
    fake_ida.write_bytes(b"MZ")
    fake_ida_script = isolated_roots["root"] / "export_summary.py"
    fake_ida_script.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: fake_ida)
    monkeypatch.setattr(ida_headless, "IDA_SCRIPT", fake_ida_script)

    def fake_ida_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        script_arg = next(a for a in args if a.startswith("-S"))
        opt_path = Path(script_arg.split('"')[3])
        opts = json.loads(opt_path.read_text(encoding="utf-8"))
        summary = {
            "export_schema": "reverselab-ida-summary-v1",
            "backend": "ida",
            "run_id": opts["run_id"],
            "summary_sha256": opts["sha256"],
            "target_sha256": opts["sha256"],
            "analysis_complete": True,
            "program": {"name": sample.name, "sha256": opts["sha256"]},
            "functions": [{"name": "main", "entry": "0x140001000"}],
            "imports": [],
            "strings": [],
        }
        Path(opts["output"]).write_text(json.dumps(summary), encoding="utf-8")
        return 0, "ida ok", ""

    monkeypatch.setattr(ida_headless, "run", fake_ida_run)
    ida_res = static_analysis.static_headless_analyze(str(sample), backend="auto")
    assert ida_res["status"] == "ok"
    assert ida_res["backend"] == "ida"
    assert ida_res["fallback_used"] is False
    assert Path(ida_res["summary_path"]).is_file()

    overview = ghidra_summary.ghidra_summary_overview(ida_res["summary_path"])
    assert overview["program"]["name"] == sample.name


def test_dotnet_metadata_and_ilspy_fallbacks(
    isolated_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    managed_pe = isolated_roots["samples"] / "managed.exe"
    managed_pe.write_bytes(_build_pe(managed=True))
    native_pe = isolated_roots["samples"] / "native.exe"
    native_pe.write_bytes(_build_pe(managed=False))

    res_managed = dotnet.dotnet_metadata(str(managed_pe))
    assert res_managed["ok"] is True
    assert res_managed["findings"]["is_managed"] is True
    assert res_managed["findings"]["metadata_root"]["runtime_version"] == "v4.0.30319"

    res_native = dotnet.dotnet_metadata(str(native_pe))
    assert res_native["ok"] is True
    assert res_native["findings"]["is_managed"] is False

    monkeypatch.setattr(dotnet, "_ilspycmd", lambda: None)
    missing = dotnet.dotnet_list_types(str(managed_pe))
    assert missing["ok"] is False and missing["error"]["kind"] == "missing_engine"

    monkeypatch.setattr(dotnet, "_ilspycmd", lambda: "ilspycmd")
    monkeypatch.setattr(dotnet, "run", lambda args, timeout=300: (0, "Demo.App\nDemo.Crypto\n", ""))
    listed = dotnet.dotnet_list_types(str(managed_pe), kind="classes")
    assert listed["ok"] is True and "Demo.Crypto" in listed["findings"]["output"]

    bad_kind = dotnet.dotnet_list_types(str(managed_pe), kind="invalid")
    assert bad_kind["ok"] is False and bad_kind["error"]["kind"] == "invalid_argument"

    decompiled = dotnet.dotnet_decompile_type(str(managed_pe), "Demo.Crypto")
    assert decompiled["ok"] is True


def test_pcap_and_wasm_adapters_and_partial_evidence(
    isolated_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cap = isolated_roots["samples"] / "demo.pcap"
    cap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 64)
    mod = isolated_roots["samples"] / "demo.wasm"
    mod.write_bytes(b"\x00asm\x01\x00\x00\x00")

    monkeypatch.setattr(pcap, "_tshark", lambda: None)
    monkeypatch.setattr(pcap, "_capinfos", lambda: None)
    pcap_fb = pcap.pcap_summary(str(cap))
    assert pcap_fb["ok"] is True and pcap_fb["findings"]["fallback_used"] is True
    http_fb = pcap.pcap_extract_http(str(cap))
    assert http_fb["ok"] is True and http_fb["findings"]["fallback_used"] is True

    # Partial evidence preserved when capinfos times out
    monkeypatch.setattr(pcap, "_tshark", lambda: "tshark")
    monkeypatch.setattr(pcap, "_capinfos", lambda: "capinfos")

    def fake_pcap_run(args: list[str], timeout: int = 180) -> tuple[int, str, str]:
        if args[0] == "capinfos":
            raise subprocess.TimeoutExpired(args, timeout)
        return 0, "eth:ip:tcp:http frames:3\n", ""

    monkeypatch.setattr(pcap, "run", fake_pcap_run)
    partial = pcap.pcap_summary(str(cap), display_filter="http")
    assert partial["ok"] is False
    assert partial["error"]["kind"] == "partial"
    assert "eth:ip:tcp:http" in partial["findings"]["protocol_hierarchy"]

    seen_http_cmd: list[list[str]] = []

    def fake_http_component(args: list[str], timeout: int = 180) -> tuple[str, dict[str, str]]:
        seen_http_cmd.append(list(args))
        return "1\t10.0.0.1\t10.0.0.2\t0\texample.com\tGET\t/flag\tcurl\n", {}

    monkeypatch.setattr(pcap, "run_component", fake_http_component)
    http_res = pcap.pcap_extract_http(str(cap), kind="request", max_rows=10)
    assert http_res["ok"] is True
    assert http_res["findings"]["request"]["rows"][0]["http.request.uri"] == "/flag"
    assert seen_http_cmd and "-a" not in seen_http_cmd[0]

    # WASM zero-dep fallback vs ok
    monkeypatch.setattr(wasm, "_find", lambda _env, _names: None)
    wasm_fb = wasm.wasm_info(str(mod))
    assert wasm_fb["ok"] is True and wasm_fb["findings"]["fallback_used"] is True
    assert wasm_fb["findings"]["wasm_inspect"]["is_wasm"] is True

    monkeypatch.setattr(wasm, "_find", lambda env, _names: "wasm-objdump" if env == "WASM_OBJDUMP" else "wasm2wat")
    monkeypatch.setattr(wasm, "run_component", lambda args, timeout=120: ("(module)", {}))
    wasm_res = wasm.wasm_info(str(mod), wat_bytes=64)
    assert wasm_res["ok"] is True
    assert wasm_res["findings"]["wat"]["preview"] == "(module)"


def test_verify_engines_and_evasion_detector() -> None:
    verify = load_script_module("scripts/misc/verify_engines.py", "verify_engines_test")
    report = verify.collect_report()
    assert report["total_count"] == 7
    assert {"ida", "ghidra", "ilspycmd", "tshark", "capinfos", "wasm_objdump", "wasm2wat"} == set(report["engines"])

    evasion = load_script_module("scripts/windows/detect_evasion_indicators.py", "detect_evasion_test")
    blob = (
        b"IsDebuggerPresent\x00VirtualAlloc\x00VirtualProtect\x00"
        + b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\x0f\x05"
    )
    res = evasion.scan_bytes(blob)
    assert any(i.startswith("anti_analysis_or_alloc_apis:") for i in res["indicators"])
    assert any(i.startswith("x64_direct_syscall_stubs:") for i in res["indicators"])


def test_envelope_v1_errors_project_cleanly_through_safe_call(
    isolated_roots: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end C4 regression: reverselab.envelope.v1 failures keep canonical categories,
    propagate non-empty remedy into error_detail.remediation, and preserve out_of_bounds."""
    # Shrink ALLOWED_ROOTS to samples/ only so a sibling file under tmp_path is truly out of bounds.
    allowed = (isolated_roots["samples"].resolve(),)
    monkeypatch.setattr(config, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", allowed)

    sample_pe = isolated_roots["samples"] / "managed.exe"
    sample_pe.write_bytes(_build_pe(managed=True))
    non_pe = isolated_roots["samples"] / "plain.txt"
    non_pe.write_text("not a PE", encoding="utf-8")
    sample_pcap = isolated_roots["samples"] / "demo.pcap"
    sample_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    sample_wasm = isolated_roots["samples"] / "demo.wasm"
    sample_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
    outside = tmp_path / "outside_secret.bin"
    outside.write_bytes(b"SECRET")

    # 1. missing_engine -> missing_dependency + remedy overwrites generic remediation
    monkeypatch.setattr(dotnet, "_ilspycmd", lambda: None)
    res_dotnet = registry._safe_call(dotnet.dotnet_list_types, str(sample_pe))
    assert res_dotnet["error"]["kind"] == "missing_engine"
    assert res_dotnet["error_detail"]["category"] == "missing_dependency"
    assert res_dotnet["error_detail"]["remediation"] == res_dotnet["error"]["remedy"]

    monkeypatch.setenv("TSHARK_COMMAND", str(isolated_roots["root"] / "missing_tshark.exe"))
    monkeypatch.setattr(pcap, "_tshark", lambda: None)
    res_pcap = registry._safe_call(pcap.pcap_summary, str(sample_pcap))
    assert res_pcap["error"]["kind"] == "missing_engine"
    assert res_pcap["error_detail"]["category"] == "missing_dependency"
    assert "Wireshark" in res_pcap["error_detail"]["remediation"]
    monkeypatch.delenv("TSHARK_COMMAND", raising=False)

    monkeypatch.setenv("WASM_OBJDUMP", str(isolated_roots["root"] / "missing_wasm_objdump.exe"))
    monkeypatch.setattr(wasm, "_find", lambda _env, _names: None)
    res_wasm = registry._safe_call(wasm.wasm_info, str(sample_wasm))
    assert res_wasm["error"]["kind"] == "missing_engine"
    assert res_wasm["error_detail"]["category"] == "missing_dependency"
    assert "WABT" in res_wasm["error_detail"]["remediation"]
    monkeypatch.delenv("WASM_OBJDUMP", raising=False)

    # 2. static_headless_analyze both backends missing -> missing_dependency + remedy
    monkeypatch.setattr(static_analysis, "find_ida_executable", lambda: None)
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: None)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", isolated_roots["root"] / "missing_ghidra.bat")
    res_static = registry._safe_call(static_analysis.static_headless_analyze, str(sample_pe))
    assert res_static["error"]["kind"] == "missing_engine"
    assert res_static["error_detail"]["category"] == "missing_dependency"
    assert "IDA Pro or Ghidra" in res_static["error_detail"]["remediation"]

    # 3. invalid_argument (non-PE) -> invalid_input (never internal_error)
    res_non_pe = registry._safe_call(dotnet.dotnet_metadata, str(non_pe))
    assert res_non_pe["error"]["kind"] == "invalid_argument"
    assert res_non_pe["error_detail"]["category"] == "invalid_input"
    assert res_non_pe["error_detail"]["category"] in error_projection.CATEGORIES

    # 4. out-of-bounds paths keep consistent out_of_bounds in BOTH error.kind and error_detail.category
    for fn, args in (
        (dotnet.dotnet_metadata, (str(outside),)),
        (dotnet.dotnet_list_types, (str(outside),)),
        (dotnet.dotnet_decompile_type, (str(outside), "Demo.App")),
        (pcap.pcap_summary, (str(outside),)),
        (pcap.pcap_extract_http, (str(outside),)),
        (wasm.wasm_info, (str(outside),)),
    ):
        oob = registry._safe_call(fn, *args)
        assert oob["ok"] is False, fn.__name__
        assert oob["error"]["kind"] == "out_of_bounds", fn.__name__
        assert oob["error_detail"]["category"] == "out_of_bounds", fn.__name__

    # 5. timeout / partial -> execution_failure + remedy preserved
    monkeypatch.setattr(pcap, "_tshark", lambda: "tshark")

    def raise_timeout(cmd: list[str], timeout: int = 180) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(pcap, "run", raise_timeout)
    res_timeout = registry._safe_call(pcap.pcap_summary, str(sample_pcap))
    assert res_timeout["error"]["kind"] == "timeout"
    assert res_timeout["error_detail"]["category"] == "execution_failure"
    assert "smaller capture" in res_timeout["error_detail"]["remediation"]


def test_detect_evasion_indicators_colon_macs_valid_ipv4_and_missing_file(tmp_path: Path) -> None:
    evasion = load_script_module("scripts/windows/detect_evasion_indicators.py", "detect_evasion_b26")
    blob = (b"00:11:22:33:44:55 " * 8) + (b"999.999.999.999 " * 12) + b"203.0.113.10"
    res = evasion.scan_bytes(blob)
    assert res["camouflage_counts"]["mac"] == 8
    assert res["camouflage_counts"]["uuid"] == 0
    assert res["camouflage_counts"]["ipv4"] == 1
    assert evasion.main([str(tmp_path / "missing.bin")]) == 2


def test_verify_engines_probe_binary_resolves_bare_env_command(monkeypatch: pytest.MonkeyPatch) -> None:
    verify = load_script_module("scripts/misc/verify_engines.py", "verify_engines_b27")

    monkeypatch.setenv("TSHARK_COMMAND", "demo-tshark")
    monkeypatch.setattr(verify.shutil, "which", lambda name: "/usr/bin/demo-tshark" if name == "demo-tshark" else None)
    found = verify._probe_binary("TSHARK_COMMAND", ["tshark"])
    assert found["available"] is True and found["source"] == "env:TSHARK_COMMAND"

    monkeypatch.setenv("TSHARK_COMMAND", "missing/path/tshark")
    missing = verify._probe_binary("TSHARK_COMMAND", ["tshark"])
    assert missing["available"] is False and missing["source"] == "env:TSHARK_COMMAND"


def test_ghidra_java_min_status_and_actionable_error(
    isolated_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ghidra_root = isolated_roots["root"] / "ghidra_12.2_PUBLIC"
    support_dir = ghidra_root / "support"
    meta_dir = ghidra_root / "Ghidra"
    support_dir.mkdir(parents=True)
    meta_dir.mkdir(parents=True)
    fake_bat = support_dir / "analyzeHeadless.bat"
    fake_bat.write_text("@echo off\n", encoding="utf-8")
    (meta_dir / "application.properties").write_text(
        "application.version=12.2\napplication.java.min=25\n",
        encoding="utf-8",
    )
    fake_script_dir = isolated_roots["root"] / "gscripts"
    fake_script_dir.mkdir()
    (fake_script_dir / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")

    monkeypatch.setattr(static_analysis, "find_ida_executable", lambda: None)
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: None)
    monkeypatch.setattr(static_analysis, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_script_dir)

    status = static_analysis.static_backend_status()
    assert status["ghidra"]["available"] is True
    assert status["ghidra"]["java_min"] == "25"

    sample = isolated_roots["samples"] / "jdk_check.exe"
    sample.write_bytes(_build_pe(managed=False))

    def fake_launch_fail(_args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        return (
            1,
            "",
            "WARNING: JAVA_HOME environment specifies unsupported java version\n"
            "java.lang.NullPointerException\n"
            "\tat LaunchSupport.askJavaHome(LaunchSupport.java:301)",
        )

    monkeypatch.setattr(ghidra_headless, "run", fake_launch_fail)
    res = ghidra_headless.ghidra_headless_analyze(str(sample))
    assert res["status"] == "failed"
    assert res["java_min_required"] == "25"
    assert "JDK >= 25" in res["error"]

    envelope = static_analysis.static_headless_analyze(str(sample), backend="auto")
    assert envelope["ok"] is False
    assert "Ghidra-supported JDK" in envelope["error"]["remedy"]


def test_verify_engines_ghidra_jdk_compatibility_warning(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    verify = load_script_module("scripts/misc/verify_engines.py", "verify_engines_jdk_compat")

    assert verify._parse_java_major('java version "1.8.0_392"') == 8
    assert verify._parse_java_major('openjdk version "21.0.13.1" 2026-11-17 LTS') == 21
    assert verify._parse_java_major('java version "25"') == 25
    assert verify._parse_java_major("未安装") is None

    monkeypatch.setattr(
        verify,
        "static_backend_status",
        lambda: {
            "default_backend": "auto",
            "auto_order": ["ida", "ghidra"],
            "ida": {"available": False, "executable": ""},
            "ghidra": {
                "available": True,
                "executable": "/opt/ghidra/support/analyzeHeadless",
                "java_min": "25",
            },
        },
    )
    monkeypatch.setattr(verify, "_probe_binary", lambda *_a, **_kw: {"available": False, "path": "", "source": "missing"})

    monkeypatch.setattr(verify, "_detect_java_major", lambda: 21)
    rep_old = verify.collect_report()
    assert rep_old["engines"]["ghidra"]["host_java_major"] == 21
    assert rep_old["engines"]["ghidra"]["java_compatible"] is False
    assert verify.main([]) == 0
    out_old = capsys.readouterr().out
    assert "[WARN]" in out_old and "requires JDK >= 25" in out_old

    monkeypatch.setattr(verify, "_detect_java_major", lambda: 25)
    rep_ok = verify.collect_report()
    assert rep_ok["engines"]["ghidra"]["host_java_major"] == 25
    assert rep_ok["engines"]["ghidra"]["java_compatible"] is True
    assert verify.main([]) == 0
    out_ok = capsys.readouterr().out
    assert "[OK  ]" in out_ok and "JDK 25 >= 25" in out_ok


