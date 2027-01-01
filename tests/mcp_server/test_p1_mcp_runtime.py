"""Regression tests for P1 MCP runtime hardening (H5, H6, H7, H8, H9)."""

from __future__ import annotations

import base64
import gc
import hashlib
import json
import os
import subprocess
import sys
import time
import warnings
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

from conftest import patch_android_everywhere  # noqa: E402
from reverselab_mcp import config, paths, runner, static_config  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.profiles import is_tool_in_profile  # noqa: E402
from reverselab_mcp.registry import profile_summary  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    analysis_notes,
    android_mumu,
    debug_scripts,
    dotnet,
    ghidra_headless,
    ghidra_summary,
    ioc_extract,
    pcap,
    procmon_filters,
    sigma_stub,
    static_analysis,
    triage,
    wasm,
    workflow,
    yara_stub,
)
from reverselab_mcp.tools.android_mumu import _exec, _transfer  # noqa: E402


@pytest.fixture
def isolated_p1_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    dirs = {
        "root": tmp_path,
        "samples": tmp_path / "samples",
        "ghidra_exp": tmp_path / "exports" / "windows" / "ghidra",
        "ghidra_proj": tmp_path / "projects" / "windows" / "ghidra",
        "ida_exp": tmp_path / "exports" / "windows" / "ida",
        "ida_proj": tmp_path / "projects" / "windows" / "ida-headless",
        "triage": tmp_path / "exports" / "triage",
        "ioc": tmp_path / "exports" / "ioc",
        "yara": tmp_path / "exports" / "yara",
        "sigma": tmp_path / "exports" / "sigma",
        "procmon": tmp_path / "exports" / "procmon",
        "debug": tmp_path / "exports" / "debug",
        "notes": tmp_path / "notes",
        "reports": tmp_path / "reports",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    allowed = (tmp_path.resolve(),)
    monkeypatch.setattr(config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(config, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(paths, "GHIDRA_EXPORTS_DIR", dirs["ghidra_exp"])
    monkeypatch.setattr(static_config, "IDA_EXPORTS_DIR", dirs["ida_exp"])
    monkeypatch.setattr(static_config, "IDA_PROJECTS_DIR", dirs["ida_proj"])
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", dirs["ghidra_exp"])
    monkeypatch.setattr(ghidra_headless, "GHIDRA_EXPORTS_DIR", dirs["ghidra_exp"])
    monkeypatch.setattr(ghidra_headless, "GHIDRA_PROJECTS_DIR", dirs["ghidra_proj"])
    monkeypatch.setattr(triage, "EXPORTS_DIR", dirs["triage"])
    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(ioc_extract, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", dirs["yara"])
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", dirs["ioc"])
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", dirs["sigma"])
    monkeypatch.setattr(procmon_filters, "PROCMON_FILTERS_DIR", dirs["procmon"])
    monkeypatch.setattr(analysis_notes, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(debug_scripts, "DEBUG_SCRIPTS_DIR", dirs["debug"])
    monkeypatch.setattr(workflow, "REPORTS_DIR", dirs["reports"])
    monkeypatch.setattr(workflow, "DEBUG_SCRIPTS_DIR", dirs["debug"])
    return dirs


# ── H8: Android slim profile Frida async polling closure ──


def test_h8_android_profile_includes_frida_install_status_and_keeps_slimming_budget() -> None:
    assert is_tool_in_profile("android_frida_ensure_server", "android")
    assert is_tool_in_profile("android_frida_install_status", "android")
    summary = profile_summary()["profiles"]
    assert summary["pe"]["tool_count"] < summary["pe-full"]["tool_count"]
    assert summary["android"]["tool_count"] < summary["pe-full"]["tool_count"]
    assert summary["android"]["tool_count"] < summary["android-full"]["tool_count"]
    assert summary["android"]["reduction_pct"] >= 50.0
    assert summary["pe"]["reduction_pct"] >= 50.0


# ── H9: IDA-first static backend, summary discovery, ghidra_headless & workflow ──


def test_h9_resolve_summary_and_list_merge_ghidra_and_ida_by_mtime(
    isolated_p1_roots: dict[str, Path],
) -> None:
    old_ghidra = isolated_p1_roots["ghidra_exp"] / "old-ghidra-summary.json"
    new_ida = isolated_p1_roots["ida_exp"] / "new-ida-summary.json"
    old_ghidra.write_text('{"export_schema":"reverselab-ghidra-summary-v2","functions":[],"imports":[],"strings":[]}', encoding="utf-8")
    new_ida.write_text('{"export_schema":"reverselab-ida-summary-v1","functions":[],"imports":[],"strings":[]}', encoding="utf-8")

    os.utime(old_ghidra, (1_700_000_000, 1_700_000_000))
    os.utime(new_ida, (1_700_000_500, 1_700_000_500))

    # Newer IDA summary must win over older Ghidra summary
    assert paths.resolve_summary("") == new_ida.resolve()
    listed = ghidra_summary.ghidra_summary_list(limit=10)
    assert listed["summaries_total"] == 2
    assert [item["name"] for item in listed["summaries"]] == ["new-ida-summary.json", "old-ghidra-summary.json"]
    assert [item["backend"] for item in listed["summaries"]] == ["ida", "ghidra"]

    # When Ghidra summary becomes newer, Ghidra wins
    os.utime(old_ghidra, (1_700_001_000, 1_700_001_000))
    assert paths.resolve_summary("") == old_ghidra.resolve()
    listed2 = ghidra_summary.ghidra_summary_list(limit=10)
    assert [item["name"] for item in listed2["summaries"]] == ["old-ghidra-summary.json", "new-ida-summary.json"]


def test_h9_resolve_summary_and_list_survive_stat_oserror(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good_ida = isolated_p1_roots["ida_exp"] / "good-ida-summary.json"
    flaky_ghidra = isolated_p1_roots["ghidra_exp"] / "vanished-ghidra-summary.json"
    good_ida.write_text("{}", encoding="utf-8")
    flaky_ghidra.write_text("{}", encoding="utf-8")

    real_stat = Path.stat

    def flaky_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if self.name == "vanished-ghidra-summary.json":
            raise OSError("simulated race unlink")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    assert paths.resolve_summary("") == good_ida.resolve()
    listed = ghidra_summary.ghidra_summary_list(limit=10)
    assert listed["summaries_total"] == 1
    assert listed["summaries"][0]["name"] == "good-ida-summary.json"


def test_h9_ghidra_headless_failure_timeout_and_mismatch_never_publish_stale_summary(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_p1_roots["samples"] / "demo.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    sample_sha = hashlib.sha256(sample.read_bytes()).hexdigest().lower()

    fake_bat = isolated_p1_roots["root"] / "analyzeHeadless.bat"
    fake_bat.write_text("@echo off\n", encoding="utf-8")
    fake_scripts = isolated_p1_roots["root"] / "gscripts"
    fake_scripts.mkdir()
    (fake_scripts / "ReverseLabExportSummary.java").write_text("// stub\n", encoding="utf-8")
    monkeypatch.setattr(ghidra_headless, "GHIDRA_HEADLESS_BAT", fake_bat)
    monkeypatch.setattr(ghidra_headless, "GHIDRA_SCRIPT_DIR", fake_scripts)

    # 1. Non-zero exit code even if partial temp JSON was written -> status="failed", summary_path="", temp cleaned
    def fail_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        Path(args[idx + 1]).write_text('{"partial": true}', encoding="utf-8")
        return 1, "", "ghidra crashed"

    monkeypatch.setattr(ghidra_headless, "run", fail_run)
    res_fail = ghidra_headless.ghidra_headless_analyze(str(sample))
    assert res_fail["status"] == "failed"
    assert "ghidra crashed" in res_fail["error"]
    assert res_fail["summary"] is None
    assert res_fail["summary_path"] == ""
    assert not list(isolated_p1_roots["ghidra_exp"].glob("*-ghidra-summary.json"))
    assert not list(isolated_p1_roots["ghidra_exp"].glob(".*tmp*"))

    # 2. TimeoutExpired -> status="timeout", summary_path="", error set
    def timeout_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(ghidra_headless, "run", timeout_run)
    res_to = ghidra_headless.ghidra_headless_analyze(str(sample), process_timeout_seconds=1)
    assert res_to["status"] == "timeout"
    assert res_to["analysis_timed_out"] is True
    assert res_to["summary"] is None
    assert res_to["summary_path"] == ""
    assert res_to["error"]

    # 3. Mismatched run_id -> raises ToolError and publishes nothing
    def bad_run_id(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        Path(args[idx + 1]).write_text(
            json.dumps({"run_id": "wrong-id", "target_sha256": sample_sha}),
            encoding="utf-8",
        )
        return 0, "ok", ""

    monkeypatch.setattr(ghidra_headless, "run", bad_run_id)
    with pytest.raises(ToolError, match="run_id mismatch"):
        ghidra_headless.ghidra_headless_analyze(str(sample))
    assert not list(isolated_p1_roots["ghidra_exp"].glob("*-ghidra-summary.json"))

    # 4. Two valid runs get distinct per-run summary paths and logs without clobbering each other
    def ok_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        idx = args.index("ReverseLabExportSummary.java")
        out_path = Path(args[idx + 1])
        run_id = args[idx + 5]
        sha = args[idx + 6]
        out_path.write_text(
            json.dumps(
                {
                    "export_schema": "reverselab-ghidra-summary-v2",
                    "run_id": run_id,
                    "target_sha256": sha,
                    "analysis_complete": True,
                    "program": {"name": sample.name, "sha256": sha},
                    "functions": [],
                    "imports": [],
                    "strings": [],
                }
            ),
            encoding="utf-8",
        )
        return 0, "ok", ""

    monkeypatch.setattr(ghidra_headless, "run", ok_run)
    r1 = ghidra_headless.ghidra_headless_analyze(str(sample))
    r2 = ghidra_headless.ghidra_headless_analyze(str(sample))
    assert r1["status"] == "ok" and r2["status"] == "ok"
    assert r1["summary_path"] != r2["summary_path"]
    assert Path(r1["summary_path"]).is_file() and Path(r2["summary_path"]).is_file()


def test_h9_static_analysis_blank_env_defaults_to_auto_and_tolerates_non_utf8_on_disk(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = isolated_p1_roots["samples"] / "demo.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    sample_sha = hashlib.sha256(sample.read_bytes()).hexdigest().lower()

    monkeypatch.setenv("REVERSELAB_STATIC_BACKEND", "   ")
    assert static_analysis.static_backend_status()["default_backend"] == "auto"

    monkeypatch.setenv("REVERSELAB_STATIC_BACKEND", "")
    assert static_analysis.static_backend_status()["default_backend"] == "auto"

    # Mock IDA returning a valid summary whose on-disk bytes include an invalid UTF-8 byte inside a string value
    summary_file = isolated_p1_roots["ida_exp"] / "demo-badutf8-ida-summary.json"
    summary_obj = {
        "export_schema": "reverselab-ida-summary-v1",
        "run_id": "run-utf8",
        "target_sha256": sample_sha,
        "summary_sha256": sample_sha,
        "analysis_complete": True,
        "program": {"name": sample.name, "sha256": sample_sha},
        "functions": [],
        "imports": [],
        "strings": [{"value": "abc\ufffddef"}],
    }
    raw_bytes = json.dumps(summary_obj, ensure_ascii=False).encode("utf-8").replace("\ufffd".encode("utf-8"), b"\xff")
    summary_file.write_bytes(raw_bytes)

    monkeypatch.setattr(
        static_analysis.ida_headless,
        "ida_headless_analyze",
        lambda *_a, **_kw: {
            "status": "ok",
            "returncode": 0,
            "run_id": "run-utf8",
            "summary_path": str(summary_file),
            "summary": summary_obj,
        },
    )

    res = static_analysis.static_headless_analyze(str(sample), backend="   ")
    assert res["status"] == "ok"
    assert res["requested_backend"] == "auto"
    assert res["backend"] == "ida"


def test_h9_workflow_uses_static_headless_and_blocks_failed_summary_cascade(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    sample = isolated_p1_roots["samples"] / "demo.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)

    monkeypatch.setattr(
        triage,
        "triage_pe",
        lambda path, write_markdown=False: {
            "hashes": triage.hashes(Path(path)),
            "die_scan": {"returncode": 0, "stdout": {}},
            "die_entropy": {"returncode": 0, "stdout": {}},
            "rizin_info": {"returncode": 0, "stdout": {"info": {"arch": "x86", "bits": 64, "bintype": "pe"}}},
            "sections": {"returncode": 0, "stdout": {"sections": []}},
            "imports": {"returncode": 0, "stdout": {"imports": [{"name": "CreateFileW"}]}},
            "strings": {"returncode": 0, "stdout": {"strings": ["https://example.invalid/c2"]}},
        },
    )
    monkeypatch.setattr(
        triage,
        "rizin_imports",
        lambda path, limit=5000: {
            "returncode": 0,
            "imports": [{"name": "CreateFileW", "libname": "kernel32.dll"}],
        },
    )

    # _safe_step / _summary_path_from_step unit checks
    assert workflow._safe_step("env_fail", lambda: {"ok": False, "error": {"kind": "missing_engine", "message": "missing"}})["status"] == "error"
    assert workflow._safe_step("rc_fail", lambda: {"returncode": 2, "stderr": "boom"})["status"] == "error"
    assert workflow._safe_step("explicit_fail", lambda: {"status": "timeout", "summary": None})["status"] == "error"

    missing_summary = tmp_path / "does_not_exist.json"
    assert workflow._summary_path_from_step({"status": "ok", "returncode": 0, "summary": {"a": 1}, "summary_path": str(missing_summary)}, "") == ""
    real_summary = isolated_p1_roots["ida_exp"] / "real-ida-summary.json"
    real_summary.write_text('{"export_schema":"reverselab-ida-summary-v1","functions":[],"imports":[],"strings":[]}', encoding="utf-8")
    assert workflow._summary_path_from_step({"status": "ok", "returncode": 1, "summary": {"a": 1}, "summary_path": str(real_summary)}, "") == ""
    assert workflow._summary_path_from_step({"status": "ok", "ok": False, "summary": {"a": 1}, "summary_path": str(real_summary)}, "") == ""
    assert workflow._summary_path_from_step({"status": "ok", "summary": None, "summary_path": str(real_summary)}, "") == ""
    assert workflow._summary_path_from_step({"status": "ok", "returncode": 0, "summary": {"a": 1}, "summary_path": str(real_summary)}, "") == str(real_summary)

    # End-to-end sample_full_workup: static_headless_analyze fails (envelope ok=False) -> no cascading error in downstream steps
    called_backends: list[str] = []

    def failing_static(*args: Any, **kwargs: Any) -> dict[str, Any]:
        called_backends.append(str(kwargs.get("backend", "")))
        return {
            "schema": "reverselab.envelope.v1",
            "ok": False,
            "status": "error",
            "error": {"kind": "missing_engine", "message": "neither IDA nor Ghidra installed"},
            "summary_path": str(missing_summary),
            "summary": None,
        }

    monkeypatch.setattr(static_analysis, "static_headless_analyze", failing_static)
    workup = workflow.sample_full_workup(
        sample_path=str(sample),
        run_ghidra=True,
        backend="auto",
        generate_rules=True,
        overwrite_note=True,
    )
    assert called_backends == ["auto"]
    assert workup["steps"]["ghidra_headless"]["status"] == "error"
    assert workup["summary_path"] == ""
    assert workup["steps"]["ghidra_call_focus"]["status"] == "skipped"
    # Downstream steps must NOT fail trying to open the nonexistent summary_path
    assert workup["steps"]["analysis_note"]["status"] == "ok"
    assert workup["steps"]["x64dbg_breakpoints"]["status"] == "ok"
    assert workup["steps"]["procmon_filters"]["status"] == "ok"
    assert workup["steps"]["ioc_extract"]["status"] == "ok"


# ── H5: pcap_extract_http no -a flag & env override existence checks ──


def test_h5_pcap_extract_http_omits_autostop_and_handles_runner_truncation(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cap = isolated_p1_roots["samples"] / "traffic.pcap"
    cap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    monkeypatch.setattr(pcap, "_tshark", lambda: "tshark")

    captured: list[list[str]] = []

    def fake_component(args: list[str], timeout: int = 180) -> tuple[str, dict[str, Any]]:
        captured.append(list(args))
        return (
            "1\t10.0.0.1\t10.0.0.2\t0\texample.invalid\tGET\t/a\tcurl\n"
            "2\t10.0.0.1\t10.0.0.2\t0\texample.invalid\tPOST\t/b\tcurl\n"
            "[truncated by runner: stdout exceeded 8388608 bytes]\n",
            {},
        )

    monkeypatch.setattr(pcap, "run_component", fake_component)
    res = pcap.pcap_extract_http(str(cap), kind="request", max_rows=10)
    assert res["ok"] is True
    assert captured and "-a" not in captured[0]
    assert not any(tok.startswith("packets:") for tok in captured[0])
    assert res["findings"]["request"]["count"] == 2
    assert res["coverage"]["complete"] is False


def test_h5_format_adapters_return_missing_engine_for_nonexistent_env_overrides(
    isolated_p1_roots: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cap = isolated_p1_roots["samples"] / "demo.pcap"
    cap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    exe = isolated_p1_roots["samples"] / "demo.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 128)
    mod = isolated_p1_roots["samples"] / "demo.wasm"
    mod.write_bytes(b"\x00asm\x01\x00\x00\x00")

    missing_abs = str(isolated_p1_roots["root"] / "definitely_missing_binary.exe")

    # TSHARK_COMMAND -> missing_engine, retryable=False
    monkeypatch.setenv("TSHARK_COMMAND", missing_abs)
    r_pcap_sum = pcap.pcap_summary(str(cap))
    assert r_pcap_sum["ok"] is False
    assert r_pcap_sum["error"]["kind"] == "missing_engine"
    assert r_pcap_sum["error"]["retryable"] is False

    r_pcap_http = pcap.pcap_extract_http(str(cap))
    assert r_pcap_http["ok"] is False
    assert r_pcap_http["error"]["kind"] == "missing_engine"
    assert r_pcap_http["error"]["retryable"] is False

    # CAPINFOS_COMMAND invalid while tshark exists -> missing_engine, retryable=False
    fake_tshark = isolated_p1_roots["root"] / "fake_tshark.exe"
    fake_tshark.write_bytes(b"MZ")
    monkeypatch.setenv("TSHARK_COMMAND", str(fake_tshark))
    monkeypatch.setenv("CAPINFOS_COMMAND", "nonexistent_capinfos_cmd_xyz")
    r_capinfos = pcap.pcap_summary(str(cap))
    assert r_capinfos["ok"] is False
    assert r_capinfos["error"]["kind"] == "missing_engine"
    assert r_capinfos["error"]["retryable"] is False
    monkeypatch.delenv("CAPINFOS_COMMAND", raising=False)
    monkeypatch.delenv("TSHARK_COMMAND", raising=False)

    # ILSPYCMD_COMMAND -> missing_engine, retryable=False
    monkeypatch.setenv("ILSPYCMD_COMMAND", missing_abs)
    r_dotnet = dotnet.dotnet_list_types(str(exe))
    assert r_dotnet["ok"] is False
    assert r_dotnet["error"]["kind"] == "missing_engine"
    assert r_dotnet["error"]["retryable"] is False
    monkeypatch.delenv("ILSPYCMD_COMMAND", raising=False)

    # WASM_OBJDUMP / WASM2WAT -> missing_engine, retryable=False
    monkeypatch.setenv("WASM_OBJDUMP", missing_abs)
    monkeypatch.setenv("WASM2WAT", "nonexistent_wasm2wat_cmd_xyz")
    r_wasm = wasm.wasm_info(str(mod))
    assert r_wasm["ok"] is False
    assert r_wasm["error"]["kind"] == "missing_engine"
    assert r_wasm["error"]["retryable"] is False


# ── H6: Android _serial, _exec -s injection, and _transfer corruption guards ──


def test_h6_android_exec_always_injects_serial_for_device_commands_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_cmds: list[list[str]] = []

    monkeypatch.setattr(_exec, "check_tool", lambda *_a, **_kw: None)
    monkeypatch.setattr(_exec, "ADB_EXE", Path("adb"))
    monkeypatch.setattr(_exec, "_serial", lambda s="": s.strip() or "127.0.0.1:16384")
    monkeypatch.setattr(_exec, "run", lambda cmd, timeout=60: (recorded_cmds.append(list(cmd)) or (0, "ok", "")))

    # Device-scoped commands must always include -s even when serial=""
    _exec._adb(["shell", "id"], serial="")
    assert recorded_cmds[-1][:3] == ["adb", "-s", "127.0.0.1:16384"]
    assert recorded_cmds[-1][3:] == ["shell", "id"]

    _exec._adb(["push", "a", "/data/local/tmp/a"], serial="emulator-5554")
    assert recorded_cmds[-1][:3] == ["adb", "-s", "emulator-5554"]

    # Global commands must NOT get -s
    for global_args in (
        ["devices"],
        ["devices", "-l"],
        ["start-server"],
        ["kill-server"],
        ["connect", "127.0.0.1:16384"],
        ["disconnect", "127.0.0.1:16384"],
        ["version"],
        ["help"],
    ):
        _exec._adb(global_args, serial="")
        assert "-s" not in recorded_cmds[-1], f"global command {global_args} unexpectedly got -s"


def test_h6_explicit_offline_tcp_serial_never_switches_in_connect_or_instance_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_android_everywhere(monkeypatch, "_online_adb_serials", list)
    patch_android_everywhere(monkeypatch, "_mumu_info", lambda: {"adb_port": 5555})
    patch_android_everywhere(
        monkeypatch, "_tcp_open", lambda s, timeout_seconds=0.5: s == "127.0.0.1:5555"
    )
    connect_calls: list[list[str]] = []
    patch_android_everywhere(
        monkeypatch,
        "_adb",
        lambda args, **kwargs: (connect_calls.append(list(args)) or (0, "connected", "")),
    )

    res = android_mumu.android_adb_connect("127.0.0.1:16384")
    assert res["connected"] is False
    assert res["resolved_serial"] == "127.0.0.1:16384"
    assert connect_calls == []


def test_h6_pull_via_mumu_shell_rejects_truncation_and_invalid_base64(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "pulled.bin"
    monkeypatch.setattr(_transfer, "_mumu_vmindex", lambda: "0")

    # 1. Runner truncation marker -> must raise ToolError and not write file
    truncated_out = base64.b64encode(b"hello world").decode("ascii") + "\n[truncated by runner: stdout exceeded 8388608 bytes]"
    monkeypatch.setattr(_transfer, "_mumu_cli", lambda *_a, **_kw: (0, truncated_out, ""))
    with pytest.raises(ToolError, match="truncated"):
        _transfer._pull_via_mumu_shell("/data/local/tmp/big.bin", dest)
    assert not dest.exists()

    # 2. Polluted / invalid base64 -> validate=True must reject and not write file
    monkeypatch.setattr(_transfer, "_mumu_cli", lambda *_a, **_kw: (0, "su: warning!\n!!!not-base64!!!", ""))
    with pytest.raises(ToolError, match="base64"):
        _transfer._pull_via_mumu_shell("/data/local/tmp/bad.bin", dest)
    assert not dest.exists()

    # 3. Valid multiline base64 -> writes exact bytes
    payload = b"\x7fELF\x02\x01\x01\x00test-binary-payload"
    encoded = base64.b64encode(payload).decode("ascii")
    multiline = encoded[:12] + "\r\n" + encoded[12:] + "\n"
    monkeypatch.setattr(_transfer, "_mumu_cli", lambda *_a, **_kw: (0, multiline, ""))
    _transfer._pull_via_mumu_shell("/data/local/tmp/ok.bin", dest)
    assert dest.read_bytes() == payload


# ── H7: runner.py timeout thread/pipe safety and launch() reaper ──


def test_h7_runner_launch_reaps_exited_process_without_resource_warning() -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        pid = runner.launch([sys.executable, "-c", "import time; time.sleep(0.05)"], visible=False)
        assert isinstance(pid, int) and pid > 0

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            remaining = runner._reap_launched_once()
            if remaining == 0:
                break
            time.sleep(0.05)

        gc.collect()

    assert runner._reap_launched_once() == 0
    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert not resource_warnings, f"Unexpected ResourceWarning(s): {[str(w.message) for w in resource_warnings]}"


def test_h7_stream_accumulator_exposes_partial_output_before_eof() -> None:
    import threading

    r_fd, w_fd = os.pipe()
    acc = runner._StreamAccumulator(4096)
    reader_stream = os.fdopen(r_fd, "rb")
    thread = threading.Thread(target=runner._read_bounded_stream, args=(reader_stream, acc), daemon=True)
    thread.start()
    try:
        os.write(w_fd, b'{"ok":true}\n')
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and acc.snapshot()[2] == 0:
            time.sleep(0.01)
        data, truncated, total = acc.snapshot()
        assert data == b'{"ok":true}\n'
        assert truncated is False
        assert total == len(b'{"ok":true}\n')
    finally:
        os.close(w_fd)
        thread.join(timeout=2.0)
        assert not thread.is_alive()


def test_h7_runner_preserves_stdout_when_grandchild_inherits_pipes() -> None:
    sleep_s = 15 if os.name == "nt" else 1.0
    child_code = (
        "import subprocess, sys\n"
        f"subprocess.Popen([sys.executable, '-c', 'import time; time.sleep({sleep_s})'], close_fds=False)\n"
        "sys.stdout.write('{\"ok\": true}\\n')\n"
        "sys.stdout.flush()\n"
    )
    t0 = time.monotonic()
    code, out, _err = runner.run([sys.executable, "-c", child_code], timeout=15)
    elapsed = time.monotonic() - t0
    assert code == 0
    assert json.loads(out) == {"ok": True}
    if os.name == "nt":
        assert elapsed < 4.0, f"Expected Job Object cleanup after brief idle grace, took {elapsed:.2f}s"
