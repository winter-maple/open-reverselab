"""P2 Core / MCP runtime quality regression tests."""

from __future__ import annotations

import ast
import io
import json
import lzma
import struct
import subprocess
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from conftest import patch_android_everywhere

from reverselab_core.electron_inspect import ElectronScanner, inspect_electron_app
from reverselab_core.go_inspect import inspect_go_binary
from reverselab_core.http_safety import validate_http_url
from reverselab_core.kb_search import load_index_cached
from reverselab_mcp import audit as mcp_audit
from reverselab_mcp import config as mcp_config
from reverselab_mcp import paths as mcp_paths
from reverselab_mcp import pe as mcp_pe
from reverselab_mcp import profiles as mcp_profiles
from reverselab_mcp import registry as mcp_registry
from reverselab_mcp import utils as mcp_utils
from reverselab_mcp.effects import tool_name_from_ast
from reverselab_mcp.errors import ToolError
from reverselab_mcp.tools import (
    android_mumu,
    dotnet,
    ghidra_summary,
    mcp_update,
    mutations,
    rizin_write,
    sample_crud,
    toolbox,
    web_ctf,
    workflow,
)
from reverselab_mcp.tools.android_mumu import _frida_runtime, _paths as android_paths
from reverselab_mcp.tools.unpack_intake import _carve, _solver


# ── 1. Core security scanning, cache immutability, HTTP URL & Go parsing ──


def test_electron_scanner_detects_second_insecure_browser_window():
    code = """
    const safeWin = new BrowserWindow({
      webPreferences: {
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
      },
    });
    const unsafeWin = new BrowserWindow({
      webPreferences: {
        nodeIntegration: true,
        contextIsolation: false,
        webSecurity: false,
      },
    });
    """
    scanner = ElectronScanner()
    scanner.scan_code("main.js", code)
    found_settings = {f["setting"] for f in scanner.security_findings}
    assert {"nodeIntegration", "contextIsolation", "webSecurity"} <= found_settings
    for finding in scanner.security_findings:
        assert finding["line"] > 1


def test_electron_scanner_dedupes_same_line_and_skips_oversized_file(tmp_path, monkeypatch):
    from reverselab_core import electron_inspect

    scanner = ElectronScanner()
    scanner.scan_code("dup.js", "const x = { nodeIntegration: true, nodeIntegration: true };\n")
    assert len([f for f in scanner.security_findings if f["setting"] == "nodeIntegration"]) == 1

    monkeypatch.setattr(electron_inspect, "MAX_SCAN_FILE_BYTES", 64)
    app_dir = tmp_path / "electron_app"
    app_dir.mkdir()
    (app_dir / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"electron": "^30.0.0"}}),
        encoding="utf-8",
    )
    (app_dir / "small.js").write_text("nodeIntegration: true\n", encoding="utf-8")
    (app_dir / "huge.js").write_text("webSecurity: false\n" + ("a" * 200), encoding="utf-8")

    result = inspect_electron_app(str(app_dir))
    assert result["is_electron"] is True
    assert result["scanned_code_files"] == 1
    assert {f["setting"] for f in result["security_findings"]} == {"nodeIntegration"}


def test_kb_search_cache_returns_deep_copy(tmp_path):
    idx = tmp_path / "kb-index.json"
    idx.write_text(
        json.dumps(
            {
                "version": "1",
                "entries": [
                    {
                        "id": "demo",
                        "signals": ["jwt", "auth"],
                        "files": ["demo.md"],
                        "priority": 10,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    entries1, err1 = load_index_cached(idx)
    assert err1 == ""
    entries1[0]["signals"].append("poisoned")
    entries1[0]["files"].append("evil.md")

    entries2, err2 = load_index_cached(idx)
    assert err2 == ""
    assert entries2[0]["signals"] == ["jwt", "auth"]
    assert entries2[0]["files"] == ["demo.md"]


@pytest.mark.parametrize("bad_url", ["http://", "https://", "http:///path", "https://:8080"])
def test_validate_http_url_rejects_empty_netloc(bad_url):
    err = validate_http_url(bad_url)
    assert err is not None
    assert "host" in err or "netloc" in err


def test_go_inspect_arm64_elf_and_pe_e_lfanew(tmp_path):
    elf = bytearray(64)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2  # 64-bit
    elf[5] = 1  # little endian
    elf[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    elf_path = tmp_path / "bin_arm64"
    elf_path.write_bytes(bytes(elf))

    res = inspect_go_binary(str(elf_path))
    assert res["format"] == "elf"
    assert res["architecture"] == "arm64"


# ── 2. MCP Registry / Profiles / Paths / Utils / Config / Effects / mcp_update ──


def test_registry_active_profile_normalization_and_priority(tmp_path, monkeypatch):
    local_file = tmp_path / "mcp-profile"
    local_file.write_text("windows\n", encoding="utf-8")
    monkeypatch.setattr(mcp_registry, "LOCAL_PROFILE_FILE", local_file)

    # Local file normalized
    monkeypatch.setattr(sys, "argv", ["server.py"])
    monkeypatch.delenv("REVERSELAB_MCP_PROFILE", raising=False)
    assert mcp_registry._active_profile() == "pe"

    # Env overrides local file and normalizes alias
    monkeypatch.setenv("REVERSELAB_MCP_PROFILE", "apk-reverse")
    assert mcp_registry._active_profile() == "android"

    # CLI --profile overrides env and normalizes alias
    monkeypatch.setattr(sys, "argv", ["server.py", "--profile", "web"])
    assert mcp_registry._active_profile() == "ctf"

    monkeypatch.setattr(sys, "argv", ["server.py", "--profile=minimal"])
    assert mcp_registry._active_profile() == "core"

    # Explicit overrides everything
    assert mcp_registry._active_profile("admin") == "ops"


def test_unknown_profile_fails_closed_to_core(capsys):
    mcp_profiles._WARNED_UNKNOWN_PROFILES.discard("typo_prof_xyz")
    assert mcp_profiles.is_tool_in_profile("kb_router", "typo_prof_xyz") is True
    assert mcp_profiles.is_tool_in_profile("delete_sample", "typo_prof_xyz") is False
    err = capsys.readouterr().err
    assert "typo_prof_xyz" in err
    assert "core" in err


def test_mcp_tool_graph_active_reads_registry_active_profile(monkeypatch):
    monkeypatch.setattr(mcp_registry, "_ACTIVE_PROFILE", "core")
    graph_core = mcp_update.mcp_tool_graph(profile="active")
    monkeypatch.setattr(mcp_registry, "_ACTIVE_PROFILE", "pe")
    graph_pe = mcp_update.mcp_tool_graph(profile="active")
    assert graph_pe["counts"]["edges"] > graph_core["counts"]["edges"]


def test_pypi_view_validates_name_and_bounds_response(monkeypatch):
    bad = mcp_update._pypi_view("../evil/path")
    assert "invalid PyPI package name" in bad["error"]

    class _HugeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeOpener:
        def open(self, url, timeout=20):
            return _HugeResp(b"x" * (mcp_update._MAX_PYPI_RESPONSE_BYTES + 10))

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **kw: _FakeOpener())
    oversized = mcp_update._pypi_view("requests")
    assert "exceeded" in oversized["error"]

    class _BadRedirectOpener:
        def open(self, url, timeout=20):
            raise urllib.error.URLError("refusing redirect to unsupported scheme: file")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **kw: _BadRedirectOpener())
    redir = mcp_update._pypi_view("requests")
    assert "unsupported scheme" in redir["error"]


def test_project_skills_status_includes_exa_pool_and_os_jshook(monkeypatch):
    monkeypatch.setattr(mcp_update, "IS_WINDOWS", True)
    win_status = mcp_update.project_skills_status()
    assert "exa_pool" in win_status["skills"]
    assert win_status["total"] == 4
    assert "&&" not in win_status["skills"]["jshook"]["install"]
    assert "Push-Location" in win_status["skills"]["jshook"]["install"]

    monkeypatch.setattr(mcp_update, "IS_WINDOWS", False)
    posix_status = mcp_update.project_skills_status()
    assert "tail -n 1" in posix_status["skills"]["jshook"]["install"]
    assert not hasattr(mcp_update, "mcp_update_report")


def test_paths_no_existence_oracle_outside_roots_and_wraps_os_errors(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside_existing = tmp_path / "outside_exists.bin"
    outside_existing.write_bytes(b"secret")
    outside_missing = tmp_path / "outside_missing.bin"

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [allowed])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", allowed)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)

    # Both existing and non-existing outside paths produce the same outside-roots error
    with pytest.raises(ToolError, match="outside allowed roots"):
        mcp_paths.resolve_file(str(outside_existing))
    with pytest.raises(ToolError, match="outside allowed roots"):
        mcp_paths.resolve_file(str(outside_missing))

    # RuntimeError (symlink loop) / PermissionError wrapped as ToolError
    orig_resolve = Path.resolve

    def _raise_loop(self, strict=False):
        if self.name == "loop.bin":
            raise RuntimeError("Symlink loop from loop.bin")
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _raise_loop)
    with pytest.raises(ToolError, match="cannot resolve"):
        mcp_paths.resolve_file(str(allowed / "loop.bin"))


def test_utils_slug_avoids_windows_reserved_names_and_spill_uses_unique_files(tmp_path, monkeypatch):
    for reserved in ("CON", "prn", "Aux.txt", "NUL", "com1", "LPT9.bin"):
        out = mcp_utils.slug(reserved)
        assert out.split(".", 1)[0].upper() not in {"CON", "PRN", "AUX", "NUL", "COM1", "LPT9"}
        assert out.startswith("safe_")

    monkeypatch.setattr(mcp_utils, "_SPILL_ROOT_FALLBACK", tmp_path)
    p1 = mcp_utils._spill_oversized({"k": "v1"})
    p2 = mcp_utils._spill_oversized({"k": "v2"})
    assert p1 and p2 and p1 != p2
    assert (tmp_path / p1).is_file()
    assert (tmp_path / p2).is_file()


def test_config_discover_ghidra_picks_newest_and_falls_back_to_env(tmp_path, monkeypatch):
    tools_common = tmp_path / "common"
    (tools_common / "ghidra_11.1_PUBLIC" / "support").mkdir(parents=True)
    (tools_common / "ghidra_11.4_PUBLIC" / "support").mkdir(parents=True)
    (tools_common / "ghidra_11.4_PUBLIC" / "support" / "analyzeHeadless.bat").write_text("", encoding="utf-8")

    monkeypatch.delenv("GHIDRA_HEADLESS_BAT", raising=False)
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    root, bat = mcp_config._discover_ghidra(tools_common_dir=tools_common, is_windows=True)
    assert root.name == "ghidra_11.4_PUBLIC"
    assert bat.name == "analyzeHeadless.bat"

    empty_dir = tmp_path / "empty_common"
    empty_dir.mkdir()
    custom_ghidra = tmp_path / "custom_ghidra"
    (custom_ghidra / "support").mkdir(parents=True)
    (custom_ghidra / "support" / "analyzeHeadless").write_text("", encoding="utf-8")
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(custom_ghidra))
    root2, bat2 = mcp_config._discover_ghidra(tools_common_dir=empty_dir, is_windows=False)
    assert root2 == custom_ghidra
    assert bat2 == custom_ghidra / "support" / "analyzeHeadless"


def test_effects_tool_name_from_ast_supports_keyword_name():
    src = """
@_tool(name="custom_public_name", audit=True)
def _internal_impl():
    pass
"""
    fn = ast.parse(src).body[0]
    assert tool_name_from_ast(fn) == "custom_public_name"


# ── 3. Real pycryptodome cipher solver tests (AES-CBC / AES-ECB / RC4) ──


def test_solve_crypto_from_evidence_real_pycryptodome_aes_cbc_ecb_rc4(tmp_path, monkeypatch):
    aes_mod = pytest.importorskip("Crypto.Cipher.AES")
    arc4_mod = pytest.importorskip("Crypto.Cipher.ARC4")

    from reverselab_mcp.tools import unpack_intake as ui_pkg
    from reverselab_mcp.tools.unpack_intake import _common as ui_common

    exports_dir = tmp_path / "exports" / "unpack"
    exports_dir.mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(ui_common, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_pkg, "UNPACK_EXPORTS_DIR", exports_dir)

    key = b"0123456789abcdef"  # 16-byte AES-128 & RC4 key
    iv = b"fedcba9876543210"
    plaintext = b"SECRET_FLAG_PAYLOAD!"  # 20 bytes
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len

    cbc_ct = aes_mod.new(key, aes_mod.MODE_CBC, iv).encrypt(padded)
    ecb_ct = aes_mod.new(key, aes_mod.MODE_ECB).encrypt(padded)
    rc4_ct = arc4_mod.new(key).encrypt(plaintext)

    # Direct transform candidate checks
    cands_cbc, errs_cbc = _solver._crypto_transform_candidates([key], [iv], [cbc_ct])
    assert not errs_cbc
    assert any(
        c["label"] == "AES-CBC-pkcs7" and bytes.fromhex(c["hex"]) == plaintext
        for c in cands_cbc
    )

    cands_ecb, errs_ecb = _solver._crypto_transform_candidates([key], [], [ecb_ct])
    assert not errs_ecb
    assert any(
        c["label"] == "AES-ECB-pkcs7" and bytes.fromhex(c["hex"]) == plaintext
        for c in cands_ecb
    )

    cands_rc4, errs_rc4 = _solver._crypto_transform_candidates([key], [], [rc4_ct])
    assert not errs_rc4
    assert any(
        c["label"] == "ARC4" and bytes.fromhex(c["hex"]) == plaintext
        for c in cands_rc4
    )

    # Full end-to-end solve_crypto_from_evidence with real Frida-style evidence JSON
    evidence_file = tmp_path / "frida_crypto_result.json"
    evidence_payload: dict[str, Any] = {
        "messages": [
            {"payload": {"buffer_role": "crypto_key", "event": "Cipher.init"}, "data_hex": key.hex()},
            {"payload": {"buffer_role": "crypto_iv", "event": "IvParameterSpec"}, "data_hex": iv.hex()},
            {"payload": {"buffer_role": "crypto_input", "event": "Cipher.doFinal.cbc"}, "data_hex": cbc_ct.hex()},
            {"payload": {"buffer_role": "crypto_input", "event": "Cipher.doFinal.ecb"}, "data_hex": ecb_ct.hex()},
            {"payload": {"buffer_role": "crypto_input", "event": "RC4.in"}, "data_hex": rc4_ct.hex()},
            {"payload": {"buffer_role": "crypto_output", "event": "Cipher.doFinal.out"}, "data_hex": plaintext.hex()},
        ]
    }
    evidence_file.write_text(json.dumps(evidence_payload), encoding="utf-8")

    solved = _solver.solve_crypto_from_evidence(str(evidence_file), carve_matches=False)
    matched_labels = {m["label"] for m in solved["matches"]}
    assert "AES-CBC-pkcs7" in matched_labels
    assert "AES-ECB-pkcs7" in matched_labels
    assert "ARC4" in matched_labels
    assert solved["match_count"] >= 3
    assert len(solved["materialized_outputs"]) >= 3
    for item in solved["materialized_outputs"]:
        assert Path(item["path"]).read_bytes() == plaintext


# ── 4. MCP tool quality fixes (ghidra_summary, sample_crud, workflow, rizin_write, PE/dotnet/carve, toolbox, web_ctf, android_mumu) ──


def _compact_pe32_bytes(
    *,
    opt_size: int = 0x60,
    image_base: int = 0x00400000,
    text_rva: int = 0x1000,
    text_raw_ptr: int = 0x100,
    text_bytes: bytes = b"\x90\x90\xC3\x00",
    with_cli_dir: bool = False,
) -> bytes:
    """Build a valid compact PE32 with a custom SizeOfOptionalHeader (e.g. 0x60 != 0xE0)."""
    e_lfanew = 0x40
    min_header_end = e_lfanew + 24 + opt_size + 40
    size_of_headers = max(text_raw_ptr, min_header_end)
    total_size = size_of_headers + max(0x40, len(text_bytes))
    buf = bytearray(total_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x014C, 1, 0, 0, 0, opt_size, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x10B)
    struct.pack_into("<I", buf, opt + 28, image_base)
    struct.pack_into("<I", buf, opt + 56, 0x2000)
    struct.pack_into("<I", buf, opt + 60, size_of_headers)
    if with_cli_dir and opt_size >= 96:
        struct.pack_into("<I", buf, opt + 92, 0)
    sec = opt + opt_size
    buf[sec : sec + 5] = b".text"
    struct.pack_into(
        "<IIII",
        buf,
        sec + 8,
        max(0x40, len(text_bytes)),
        text_rva,
        max(0x40, len(text_bytes)),
        size_of_headers,
    )
    buf[size_of_headers : size_of_headers + len(text_bytes)] = text_bytes
    return bytes(buf)


def _patch_sample_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    samples_dir = tmp_path / "samples"
    quarantine_dir = samples_dir / "_quarantine"
    patches_dir = tmp_path / "patches"
    inbox_dir = tmp_path / "inbox"
    for d in (samples_dir, quarantine_dir, patches_dir, inbox_dir):
        d.mkdir(parents=True, exist_ok=True)
    allowed = [tmp_path]
    monkeypatch.setattr(mcp_config, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "PATCHES_DIR", patches_dir)
    monkeypatch.setattr(sample_crud, "ALLOWED_ROOTS", allowed)
    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", samples_dir)
    monkeypatch.setattr(sample_crud, "SAMPLE_QUARANTINE_DIR", quarantine_dir)
    monkeypatch.setattr(sample_crud, "DATA_ROOT", None)
    monkeypatch.setattr(mutations, "PATCHES_DIR", patches_dir)
    monkeypatch.setattr(rizin_write, "PATCHES_DIR", patches_dir)
    return {
        "samples": samples_dir,
        "quarantine": quarantine_dir,
        "patches": patches_dir,
        "inbox": inbox_dir,
    }


def test_ghidra_load_summary_returns_isolated_deepcopy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_file = tmp_path / "demo-ghidra-summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "demo.exe"},
                "functions": [{"name": "main", "entry": "0x1000", "callees": ["sub_1"]}],
                "imports": [{"name": "CreateFileW"}],
                "strings": [{"value": "hello"}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(ghidra_summary, "resolve_summary", lambda _p="": summary_file)

    _, first = ghidra_summary.load_summary(str(summary_file))
    first["functions"][0]["name"] = "MUTATED"
    first["functions"][0]["callees"].append("injected")
    first["imports"].clear()

    _, second = ghidra_summary.load_summary(str(summary_file))
    assert second is not first
    assert second["functions"][0]["name"] == "main"
    assert second["functions"][0]["callees"] == ["sub_1"]
    assert second["imports"] == [{"name": "CreateFileW"}]

    second["strings"].append({"value": "poison"})
    _, third = ghidra_summary.load_summary(str(summary_file))
    assert third["strings"] == [{"value": "hello"}]


def test_sample_crud_lifecycle_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _patch_sample_env(tmp_path, monkeypatch)
    src = dirs["inbox"] / "alpha.bin"
    src.write_bytes(b"PAYLOAD-ALPHA")

    imported = sample_crud.import_sample(str(src), destination_subdir="batch1")
    imported_path = Path(imported["destination_path"])
    assert imported_path == (dirs["samples"] / "batch1" / "alpha.bin").resolve()
    assert imported_path.read_bytes() == b"PAYLOAD-ALPHA"
    assert src.exists()

    copied = sample_crud.copy_sample(
        str(imported_path), destination_name="beta.bin", destination_subdir="batch2"
    )
    copied_path = Path(copied["destination_path"])
    assert copied_path == (dirs["samples"] / "batch2" / "beta.bin").resolve()
    assert copied_path.read_bytes() == b"PAYLOAD-ALPHA"

    moved = sample_crud.move_sample(
        str(copied_path), destination_name="gamma.bin", destination_subdir="batch3"
    )
    moved_path = Path(moved["destination_path"])
    assert not copied_path.exists()
    assert moved_path == (dirs["samples"] / "batch3" / "gamma.bin").resolve()

    for bad_name in ("", "   ", ".", "..", "a/b.bin", r"a\b.bin", "/abs.bin", r"C:\abs.bin"):
        with pytest.raises(ToolError):
            sample_crud.rename_sample(str(moved_path), bad_name)
    assert moved_path.exists()

    for bad_subdir in ("..", "../escape", "ok/../escape", ".", "/abs/dir", r"C:\abs\dir"):
        with pytest.raises(ToolError):
            sample_crud._sample_destination("ok.bin", bad_subdir)
    for bad_name in ("", "  ", "..", ".", "sub/ok.bin"):
        with pytest.raises(ToolError):
            sample_crud._sample_destination(bad_name, "safe")

    renamed = sample_crud.rename_sample(str(moved_path), "delta.bin")
    renamed_path = Path(renamed["destination_path"])
    assert not moved_path.exists()
    assert renamed_path.name == "delta.bin"
    assert renamed_path.read_bytes() == b"PAYLOAD-ALPHA"

    dry = sample_crud.delete_sample(str(renamed_path), dry_run=True)
    assert dry["dry_run"] is True and dry["deleted"] is False
    assert renamed_path.exists()

    real_del = sample_crud.delete_sample(str(renamed_path), dry_run=False)
    assert real_del["dry_run"] is False and real_del["deleted"] is True
    assert not renamed_path.exists()


def test_sample_autopilot_round_propagates_new_summary_within_same_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    manifest_file = reports_dir / "demo-battleplan-20260101-000000.json"
    manifest_file.write_text(
        json.dumps(
            {
                "sample_path": str(tmp_path / "demo.exe"),
                "summary_path": "",
                "steps": {},
                "completed_actions": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)

    generated_summary = str(tmp_path / "demo-ghidra-summary.json")
    seen_calls: list[tuple[str, str]] = []

    def fake_execute(action: dict[str, Any]) -> dict[str, Any]:
        kind = str(action["kind"])
        summary_arg = str(action.get("params", {}).get("summary_path", ""))
        seen_calls.append((kind, summary_arg))
        if kind == "sample_full_workup":
            return {"status": "ok", "summary_path": generated_summary}
        return {"status": "ok"}

    monkeypatch.setattr(workflow, "_execute_action", fake_execute)

    res = workflow.sample_autopilot_round(str(manifest_file), max_actions=3, execute=True)
    assert res["summary_path"] == generated_summary
    assert seen_calls[0] == ("sample_full_workup", "")
    assert len(seen_calls) >= 2
    for _kind, summary_arg in seen_calls[1:]:
        assert summary_arg == generated_summary


def test_rizin_write_bytes_rejects_write_past_eof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _patch_sample_env(tmp_path, monkeypatch)
    sample = dirs["samples"] / "tiny.bin"
    sample.write_bytes(b"\x01\x02\x03\x04")

    monkeypatch.setattr(rizin_write, "check_tool", lambda *_a, **_kw: None)
    with pytest.raises(ToolError, match="exceeds file size"):
        rizin_write.rizin_write_bytes(str(sample), offset=2, new_bytes_hex="909090")

    with pytest.raises(ToolError, match="exceeds file size"):
        rizin_write.rizin_write_bytes(str(sample), offset=4, new_bytes_hex="90")


def test_compact_pe32_headers_and_patch_pe_bytes_boundaries_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _patch_sample_env(tmp_path, monkeypatch)
    compact_bytes = _compact_pe32_bytes(
        opt_size=0x60,
        image_base=0x00400000,
        text_rva=0x1000,
        text_raw_ptr=0x100,
        text_bytes=b"\x55\x8B\xEC\xC3",
        with_cli_dir=True,
    )
    assert len(compact_bytes) < 0x40 + 0x108
    sample = dirs["samples"] / "compact32.exe"
    sample.write_bytes(compact_bytes)

    info = mcp_pe.pe_info(sample)
    assert info["bits"] == 32
    assert info["size_of_optional_header"] == 0x60
    assert info["image_base"] == 0x00400000
    assert info["sections"][0]["name"] == ".text"
    assert info["sections"][0]["pointer_to_raw_data"] == 0x100

    dn = dotnet.dotnet_metadata(str(sample))
    assert dn["ok"] is True
    assert dn["findings"]["is_managed"] is False

    carved = _carve._pe_candidate_size(compact_bytes, 0)
    assert carved is not None
    carved_size, carved_meta = carved
    assert carved_size == len(compact_bytes)
    assert carved_meta["bits"] == 32
    assert carved_meta["sections"][0]["name"] == ".text"

    rva_map = mutations.pe_address_to_offset(str(sample), "0x1001", address_type="rva")
    assert rva_map["file_offset"] == 0x101
    assert rva_map["section"] == ".text"

    va_map = mutations.pe_address_to_offset(str(sample), "0x00401002", address_type="va")
    assert va_map["file_offset"] == 0x102
    assert va_map["section"] == ".text"

    with pytest.raises(ToolError, match="below image base"):
        mutations.pe_address_to_offset(str(sample), "0x00100000", address_type="va")
    with pytest.raises(ToolError, match="not mapped"):
        mutations.pe_address_to_offset(str(sample), "0x9000", address_type="rva")

    patched = mutations.patch_pe_bytes(
        str(sample),
        address="0x00401000",
        new_bytes_hex="9090",
        address_type="va",
    )
    patched_path = Path(patched["destination_path"])
    assert sample.read_bytes()[0x100:0x104] == b"\x55\x8B\xEC\xC3"
    assert patched_path.read_bytes()[0x100:0x104] == b"\x90\x90\xEC\xC3"
    assert patched["old_bytes_hex"] == "558B"
    assert patched["new_bytes_hex"] == "9090"

    audit_lines = [
        json.loads(line)
        for line in mcp_audit.audit_log_path().read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    pe_audits = [rec for rec in audit_lines if rec.get("action") == "patch_pe_bytes"]
    assert len(pe_audits) == 1
    assert pe_audits[0]["file_offset"] == 0x100
    assert pe_audits[0]["old_bytes_hex"] == "558B"
    assert pe_audits[0]["new_bytes_hex"] == "9090"


def test_toolbox_list_uses_safe_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    expected_count = len(toolbox.TOOLBOX)
    calls: list[Path] = []

    def fake_safe_exists(p: Path) -> bool:
        calls.append(p)
        return False

    monkeypatch.setattr(toolbox, "safe_exists", fake_safe_exists)
    res = toolbox.toolbox_list()
    assert res["tool_count"] == expected_count
    assert res["available_count"] == 0
    assert len(calls) == expected_count


def test_procmon_export_csv_terminates_proc_on_timeout_and_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pml = tmp_path / "capture.pml"
    pml.write_bytes(b"PML")
    out_csv = tmp_path / "out.csv"
    fake_exe = tmp_path / "Procmon64.exe"
    fake_exe.write_bytes(b"MZ")

    spec = toolbox.ToolSpec("procmon64", fake_exe, "dynamic", "gui", True, False, platforms=("all",))
    monkeypatch.setattr(toolbox, "_spec", lambda _id: spec)
    monkeypatch.setattr(toolbox, "check_tool", lambda *_a, **_kw: None)
    monkeypatch.setattr(toolbox, "PROCMON_EXPORTS_DIR", tmp_path)
    monkeypatch.setattr(toolbox, "_procmon_processes", lambda: [])
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])

    class FakeProc:
        def __init__(self, *, resist_terminate: bool = False) -> None:
            self.terminated = False
            self.killed = False
            self.waits = 0
            self.rc: int | None = None
            self._resist = resist_terminate

        def poll(self) -> int | None:
            return self.rc

        def terminate(self) -> None:
            self.terminated = True
            if not self._resist:
                self.rc = -15

        def kill(self) -> None:
            self.killed = True
            self.rc = -9

        def wait(self, timeout: float | None = None) -> int:
            self.waits += 1
            if self.rc is None:
                raise subprocess.TimeoutExpired(cmd="procmon", timeout=timeout or 1)
            return self.rc

    proc_timeout = FakeProc(resist_terminate=True)
    monkeypatch.setattr(toolbox, "spawn", lambda *_a, **_kw: proc_timeout)
    ticks = iter([0.0, 0.0, 2.0])
    monkeypatch.setattr(toolbox.time, "time", lambda: next(ticks, 2.0))
    monkeypatch.setattr(toolbox.time, "sleep", lambda _s: None)

    res = toolbox.procmon_export_csv(
        str(pml), output_path=str(out_csv), terminate_when_done=False, wait_timeout=1
    )
    assert res["timed_out"] is True
    assert proc_timeout.terminated is True
    assert proc_timeout.killed is True
    assert proc_timeout.waits >= 2

    proc_exc = FakeProc()
    monkeypatch.setattr(toolbox, "spawn", lambda *_a, **_kw: proc_exc)
    ticks_exc = iter([0.0, 0.0])
    monkeypatch.setattr(toolbox.time, "time", lambda: next(ticks_exc, 0.0))
    monkeypatch.setattr(
        toolbox.time,
        "sleep",
        lambda _s: (_ for _ in ()).throw(RuntimeError("sleep interrupted")),
    )
    with pytest.raises(RuntimeError, match="sleep interrupted"):
        toolbox.procmon_export_csv(
            str(pml), output_path=str(out_csv), terminate_when_done=False, wait_timeout=5
        )
    assert proc_exc.terminated is True
    assert proc_exc.waits >= 1


def test_ctf_autopilot_round_clamps_timeout_and_max_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "cases" / "demo" / "ai_manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text("{}", encoding="utf-8")
    controller = tmp_path / "ctf_autopilot.py"
    controller.write_text("# stub\n", encoding="utf-8")

    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(web_ctf, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(web_ctf, "CTF_AUTOPILOT", controller)

    seen: list[tuple[list[str], int]] = []

    def fake_run(cmd: list[str], timeout: int = 60, env: Any = None) -> tuple[int, str, str]:
        seen.append((list(cmd), timeout))
        return 0, '{"ok": true}', ""

    monkeypatch.setattr(web_ctf, "_runner_run", fake_run)

    web_ctf.ctf_autopilot_round(str(manifest), max_actions=0, timeout=-5)
    cmd_low, _t_low = seen[-1]
    assert cmd_low[cmd_low.index("--max-actions") + 1] == "1"
    assert cmd_low[cmd_low.index("--command-timeout") + 1] == "1"

    web_ctf.ctf_autopilot_round(str(manifest), max_actions=999, timeout=99999)
    cmd_high, t_high = seen[-1]
    assert cmd_high[cmd_high.index("--max-actions") + 1] == "20"
    assert cmd_high[cmd_high.index("--command-timeout") + 1] == "600"
    assert t_high == 630

    bad_file = tmp_path / "other.json"
    bad_file.write_text("{}", encoding="utf-8")
    err_res = web_ctf.ctf_autopilot_round(str(bad_file))
    assert "error" in err_res and "ai_manifest.json" in err_res["error"]


def test_frida_decompress_xz_bounded_rejects_truncated_stream(tmp_path: Path) -> None:
    valid_xz = lzma.compress(b"A" * 8192)
    truncated = tmp_path / "truncated.xz"
    truncated.write_bytes(valid_xz[:-16])
    with pytest.raises(ToolError, match="truncated or incomplete"):
        _frida_runtime._decompress_xz_bounded(truncated, max_bytes=1024 * 1024)


def test_frida_server_adb_start_redirects_stdin_dev_null(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "frida-server"
    fake_bin.write_bytes(b"\x7fELF")
    shell_cmds: list[str] = []

    monkeypatch.setattr(_frida_runtime, "_frida_binary", lambda _v, _a: fake_bin)
    monkeypatch.setattr(_frida_runtime, "check_tool", lambda *_a, **_kw: None)
    monkeypatch.setattr(_frida_runtime, "_adb", lambda *_a, **_kw: (0, "", ""))
    monkeypatch.setattr(_frida_runtime.time, "sleep", lambda _s: None)

    def fake_shell(cmd: str, **_kw: Any) -> dict[str, Any]:
        shell_cmds.append(cmd)
        return {"returncode": 0, "stdout": "frida-server", "stderr": ""}

    monkeypatch.setattr(_frida_runtime, "_shell", fake_shell)
    _frida_runtime._android_frida_ensure_server_adb(
        "emulator-5554", "17.17.0", "android-x86_64", "/data/local/tmp/frida-server"
    )
    nohup_cmds = [c for c in shell_cmds if "nohup " in c]
    assert len(nohup_cmds) == 1
    assert "</dev/null >/dev/null 2>&1 &" in nohup_cmds[0]


def test_frida_run_script_generated_on_message_has_lock_and_sidecar_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", tmp_path)
    patch_android_everywhere(monkeypatch, "_serial", lambda s="": s.strip() or "127.0.0.1:16384")
    patch_android_everywhere(monkeypatch, "append_audit", lambda _p: {"operation_id": "op-1"})
    monkeypatch.setattr(_frida_runtime, "MAX_FRIDA_SIDECAR_BYTES", 10)

    captured: dict[str, str] = {}

    def fake_host_frida_json(source: str) -> dict[str, Any]:
        captured["source"] = source
        fake_frida = types.ModuleType("frida")

        class _ScriptObj:
            def __init__(self) -> None:
                self.cb: Any = None

            def on(self, _ev: str, cb: Any) -> None:
                self.cb = cb

            def load(self) -> None:
                assert self.cb is not None
                self.cb({"type": "send", "payload": {"seq": 1}}, b"01234567")
                self.cb({"type": "send", "payload": {"seq": 2}}, b"ABCDEF")

            def unload(self) -> None:
                pass

        class _Session:
            def create_script(self, _src: str) -> _ScriptObj:
                return _ScriptObj()

            def detach(self) -> None:
                pass

        class _Dev:
            id = "127.0.0.1:16384"
            name = "MuMu"
            type = "usb"

            def attach(self, _pid: int) -> _Session:
                return _Session()

        class _Mgr:
            def enumerate_devices(self) -> list[_Dev]:
                return [_Dev()]

        fake_frida.get_device_manager = lambda: _Mgr()  # type: ignore[attr-defined]

        printed: list[str] = []
        ns: dict[str, Any] = {"print": lambda s: printed.append(s)}
        orig_frida = sys.modules.get("frida")
        orig_sleep = _frida_runtime.time.sleep
        sys.modules["frida"] = fake_frida
        try:
            import time as _time_mod

            _time_mod.sleep = lambda _s: None
            exec(compile(source, "<frida-helper>", "exec"), ns)  # noqa: S102
        finally:
            import time as _time_mod

            _time_mod.sleep = orig_sleep
            if orig_frida is None:
                sys.modules.pop("frida", None)
            else:
                sys.modules["frida"] = orig_frida
        return json.loads(printed[-1])

    monkeypatch.setattr(_frida_runtime, "_host_frida_json", fake_host_frida_json)
    out = _frida_runtime.android_frida_run_script(
        target="1234", script_source="console.log('hi');", duration_seconds=1
    )

    assert "threading.Lock()" in captured["source"]
    payload = out["result"]
    assert payload["sidecar_bytes"] == 8
    assert payload["sidecar_dropped"] == 1
    assert payload["sidecar_truncated"] is True
    assert "data_file" in payload["messages"][0]
    assert "data_file" not in payload["messages"][1]
    assert payload["messages"][1]["data_file_dropped"] is True


def test_android_app_baseline_infers_package_from_before_after_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    android_out = tmp_path / "exports" / "android"
    android_out.mkdir(parents=True)
    patch_android_everywhere(
        monkeypatch,
        "_app_output_path",
        lambda pkg, subdir, stem, suffix=".json", explicit="": android_out / f"{pkg}-{subdir}-{stem}{suffix}",
    )
    patch_android_everywhere(monkeypatch, "android_install_apk", lambda *_a, **_kw: {"returncode": 0})
    patch_android_everywhere(monkeypatch, "android_clear_logcat", lambda *_a, **_kw: {"returncode": 0})
    patch_android_everywhere(monkeypatch, "android_start_package", lambda *_a, **_kw: {"returncode": 0})
    patch_android_everywhere(monkeypatch, "android_current_activity", lambda *_a, **_kw: {"lines": []})
    patch_android_everywhere(monkeypatch, "android_package_paths", lambda pkg, *_a, **_kw: {"paths": []})
    patch_android_everywhere(
        monkeypatch, "android_package_info", lambda pkg, *_a, **_kw: {"output_path": ""}
    )
    patch_android_everywhere(
        monkeypatch, "android_logcat_dump", lambda *_a, **_kw: {"output_path": ""}
    )
    patch_android_everywhere(
        monkeypatch, "android_frida_processes", lambda *_a, **_kw: {"processes": []}
    )
    monkeypatch.setattr(android_mumu._recipes.time, "sleep", lambda _s: None)

    pm_outputs = iter(
        [
            {"stdout": "package:com.beta.existing\npackage:com.zeta.old\n"},
            {"stdout": "package:com.alpha.new\npackage:com.beta.existing\npackage:com.zeta.old\n"},
        ]
    )
    patch_android_everywhere(monkeypatch, "_shell", lambda *_a, **_kw: next(pm_outputs))

    res = android_mumu.android_app_baseline(
        apk_path=str(tmp_path / "new.apk"),
        serial="127.0.0.1:16384",
        launch=True,
    )
    assert res["package_name"] == "com.alpha.new"


def test_find_existing_app_output_dir_matches_slugged_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(android_paths, "ANDROID_EXPORTS_DIR", tmp_path)
    victim = tmp_path / "appA"
    (victim / "packages").mkdir(parents=True)
    (tmp_path / "appA" / "secret").mkdir()
    assert android_paths._find_existing_app_output_dir("../secret") is None

    app_dir = tmp_path / "custom_label"
    (app_dir / "packages" / "com.demo.app").mkdir(parents=True)
    assert android_paths._find_existing_app_output_dir("com.demo.app") == app_dir


def test_solve_crypto_xor_aes_ctr_2key_3des_and_algorithm_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins

    from reverselab_mcp.tools import unpack_intake as ui_pkg
    from reverselab_mcp.tools.unpack_intake import _common as ui_common

    exports_dir = tmp_path / "exports" / "unpack"
    exports_dir.mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(ui_common, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_pkg, "UNPACK_EXPORTS_DIR", exports_dir)

    xor_key = b"K3Y!"
    xor_pt = b"repeating-xor-secret-payload"
    xor_ct = bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(xor_pt))

    # 1. Zero-dep repeating-key XOR works even when pycryptodome import fails
    real_import = builtins.__import__

    def _block_crypto_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "Crypto.Cipher" or name.startswith("Crypto."):
            raise ImportError("simulated missing pycryptodome")
        return real_import(name, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(builtins, "__import__", _block_crypto_import)
        cands_nodep, errs_nodep = _solver._crypto_transform_candidates([xor_key], [], [xor_ct])
    assert any(
        c["label"] == "XOR" and bytes.fromhex(c["hex"]) == xor_pt for c in cands_nodep
    )
    assert any("pycryptodome unavailable" in e for e in errs_nodep)

    # 2. End-to-end solve_crypto_from_evidence matches XOR with algorithm_hint="xor"
    evidence_file = tmp_path / "xor_evidence.json"
    evidence_file.write_text(
        json.dumps(
            {
                "messages": [
                    {"payload": {"buffer_role": "crypto_key", "event": "Xor.key"}, "data_hex": xor_key.hex()},
                    {"payload": {"buffer_role": "crypto_input", "event": "Xor.in"}, "data_hex": xor_ct.hex()},
                    {"payload": {"buffer_role": "crypto_output", "event": "Xor.out"}, "data_hex": xor_pt.hex()},
                ]
            }
        ),
        encoding="utf-8",
    )
    solved = _solver.solve_crypto_from_evidence(
        str(evidence_file), algorithm_hint="xor", carve_matches=False
    )
    assert solved["match_count"] >= 1
    assert any(m["label"] == "XOR" for m in solved["matches"])

    # 3. algorithm_hint="xor" prioritizes XOR ahead of AES/ARC4/DES before candidate cap hits
    many_keys = [bytes([i % 256]) * 16 for i in range(60)]
    many_inputs = [bytes([i % 256]) * 32 for i in range(10)]
    many_ivs = [bytes([i % 256]) * 16 for i in range(10)]
    target_key = many_keys[0]
    target_input = many_inputs[0]
    target_xor = bytes(b ^ target_key[i % len(target_key)] for i, b in enumerate(target_input))
    prio_cands, _prio_errs = _solver._crypto_transform_candidates(
        many_keys, many_ivs, many_inputs, algorithm_hint="xor"
    )
    assert prio_cands[0]["label"] == "XOR"
    assert bytes.fromhex(prio_cands[0]["hex"]) == target_xor

    # 4. AES-CTR decryption match (unaligned length)
    aes_mod = pytest.importorskip("Crypto.Cipher.AES")
    des3_mod = pytest.importorskip("Crypto.Cipher.DES3")

    aes_key = b"0123456789abcdef"
    aes_iv = b"abcdef0123456789"
    ctr_pt = b"CTR-unaligned-msg!"  # 18 bytes
    ctr_ct = aes_mod.new(aes_key, aes_mod.MODE_CTR, nonce=b"", initial_value=aes_iv).encrypt(ctr_pt)
    ctr_cands, ctr_errs = _solver._crypto_transform_candidates(
        [aes_key], [aes_iv], [ctr_ct], algorithm_hint="AES/CTR/NoPadding"
    )
    assert not ctr_errs
    assert any(
        c["label"] == "AES-CTR" and bytes.fromhex(c["hex"]) == ctr_pt for c in ctr_cands
    )

    # 5. 2-key 3DES (len==16, distinct halves, unadjusted parity bits) + no spurious warning for uniform 16B key
    raw_2key = bytes([0x10, 0x22, 0x34, 0x46, 0x58, 0x6A, 0x7C, 0x8E, 0x90, 0xA2, 0xB4, 0xC6, 0xD8, 0xEA, 0xFC, 0x0E])
    adj_2key = des3_mod.adjust_key_parity(raw_2key)
    des3_pt = b"2KEY3DES"
    des3_ct = des3_mod.new(adj_2key, des3_mod.MODE_ECB).encrypt(des3_pt)
    des3_cands, des3_errs = _solver._crypto_transform_candidates([raw_2key], [], [des3_ct])
    assert not des3_errs
    assert any(
        c["label"] == "3DES-ECB" and bytes.fromhex(c["hex"]) == des3_pt for c in des3_cands
    )

    _uniform_cands, uniform_errs = _solver._crypto_transform_candidates([b"A" * 16], [], [b"B" * 16])
    assert not any("3DES skipped degenerate key" in e for e in uniform_errs)


def test_unpack_parser_and_replay_ignore_invalid_hex_and_empty_role_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import unpack_intake as ui_pkg
    from reverselab_mcp.tools.unpack_intake import _common as ui_common
    from reverselab_mcp.tools.unpack_intake import _parser as ui_parser
    from reverselab_mcp.tools.unpack_intake import _replay as ui_replay

    exports_dir = tmp_path / "exports" / "unpack"
    scripts_dir = tmp_path / "scripts"
    exports_dir.mkdir(parents=True)
    scripts_dir.mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(ui_common, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_common, "SCRIPTS_DIR", scripts_dir)
    monkeypatch.setattr(ui_pkg, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_pkg, "SCRIPTS_DIR", scripts_dir)

    messages = [
        {
            "type": "send",
            "payload": {
                "buffer_role": "crypto_key",
                "event": "SecretKeySpec",
                "key_hex_preview": "00112233",
            },
            "data_hex_preview": "deadbeef...",
        },
        {
            "type": "send",
            "payload": {"buffer_role": "crypto_input", "event": "Cipher.doFinal"},
            "data_hex": "aabbccdd",
        },
    ]
    evidence = ui_parser._crypto_evidence_from_messages(messages)
    assert [k["hex"] for k in evidence["keys"]] == ["00112233"]

    frida_json = tmp_path / "frida_preview.json"
    frida_json.write_text(json.dumps({"messages": messages}), encoding="utf-8")
    replay = ui_replay.make_crypto_replay_scaffold(str(frida_json), algorithm_hint="AES/CTR/NoPadding")
    script_src = Path(replay["script_path"]).read_text(encoding="utf-8")
    assert "def try_xor()" in script_src
    assert "AES-CTR" in script_src
    compile(script_src, replay["script_path"], "exec")
    import importlib.util

    spec = importlib.util.spec_from_file_location("replay_under_test", replay["script_path"])
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.KEYS == [bytes.fromhex("00112233")]


def test_carve_dex_strict_magic_and_zero_dep_triage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import unpack_intake as ui_pkg
    from reverselab_mcp.tools.unpack_intake import _common as ui_common

    exports_dir = tmp_path / "exports" / "unpack"
    samples_dir = tmp_path / "samples" / "unpacked"
    exports_dir.mkdir(parents=True)
    samples_dir.mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(ui_common, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_common, "UNPACKED_SAMPLES_DIR", samples_dir)
    monkeypatch.setattr(ui_pkg, "UNPACK_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(ui_pkg, "UNPACKED_SAMPLES_DIR", samples_dir)

    # Reject non-digit version / non-NUL byte 7
    fake_magic = bytearray(0x100)
    fake_magic[0:8] = b"dex\nxyzX"
    struct.pack_into("<I", fake_magic, 0x20, 0x100)
    struct.pack_into("<I", fake_magic, 0x24, 0x70)
    assert _carve._dex_candidate_size(bytes(fake_magic), 0) is None

    # Reject file_size < header_size
    bad_size = bytearray(0x100)
    bad_size[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", bad_size, 0x20, 0x40)
    struct.pack_into("<I", bad_size, 0x24, 0x70)
    assert _carve._dex_candidate_size(bytes(bad_size), 0) is None

    # Valid minimal DEX carved with zero-dep triage
    valid_dex = bytearray(0x120)
    valid_dex[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", valid_dex, 0x20, 0x120)
    struct.pack_into("<I", valid_dex, 0x24, 0x70)
    dump = tmp_path / "dex_dump.bin"
    dump.write_bytes(b"\x00" * 32 + bytes(valid_dex))

    res = _carve.carve_payloads_from_dump(
        str(dump), output_subdir="dextest", import_to_samples=False, run_triage=True
    )
    assert res["candidate_count"] == 1
    cand = res["candidates"][0]
    assert cand["kind"] == "dex"
    assert cand["triage"]["format"] == "dex"


def test_rizin_write_atomic_rollback_and_assemble_flag_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _patch_sample_env(tmp_path, monkeypatch)
    sample = dirs["samples"] / "src.bin"
    sample.write_bytes(b"\x11\x22\x33\x44")
    dest = dirs["patches"] / "atomic_case" / "out.bin"
    dest.parent.mkdir(parents=True, exist_ok=True)
    sentinel = b"SENTINEL_ORIGINAL"
    dest.write_bytes(sentinel)

    monkeypatch.setattr(rizin_write, "check_tool", lambda *_a, **_kw: None)
    monkeypatch.setattr(rizin_write, "run", lambda *_a, **_kw: (1, "", "boom"))

    with pytest.raises(ToolError, match="rizin write failed"):
        rizin_write.rizin_write_bytes(
            str(sample),
            offset=0,
            new_bytes_hex="9090",
            output_path=str(dest),
            overwrite=True,
        )
    assert dest.read_bytes() == sentinel
    assert not list(dest.parent.glob("*.tmp.*"))

    with pytest.raises(ToolError, match="non-negative integer"):
        rizin_write.rizin_write_bytes(str(sample), offset=True, new_bytes_hex="90")

    for bad_kwargs in (
        {"arch": "-bad"},
        {"cpu": "--inject"},
        {"syntax": "-s"},
        {"bits": 0},
        {"bits": True},
    ):
        with pytest.raises(ToolError):
            rizin_write.rizin_assemble_bytes("nop", **bad_kwargs)


def test_mutations_patch_bytes_atomic_and_dir_and_bool_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    dirs = _patch_sample_env(tmp_path, monkeypatch)
    sample = dirs["samples"] / "demo.bin"
    sample.write_bytes(b"\xAA\xBB\xCC\xDD")

    with pytest.raises(ToolError, match="non-negative integer"):
        mutations.patch_bytes(str(sample), offset=True, new_bytes_hex="90")
    with pytest.raises(ToolError, match="non-negative integer"):
        mutations.search_pattern(str(sample), pattern="AA", start_offset=True)
    with pytest.raises(ToolError, match="non-negative integer"):
        mutations.patch_pattern(str(sample), pattern="AA", new_bytes_hex="90", occurrence=True)

    existing_dir = dirs["patches"] / "some_dir"
    existing_dir.mkdir(parents=True)
    with pytest.raises(ToolError, match="destination must be a file path"):
        mutations.patch_bytes(
            str(sample), offset=0, new_bytes_hex="90", output_path=str(existing_dir), overwrite=True
        )

    dest = dirs["patches"] / "atomic" / "demo.patched.bin"
    dest.parent.mkdir(parents=True)
    sentinel = b"KEEP_ME_INTACT"
    dest.write_bytes(sentinel)

    def _boom_replace(_src: Any, _dst: Any) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        mutations.patch_bytes(
            str(sample), offset=0, new_bytes_hex="90", output_path=str(dest), overwrite=True
        )
    assert dest.read_bytes() == sentinel
    assert not list(dest.parent.glob("*.tmp.*"))


def test_workflow_battleplan_marks_skipped_detection_drafts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import analysis_notes, debug_scripts, ioc_extract, procmon_filters, triage

    samples_dir = tmp_path / "samples"
    reports_dir = tmp_path / "reports"
    exports_dir = tmp_path / "exports"
    notes_dir = tmp_path / "notes"
    for d in (samples_dir, reports_dir, exports_dir, notes_dir):
        d.mkdir(parents=True)
    sample = samples_dir / "skipdemo.exe"
    sample.write_bytes(_compact_pe32_bytes())

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(
        triage,
        "triage_pe",
        lambda path, write_markdown=False: {
            "hashes": {"sha256": "0" * 64},
            "die": {"returncode": 0, "stdout": {}},
            "rizin_info": {"returncode": 0, "stdout": {"info": {"arch": "x86", "bits": 32, "bintype": "pe"}}},
            "sections": {"returncode": 0, "stdout": {"sections": []}},
            "imports": {"returncode": 0, "stdout": {"imports": []}},
            "strings": {"returncode": 0, "stdout": {"strings": []}},
        },
    )
    monkeypatch.setattr(analysis_notes, "triage_to_notes", lambda *_a, **_kw: {"output_path": str(notes_dir / "n.md")})
    monkeypatch.setattr(debug_scripts, "make_x64dbg_breakpoint_script", lambda *_a, **_kw: {"output_path": str(exports_dir / "d.txt")})
    monkeypatch.setattr(procmon_filters, "make_procmon_filters", lambda *_a, **_kw: {"output_path": str(exports_dir / "p.json")})
    monkeypatch.setattr(ioc_extract, "extract_iocs_from_summary", lambda *_a, **_kw: {"json_path": ""})

    workup = workflow.sample_full_workup(
        sample_path=str(sample),
        run_ghidra=False,
        generate_rules=False,
    )
    bp_text = Path(workup["battleplan_path"]).read_text(encoding="utf-8")
    assert "## 5. Detection Drafts" in bp_text
    assert "`yara_stub`: skipped" in bp_text
    assert "`sigma_stub`: skipped" in bp_text
    assert "`ioc_refine`: skipped" in bp_text


def test_case_export_report_rejects_symlink_before_resolve_and_supports_data_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import case_ledger

    ws = tmp_path / "ws"
    data_root = tmp_path / "data"
    (ws / "cases").mkdir(parents=True)
    (ws / "reports").mkdir(parents=True)
    (data_root / "exports").mkdir(parents=True)
    artifact = data_root / "exports" / "ev.json"
    artifact.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", ws)
    monkeypatch.setattr(mcp_config, "DATA_ROOT", data_root)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", ws)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", data_root)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [ws, data_root])

    # _resolve_optional_artifact accepts files under DATA_ROOT/exports
    assert case_ledger._resolve_optional_artifact(str(artifact)) == str(artifact.resolve())

    # case_export_report rejects unresolved reparse point / symlink BEFORE ensure_under resolves it
    case_ledger.case_state("symcase", board="general", create=True)
    bad_out = ws / "reports" / "link.md"
    monkeypatch.setattr(case_ledger, "is_reparse_point", lambda p: Path(p) == bad_out)
    with pytest.raises(ToolError, match="junction or symlink"):
        case_ledger.case_export_report("symcase", output_path=str(bad_out))


def test_debug_scripts_function_limit_zero_address_fallback_and_api_injection_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import debug_scripts

    ghidra_dir = tmp_path / "exports" / "windows" / "ghidra"
    dbg_dir = tmp_path / "scripts" / "windows" / "debug"
    ghidra_dir.mkdir(parents=True)
    dbg_dir.mkdir(parents=True)

    summary_file = ghidra_dir / "demo-ghidra-summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "demo.exe", "image_base": "0x140000000"},
                "imports": [{"name": "WinHttpSendRequest"}],
                "strings": [],
                "functions": [{"name": "beacon_loop", "address": "0x140001200"}],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(debug_scripts, "DEBUG_SCRIPTS_DIR", dbg_dir)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_dir)

    api_only = debug_scripts.make_x64dbg_breakpoint_script(
        summary_path=str(summary_file),
        presets="network",
        function_limit=0,
    )
    assert api_only["function_breakpoints"] == []
    assert any(bp["expression"] == "bp WinHttpSendRequest" for bp in api_only["api_breakpoints"])

    fn_only = debug_scripts.make_x64dbg_breakpoint_script(
        summary_path=str(summary_file),
        function_query="beacon",
        function_limit=5,
    )
    assert len(fn_only["function_breakpoints"]) == 1
    assert fn_only["function_breakpoints"][0]["expression"] == "bp mod.main()+0x1200"

    with pytest.raises(ToolError, match="invalid API name"):
        debug_scripts.make_x64dbg_breakpoint_script(
            summary_path=str(summary_file),
            api_names="CreateFileW; run",
        )
    with pytest.raises(ToolError, match="integer"):
        debug_scripts.make_x64dbg_breakpoint_script(
            summary_path=str(summary_file),
            presets="network",
            function_limit=True,
        )


def test_dotnet_toolbox_procmon_and_python_re_tools_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import python_re_tools
    from reverselab_mcp.tools.toolbox import _procmon as toolbox_procmon

    pe_file = tmp_path / "demo.exe"
    pe_file.write_bytes(_compact_pe32_bytes())
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)

    for bad_type in ("-o", "Bad Type"):
        res = dotnet.dotnet_decompile_type(str(pe_file), bad_type)
        assert res["ok"] is False
        assert res["error"]["kind"] == "invalid_argument"

    with pytest.raises(ToolError, match="positive integer"):
        toolbox.toolbox_version("diec", timeout=True)
    with pytest.raises(ToolError, match="positive integer"):
        toolbox.toolbox_version("diec", timeout=0)
    with pytest.raises(ToolError, match="positive integer"):
        toolbox.procmon_stop_capture(timeout=0)
    with pytest.raises(ToolError, match="positive integer"):
        toolbox.procmon_export_csv("a.pml", wait_timeout=True)

    procmon_dir = tmp_path / "exports" / "procmon"
    csv_dir = procmon_dir / "foo.csv"
    csv_dir.mkdir(parents=True)
    monkeypatch.setattr(toolbox, "PROCMON_EXPORTS_DIR", procmon_dir)
    monkeypatch.setattr(toolbox_procmon, "is_reparse_point", lambda _p: False)
    with pytest.raises(ToolError, match="output must be a file path"):
        toolbox_procmon._resolve_procmon_csv_output(str(csv_dir), procmon_dir / "src.pml")

    sym_csv = procmon_dir / "link.csv"
    monkeypatch.setattr(toolbox_procmon, "is_reparse_point", lambda p: Path(p) == sym_csv)
    with pytest.raises(ToolError, match="junction/symlink"):
        toolbox_procmon._resolve_procmon_csv_output(str(sym_csv), procmon_dir / "src.pml")

    fake_py = tmp_path / "python.exe"
    fake_py.write_text("", encoding="utf-8")
    monkeypatch.setattr(python_re_tools, "HOST_PYTHON_EXE", fake_py)
    with pytest.raises(ToolError, match="positive integer"):
        python_re_tools.python_re_tool_install("lief", timeout=True)
    with pytest.raises(ToolError, match="invalid version specifier"):
        python_re_tools.python_re_tool_install("lief", version="-1")

    seen_scripts: list[str] = []

    def _fake_run_host(script: str) -> dict[str, Any]:
        seen_scripts.append(script)
        return {"tool_id": "keystone", "version": "0.9.2"}

    monkeypatch.setattr(python_re_tools, "_run_host_python_json", _fake_run_host)
    ver_res = python_re_tools.python_re_tool_version("keystone")
    assert ver_res["version"] == "0.9.2"
    assert seen_scripts
    assert "importlib.metadata.version" in seen_scripts[-1]
    assert 'dist_name = "keystone-engine"' in seen_scripts[-1]
    assert "isinstance(raw_ver, str)" in seen_scripts[-1]


def test_ghidra_summary_cross_schema_fallbacks_and_bool_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ghidra_dir = tmp_path / "exports" / "windows" / "ghidra"
    ghidra_dir.mkdir(parents=True)
    summary_file = ghidra_dir / "cross-ghidra-summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "cross.exe", "image_base": "0x140000000"},
                "counts": {"functions": 2, "imports": 1, "strings": 1},
                "functions": [
                    {
                        "name": "beacon_fn",
                        "address": "0x140001000",
                        "size": 120,
                        "import_refs": [{"name": "WinHttpSendRequest", "libname": "winhttp.dll"}],
                        "string_refs": [{"value": "https://c2.example.invalid/gate"}],
                    }
                ],
                "imports": [{"name": "WinHttpSendRequest", "libname": "winhttp.dll", "reference_count": 2}],
                "strings": [{"value": "https://c2.example.invalid/gate", "address": "0x140003000"}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_dir)

    overview = ghidra_summary.ghidra_summary_overview(str(summary_file))
    assert overview["functions_total"] == 2
    assert overview["imports_total"] == 1
    assert overview["strings_total"] == 1

    detail = ghidra_summary.ghidra_summary_function_detail(str(summary_file), address="0x140001000")
    assert detail["function"] is not None
    assert detail["function"]["name"] == "beacon_fn"

    funcs = ghidra_summary.ghidra_summary_functions(str(summary_file), address="0x140001000")
    assert funcs["matches_total"] == 1

    imps = ghidra_summary.ghidra_summary_imports(str(summary_file), library="winhttp")
    assert imps["matches_total"] == 1

    strs = ghidra_summary.ghidra_summary_strings(str(summary_file), min_length=10)
    assert strs["matches_total"] == 1

    focus = ghidra_summary.ghidra_summary_call_focus(str(summary_file), min_body_size=32)
    assert focus["suggested_functions_total"] == 1
    assert focus["suggested_functions"][0]["entry"] == "0x140001000"

    with pytest.raises(ToolError, match="integer"):
        ghidra_summary.ghidra_summary_list(limit=True)
    with pytest.raises(ToolError, match="integer"):
        ghidra_summary.ghidra_summary_strings(str(summary_file), min_length=True)
    with pytest.raises(ToolError, match="integer"):
        ghidra_summary.ghidra_summary_call_focus(str(summary_file), limit=True)
    with pytest.raises(ToolError, match="integer"):
        mcp_audit.read_audit_tail(limit=True)


def test_pcap_wasm_native_formats_guards_and_fat_entitlements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import native_formats, pcap, wasm

    sample = tmp_path / "demo.bin"
    sample.write_bytes(b"\x00asm\x01\x00\x00\x00")
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)

    for res in (
        pcap.pcap_summary(str(sample), max_packets=True),
        pcap.pcap_summary(str(sample), max_packets=-1),
        pcap.pcap_summary(str(sample), display_filter="tcp\n-w evil"),
        pcap.pcap_extract_http(str(sample), max_rows=True),
        pcap.pcap_extract_http(str(sample), max_rows=0),
        wasm.wasm_info(str(sample), wat_bytes=True),
        wasm.wasm_info(str(sample), wat_bytes=-1),
    ):
        assert res["ok"] is False
        assert res["error"]["kind"] == "invalid_argument"

    with pytest.raises(ToolError, match="positive integer"):
        native_formats.diff_static_summaries("a.json", "b.json", max_items=True)
    with pytest.raises(ToolError, match="positive integer"):
        native_formats.diff_static_summaries("a.json", "b.json", max_items=0)

    ev_dir = tmp_path / "exports" / "evidence"
    ev_dir.mkdir(parents=True)
    monkeypatch.setattr(native_formats.evidence_ledger, "EVIDENCE_DIR", ev_dir)
    monkeypatch.setattr(
        native_formats,
        "inspect_macho_core",
        lambda _p: {
            "format": "macho_fat",
            "archs": ["arm64", "arm64e"],
            "sha256": "0" * 64,
            "primary": {"hardening": {}, "dangerous_entitlements": []},
            "slices": [
                {"hardening": {}, "dangerous_entitlements": []},
                {"hardening": {}, "dangerous_entitlements": ["com.apple.security.get-task-allow"]},
            ],
            "unknowns": [],
        },
    )
    tri = native_formats.triage_macho(str(sample))
    assert tri["dangerous_entitlements"] == ["com.apple.security.get-task-allow"]


def test_kb_crud_and_headless_bool_nul_and_schema_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from reverselab_mcp.tools import ghidra_headless, ida_headless, sample_crud, static_analysis, workspace_crud

    # 1. kb_read_file bool/NUL guards & kb_catalog malformed-entry resilience
    with pytest.raises(ToolError, match="integers"):
        web_ctf.kb_read_file("a.md", offset=True)
    with pytest.raises(ToolError, match="integers"):
        web_ctf.kb_read_file("a.md", max_chars=False)
    with pytest.raises(ToolError, match="NUL"):
        web_ctf.kb_read_file("a\x00b.md")

    kb_dir = tmp_path / "kb" / "demo" / "techniques"
    kb_dir.mkdir(parents=True)
    (kb_dir / "kb-index.json").write_text(
        json.dumps(
            {
                "version": "1",
                "entries": [
                    "non-dict-entry",
                    {"id": "planned-null", "files": None},
                    {"files": ["cat/article.md"]},
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(web_ctf, "KB_ROOTS", {"demo": kb_dir})
    cat = web_ctf.kb_catalog("demo")["boards"]["demo"]
    assert cat["planned_entries"] == ["planned-null"]
    assert cat["total_files"] == 1
    assert cat["categories"]["cat"]["entries"] == [""]

    # 2. sample_crud & workspace_crud guards
    with pytest.raises(ToolError, match="integer"):
        sample_crud.list_samples(limit=True)
    with pytest.raises(ToolError, match="NUL"):
        sample_crud._validate_name_component("a\x00b", "name")
    with pytest.raises(ToolError, match="NUL"):
        sample_crud._validate_subdir_segments("a\x00b")

    with pytest.raises(ToolError, match="integers"):
        workspace_crud.workspace_read_text("notes/a.md", max_chars=True)
    with pytest.raises(ToolError, match="integers"):
        workspace_crud.workspace_read_text("notes/a.md", offset=True)
    with pytest.raises(ToolError, match="NUL"):
        workspace_crud.workspace_read_text("notes/a\x00b.md")

    # 3. Headless static analysis bool guards
    with pytest.raises(ToolError, match="integer"):
        static_analysis.static_headless_analyze("sample.exe", function_limit=True)
    with pytest.raises(ToolError, match="integer"):
        ghidra_headless.ghidra_headless_analyze("sample.exe", process_timeout_seconds=True)
    with pytest.raises(ToolError, match="integer"):
        ida_headless.ida_headless_analyze("sample.exe", function_limit=True)

    # 4. ida_headless_analyze accepts uppercase target_sha256 fallback and leaves no .tmp.* files
    samples_dir = tmp_path / "samples"
    ida_proj = tmp_path / "projects" / "ida"
    ida_exp = tmp_path / "exports" / "windows" / "ida"
    samples_dir.mkdir(parents=True)
    ida_proj.mkdir(parents=True)
    ida_exp.mkdir(parents=True)
    sample = samples_dir / "demo.exe"
    sample_bytes = b"MZ" + b"\x00" * 64
    sample.write_bytes(sample_bytes)
    expected_sha = hashlib.sha256(sample_bytes).hexdigest().upper()

    fake_ida = tmp_path / "idat64.exe"
    fake_ida.write_bytes(b"MZ")
    fake_script = tmp_path / "export_summary.py"
    fake_script.write_text("# stub\n", encoding="utf-8")

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(ida_headless, "IDA_PROJECTS_DIR", ida_proj)
    monkeypatch.setattr(ida_headless, "IDA_EXPORTS_DIR", ida_exp)
    monkeypatch.setattr(ida_headless, "IDA_SCRIPT", fake_script)
    monkeypatch.setattr(ida_headless, "find_ida_executable", lambda: fake_ida)

    def _fake_ida_run(args: list[str], timeout: int = 1800) -> tuple[int, str, str]:
        script_arg = next(a for a in args if a.startswith("-S"))
        options_path = Path(script_arg.split('"')[3])
        opts = json.loads(options_path.read_text(encoding="utf-8"))
        out_path = Path(opts["output"])
        out_path.write_text(
            json.dumps(
                {
                    "run_id": opts["run_id"],
                    "target_sha256": expected_sha,
                    "program": {"name": "demo.exe"},
                    "functions": [],
                    "imports": [],
                    "strings": [],
                }
            ),
            encoding="utf-8",
        )
        return 0, "", ""

    monkeypatch.setattr(ida_headless, "run", _fake_ida_run)
    res = ida_headless.ida_headless_analyze(str(sample))
    assert res["status"] == "ok"
    assert Path(res["summary_path"]).is_file()
    assert list(ida_exp.glob("*.tmp.*")) == []


def test_procmon_crypto_yara_sigma_ioc_go_fallbacks_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_core.bench.fixtures import build_pe_dotnet_fixture
    from reverselab_mcp.tools import (
        _yara_rules,
        crypto_unpack,
        ioc_extract,
        procmon_filters,
        rea_bridge,
        sigma_stub,
        triage,
        yara_stub,
    )

    with pytest.raises(ToolError, match="integer"):
        triage.rizin_imports("x", limit=True)
    with pytest.raises(ToolError, match="integer"):
        triage.rizin_strings("x", limit=True)

    samples_dir = tmp_path / "samples"
    ghidra_dir = tmp_path / "exports" / "windows" / "ghidra"
    pm_dir = tmp_path / "scripts" / "windows" / "procmon"
    dbg_dir = tmp_path / "scripts" / "windows" / "debug"
    ioc_dir = tmp_path / "exports" / "windows" / "iocs"
    for d in (samples_dir, ghidra_dir, pm_dir, dbg_dir, ioc_dir):
        d.mkdir(parents=True)

    sample = samples_dir / "demo.exe"
    sample.write_bytes(build_pe_dotnet_fixture())
    summary_file = ghidra_dir / "demo-ghidra-summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "demo.exe", "image_base": "0x140000000"},
                "imports": [{"name": "WinHttpSendRequest", "namespace": "WINHTTP.DLL"}],
                "strings": [
                    {"value": "https://c2.invalid/gate"},
                    {"value": r"Software\Microsoft\Windows\CurrentVersion\Run"},
                ],
                "functions": [
                    {
                        "name": "decrypt_cfg",
                        "address": "0x140001500",
                        "body_size": 120,
                        "import_refs": [{"name": "BCryptDecrypt", "namespace": "bcrypt.dll"}],
                        "string_refs": [{"value": "aes key"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(triage, "RZ_BIN_EXE", tmp_path / "missing-rz-bin.exe")
    monkeypatch.setattr(procmon_filters, "PROCMON_FILTERS_DIR", pm_dir)
    monkeypatch.setattr(crypto_unpack, "DEBUG_SCRIPTS_DIR", dbg_dir)
    monkeypatch.setattr(crypto_unpack, "EXPORTS_ROOT", tmp_path / "exports")
    monkeypatch.setattr(crypto_unpack, "SCRIPTS_DIR", tmp_path / "scripts")
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", ioc_dir)
    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", ioc_dir)

    # procmon_filters falls back to inspect_pe_core and respects max_path_hints=0
    pm_res = procmon_filters.make_procmon_filters(
        sample_path=str(sample),
        summary_path=str(summary_file),
        max_path_hints=0,
    )
    assert "pe_inspect_fallback" in pm_res["import_source"]
    assert pm_res["path_hints"] == []
    with pytest.raises(ToolError, match="integer"):
        procmon_filters.make_procmon_filters(sample_path=str(sample), max_path_hints=True)

    # crypto_unpack falls back to inspect_pe_core, respects focus_limit=0, guards bool/mode, supports address fallback
    cu_res = crypto_unpack.make_pe_crypto_unpack_plan(
        sample_path=str(sample),
        summary_path=str(summary_file),
        include_frida=False,
        focus_limit=0,
    )
    assert "pe_inspect_fallback" in cu_res["import_source"]
    assert cu_res["focus_functions"] == []
    with pytest.raises(ToolError, match="integer"):
        crypto_unpack.make_pe_crypto_unpack_plan(sample_path=str(sample), focus_limit=True)
    with pytest.raises(ToolError, match="mode must be"):
        crypto_unpack.make_pe_crypto_unpack_plan(sample_path=str(sample), mode="invalid")

    dbg_path = crypto_unpack._x64dbg_script(
        "demo.exe",
        "crypto",
        ["BCryptDecrypt"],
        [{"name": "decrypt_cfg", "address": "0x140001500", "score": 90}],
        summary_path=str(summary_file),
    )
    assert "bp mod.main()+0x1500" in dbg_path.read_text(encoding="utf-8")

    # _yara_rules falls back from libname=None to namespace
    collected = _yara_rules._collect_imports(
        {"imports": [{"libname": None, "namespace": "KERNEL32.DLL", "name": "VirtualAlloc"}]},
        {},
    )
    assert collected == [{"library": "KERNEL32.DLL", "name": "VirtualAlloc"}]

    # Corrupt IOC JSON & bool guards in yara_stub / sigma_stub / ioc_extract / rea_bridge
    bad_ioc = ioc_dir / "bad.json"
    bad_ioc.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ToolError, match="integers"):
        yara_stub.make_yara_stub(ioc_json_path=str(bad_ioc), max_strings=True)
    with pytest.raises(ToolError, match="integers"):
        yara_stub.make_yara_stub(ioc_json_path=str(bad_ioc), max_imports=True)
    with pytest.raises(ToolError, match="invalid IOC JSON"):
        yara_stub.make_yara_stub(ioc_json_path=str(bad_ioc))
    with pytest.raises(ToolError, match="invalid IOC JSON"):
        sigma_stub.make_sigma_stub(ioc_json_path=str(bad_ioc))
    with pytest.raises(ToolError, match="invalid IOC JSON"):
        ioc_extract.refine_ioc_sources(str(bad_ioc))
    with pytest.raises(ToolError, match="integer"):
        rea_bridge.inspect_go_binary(str(sample), max_user_funcs=True)


def test_solve_crypto_aes_gcm_chacha20_hmac_sha384_and_skips_digest_carve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import hmac

    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools.unpack_intake import _solver

    aes_mod = pytest.importorskip("Crypto.Cipher.AES")
    chacha_mod = pytest.importorskip("Crypto.Cipher.ChaCha20")

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(_solver, "_unpack_exports_dir", lambda: tmp_path / "exports" / "unpack")
    monkeypatch.setattr(
        "reverselab_mcp.tools.unpack_intake._common.UNPACK_EXPORTS_DIR",
        tmp_path / "exports" / "unpack",
    )

    samples = tmp_path / "samples"
    samples.mkdir(parents=True, exist_ok=True)

    # 1. AES-GCM (raw nonce stream & authenticated ciphertext + 16-byte tag)
    aes_key = b"K" * 16
    nonce_12 = b"N" * 12
    pt = b"secret-gcm-payload-123456"
    ct_gcm, tag_gcm = aes_mod.new(aes_key, aes_mod.MODE_GCM, nonce=nonce_12).encrypt_and_digest(pt)
    gcm_cands, gcm_errs = _solver._crypto_transform_candidates(
        [aes_key], [nonce_12], [ct_gcm + tag_gcm], algorithm_hint="AES-GCM"
    )
    assert not gcm_errs
    assert any(c["label"] == "AES-GCM-tag" and bytes.fromhex(c["hex"]) == pt for c in gcm_cands)

    # 2. ChaCha20 (32-byte key + 12-byte nonce)
    cc_key = b"C" * 32
    cc_pt = b"chacha20-hello-world!"
    cc_ct = chacha_mod.new(key=cc_key, nonce=nonce_12).encrypt(cc_pt)
    cc_cands, cc_errs = _solver._crypto_transform_candidates(
        [cc_key], [nonce_12], [cc_ct], algorithm_hint="chacha20"
    )
    assert not cc_errs
    assert any(c["label"] == "ChaCha20" and bytes.fromhex(c["hex"]) == cc_pt for c in cc_cands)

    # 3. HMAC-SHA384 end-to-end with carve_matches=True skips carving short 48-byte digest
    hmac_key = b"hmac-384-key"
    hmac_msg = b"uid=7&action=verify"
    digest_384 = hmac.new(hmac_key, hmac_msg, hashlib.sha384).digest()
    trace_file = samples / "hmac384_trace.json"
    trace_file.write_text(
        json.dumps(
            {
                "messages": [
                    {"payload": {"buffer_role": "crypto_key", "algorithm_hint": "HmacSHA384"}, "data_hex": hmac_key.hex()},
                    {"payload": {"buffer_role": "crypto_input"}, "data_hex": hmac_msg.hex()},
                    {"payload": {"buffer_role": "crypto_output"}, "data_hex": digest_384.hex()},
                ]
            }
        ),
        encoding="utf-8",
    )
    solved = _solver.solve_crypto_from_evidence(str(trace_file), carve_matches=True)
    assert solved["match_count"] == 1
    assert solved["matches"][0]["label"] == "hmac-sha384"
    assert solved["materialized_outputs"]
    assert "carve" not in solved["materialized_outputs"][0]


def test_carve_elf_and_dll_replay_parity_and_ioc_fixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import hmac
    import subprocess
    import sys

    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import _ioc_engine
    from reverselab_mcp.tools.unpack_intake import _carve, _replay

    aes_mod = pytest.importorskip("Crypto.Cipher.AES")
    chacha_mod = pytest.importorskip("Crypto.Cipher.ChaCha20")

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(_carve, "_unpack_exports_dir", lambda: tmp_path / "exports" / "unpack")
    monkeypatch.setattr(_carve, "_unpacked_samples_dir", lambda: tmp_path / "samples" / "unpacked")
    monkeypatch.setattr(_replay, "_unpack_exports_dir", lambda: tmp_path / "exports" / "unpack")
    monkeypatch.setattr(_replay, "_scripts_dir", lambda: tmp_path / "scripts")
    samples = tmp_path / "samples"
    samples.mkdir(parents=True, exist_ok=True)

    # 1. Carve embedded ELF64 + PE DLL from synthetic memory dump
    elf_blob = bytearray(0x140)
    elf_blob[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", elf_blob, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", elf_blob, 64, 1, 5, 0, 0, 0, len(elf_blob), len(elf_blob), 0x1000)

    dll_blob = bytearray(0x200)
    dll_blob[:2] = b"MZ"
    struct.pack_into("<I", dll_blob, 0x3C, 0x80)
    dll_blob[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", dll_blob, 0x84, 0x8664, 0, 0, 0, 0, 0xF0, 0x2022)  # IMAGE_FILE_DLL
    struct.pack_into("<H", dll_blob, 0x98, 0x20B)
    struct.pack_into("<II", dll_blob, 0x98 + 56, 0x1000, 0x200)

    dump = samples / "mixed_dump.bin"
    dump.write_bytes(b"\x00" * 32 + bytes(elf_blob) + b"\x00" * 32 + bytes(dll_blob))
    carved = _carve.carve_payloads_from_dump(
        str(dump), output_subdir="mixed", import_to_samples=False, run_triage=True
    )
    by_kind = {c["kind"]: c for c in carved["candidates"]}
    assert set(by_kind) == {"elf", "pe"}
    assert by_kind["elf"]["carved_path"].endswith(".elf")
    assert by_kind["elf"]["triage"]["is_elf"] is True
    assert by_kind["pe"]["carved_path"].endswith(".dll")
    assert by_kind["pe"]["metadata"]["is_dll"] is True

    # 2. Replay scaffold parity (AES-GCM, ChaCha20, SHA-384, SHA-512, HMAC-SHA384)
    key32 = b"S" * 32
    nonce12 = b"N" * 12
    pt = b"replay-parity-secret!"
    gcm_ct, gcm_tag = aes_mod.new(key32, aes_mod.MODE_GCM, nonce=nonce12).encrypt_and_digest(pt)
    cc_ct = chacha_mod.new(key=key32, nonce=nonce12).encrypt(pt)
    hmac384 = hmac.new(key32, pt, hashlib.sha384).digest()
    trace = samples / "parity_trace.json"
    trace.write_text(
        json.dumps(
            {
                "messages": [
                    {"payload": {"buffer_role": "crypto_key", "algorithm_hint": "AES-GCM"}, "data_hex": key32.hex()},
                    {"payload": {"buffer_role": "crypto_iv"}, "data_hex": nonce12.hex()},
                    {"payload": {"buffer_role": "crypto_input"}, "data_hex": (gcm_ct + gcm_tag).hex()},
                    {"payload": {"buffer_role": "crypto_input"}, "data_hex": cc_ct.hex()},
                    {"payload": {"buffer_role": "crypto_input"}, "data_hex": pt.hex()},
                    {"payload": {"buffer_role": "crypto_output"}, "data_hex": pt.hex()},
                    {"payload": {"buffer_role": "crypto_output"}, "data_hex": hmac384.hex()},
                ]
            }
        ),
        encoding="utf-8",
    )
    rep = _replay.make_crypto_replay_scaffold(str(trace))
    script_path = Path(rep["script_path"])
    script_text = script_path.read_text(encoding="utf-8")
    compile(script_text, str(script_path), "exec")
    for token in ("AES-GCM-tag", "ChaCha20", "sha384", "sha512", "hmac-sha384", "hmac-sha512"):
        assert token in script_text
    proc = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True, check=True)
    assert "AES-GCM-tag MATCH" in proc.stdout
    assert "ChaCha20 MATCH" in proc.stdout
    assert "hmac-sha384 MATCH" in proc.stdout

    # 3. IOC engine fixes: libname=None, delay_imports, wss:// URL extraction
    entries, tags = _ioc_engine._extract_import_artifacts(
        {"imports": [{"libname": None, "namespace": "KERNEL32.DLL", "name": "VirtualAlloc"}]},
        {"pe_inspect": {"delay_imports": {"winhttp.dll": ["WinHttpSendRequest"]}}},
    )
    assert entries[0]["library"] == "KERNEL32.DLL"
    assert all(e["library"] != "None" for e in entries)
    assert any(e["library"] == "winhttp.dll" and e["name"] == "WinHttpSendRequest" for e in entries)
    assert "network" in tags

    found = _ioc_engine._extract_from_texts(
        [{"source_type": "summary_string", "source_ref": "0x1", "text": "wss://c2.example.invalid/beacon"}]
    )
    assert "wss://c2.example.invalid/beacon" in {i["value"] for i in found["urls"].values()}
    assert "c2.example.invalid" in {i["value"] for i in found["domains"].values()}


def test_phase19_ghidra_exact_match_compact_aob_md_escape_and_sigma_yaml_nums(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import _sigma_rules, mutations, patch_reports

    ghidra_dir = tmp_path / "exports" / "windows" / "ghidra"
    ghidra_dir.mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_dir)

    # 1. Corrupt summary JSON raises ToolError; exact name match beats substring; decompile_preview handled
    bad_summary = ghidra_dir / "bad-ghidra-summary.json"
    bad_summary.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ToolError, match="invalid summary JSON"):
        ghidra_summary.load_summary(str(bad_summary))

    good_summary = ghidra_dir / "exact-ghidra-summary.json"
    good_summary.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "demo.exe"},
                "functions": [
                    {
                        "name": "init_helper",
                        "entry": "0x140001000",
                        "decompile_preview": "void init_helper() { }",
                    },
                    {
                        "name": "init",
                        "entry": "0x140002000",
                        "decompile_preview": "int init() { return 1234567890; }",
                    },
                    {
                        "name": "str_decomp",
                        "entry": "0x140003000",
                        "decompile": "void str_decomp() { return; }",
                    },
                ],
                "imports": [],
                "strings": [],
            }
        ),
        encoding="utf-8",
    )
    detail = ghidra_summary.ghidra_summary_function_detail(
        str(good_summary), name="init", max_decompile_chars=12
    )
    assert detail["function"]["name"] == "init"
    assert detail["function"]["decompile_preview"] == "int init() {..."

    no_decomp = ghidra_summary.ghidra_summary_function_detail(
        str(good_summary), name="init", include_decompile=False
    )
    assert "decompile_preview" not in no_decomp["function"]

    str_decomp = ghidra_summary.ghidra_summary_function_detail(
        str(good_summary), name="str_decomp", max_decompile_chars=10
    )
    assert str_decomp["function"]["decompile"] == "void str_d..."

    # 2. Compact hex/AOB pattern parsing & search_pattern bool guard
    values, masks = mutations._parse_pattern("488B??90")
    assert values == [0x48, 0x8B, 0, 0x90]
    assert masks == [True, True, False, True]
    for bad_pat in ("909", "4?", "488G"):
        with pytest.raises(ToolError, match="invalid pattern token"):
            mutations._parse_pattern(bad_pat)

    blob = tmp_path / "sample.bin"
    blob.write_bytes(b"\x00\x48\x8B\xAA\x90\xFF")
    found_aob = mutations.search_pattern(str(blob), "488B??90")
    assert found_aob["matches_returned"] == 1
    assert found_aob["matches"][0]["offset"] == 1
    assert found_aob["matches"][0]["matched_bytes_hex"] == "488BAA90"
    with pytest.raises(ToolError, match="integer"):
        mutations.search_pattern(str(blob), "488B", max_matches=True)

    # 3. Patch report Markdown table cell escaping
    line = patch_reports._record_line(
        {
            "action": "patch_bytes",
            "operation_id": "op|1",
            "source_path": "a`b\nc.exe",
            "destination_path": "d\r\ne.exe",
            "offset": 16,
            "section": ".text|raw",
            "old_bytes_hex": "90",
            "new_bytes_hex": "CC",
        }
    )
    assert "\n" not in line
    assert "\r" not in line
    assert r"op\|1" in line
    assert "a'b c.exe" in line
    assert "d e.exe" in line
    assert r".text\|raw" in line

    # 4. Sigma YAML scalar quotes numeric-looking strings, keeps real numbers unquoted
    for raw_num in ("0123", "0x10", "1.5", "+42", "1e5"):
        assert _sigma_rules._yaml_scalar(raw_num) == json.dumps(raw_num)
    assert _sigma_rules._yaml_scalar(42) == "42"
    assert _sigma_rules._yaml_scalar(1.5) == "1.5"
    yaml_mod = pytest.importorskip("yaml")
    for raw_num in ("0123", "0x10", "1.5", "+42", "1e5"):
        rendered = f"val: {_sigma_rules._yaml_scalar(raw_num)}\n"
        assert yaml_mod.safe_load(rendered)["val"] == raw_num
    assert yaml_mod.safe_load(f"val: {_sigma_rules._yaml_scalar(42)}\n")["val"] == 42


def test_phase20_evidence_size_cap_triage_delay_imports_and_autopilot_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import re

    from reverselab_mcp import evidence_ledger
    from reverselab_mcp.tools import _triage_format, workflow
    from reverselab_mcp.tools.workflow import _autopilot

    # 1. evidence_ledger._load_source_data rejects oversized summaries
    big_summary = tmp_path / "exports" / "windows" / "ghidra" / "big-ghidra-summary.json"
    big_summary.parent.mkdir(parents=True, exist_ok=True)
    big_summary.write_text('{"functions":[],"imports":[],"strings":[]}', encoding="utf-8")
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", big_summary.parent)
    monkeypatch.setattr(evidence_ledger, "_MAX_SUMMARY_BYTES", 16)
    with pytest.raises(ToolError, match="exceeds max supported size"):
        evidence_ledger._load_source_data(str(big_summary))

    # 2. _pe_fallback_envelopes merges deduplicated delay_imports with delay_load=True
    pe_data = {
        "is_pe": True,
        "bits": 64,
        "arch": "x64",
        "imports_flat": [{"dll": "kernel32.dll", "name": "VirtualAlloc"}],
        "delay_imports": {
            "kernel32.dll": ["VirtualAlloc"],  # duplicate — must not repeat
            "winhttp.dll": ["WinHttpSendRequest"],
        },
    }
    envelopes = _triage_format._pe_fallback_envelopes(pe_data, tmp_path / "demo.exe")
    imps = envelopes["imports"]["stdout"]["imports"]
    assert len(imps) == 2
    assert imps[0] == {"libname": "kernel32.dll", "name": "VirtualAlloc"}
    assert imps[1] == {"libname": "winhttp.dll", "name": "WinHttpSendRequest", "delay_load": True}

    # 3. sample_autopilot_round guards corrupt JSON, bool max_actions, and writes atomic microsecond report
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(workflow, "DEBUG_SCRIPTS_DIR", tmp_path / "scripts" / "debug")

    bad_manifest = reports_dir / "bad-battleplan-1.json"
    bad_manifest.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ToolError, match="invalid battleplan manifest JSON"):
        _autopilot.sample_autopilot_round(str(bad_manifest))

    good_manifest = reports_dir / "demo-battleplan-1.json"
    good_manifest.write_text(
        json.dumps({"sample_path": str(tmp_path / "demo.exe"), "summary_path": "", "steps": {}}),
        encoding="utf-8",
    )
    with pytest.raises(ToolError, match="max_actions must be an integer"):
        _autopilot.sample_autopilot_round(str(good_manifest), max_actions=True)

    monkeypatch.setattr(_autopilot, "_execute_action", lambda action: {"status": "skipped"})
    res = _autopilot.sample_autopilot_round(str(good_manifest), max_actions=1, execute=True)
    report_path = Path(res["output_path"])
    assert report_path.is_file()
    assert re.search(r"-autopilot-\d{8}-\d{6}-\d{6}\.json$", report_path.name)
    assert list(reports_dir.glob("*.tmp.*")) == []


def test_phase22_unpack_buffers_cap_and_gcm_nonce_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp.tools.unpack_intake import _buffers, _parser, _solver

    aes_mod = pytest.importorskip("Crypto.Cipher.AES")

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(_solver, "_unpack_exports_dir", lambda: tmp_path / "exports" / "unpack")
    monkeypatch.setattr(
        "reverselab_mcp.tools.unpack_intake._common.UNPACK_EXPORTS_DIR",
        tmp_path / "exports" / "unpack",
    )

    samples = tmp_path / "samples"
    samples.mkdir(parents=True, exist_ok=True)

    # 1. Sidecar buffer size cap & bool max_buffers guard
    trace_json = samples / "trace.json"
    trace_json.write_text("{}", encoding="utf-8")
    sidecar = samples / "trace.buf0000.bin"
    sidecar.write_bytes(b"A" * 64)
    monkeypatch.setattr(_buffers, "MAX_UNPACK_SOURCE_BYTES", 32)
    with pytest.raises(ToolError, match="sidecar buffer exceeds max supported size"):
        _buffers._buffer_bytes({"data_file": "trace.buf0000.bin"}, trace_json, {})
    with pytest.raises(ToolError, match="max_buffers must be an integer"):
        _buffers.extract_frida_buffers(str(trace_json), max_buffers=True)

    # 2. _crypto_evidence_from_messages extracts nonce_hex, nonce_hex_preview & crypto_nonce
    nonce_12 = b"\x11" * 12
    ev = _parser._crypto_evidence_from_messages(
        [
            {"payload": {"event": "Cipher.init", "algorithm_hint": "AES-GCM", "nonce_hex": nonce_12.hex()}},
            {"payload": {"event": "GCMParameterSpec", "nonce_hex_preview": (b"\x22" * 12).hex()}},
            {"payload": {"buffer_role": "crypto_nonce"}, "data_hex": (b"\x33" * 12).hex()},
        ]
    )
    iv_hexes = {item["hex"] for item in ev["ivs"]}
    assert {nonce_12.hex(), (b"\x22" * 12).hex(), (b"\x33" * 12).hex()} <= iv_hexes

    # 3. End-to-end JSONL AES-GCM solve using flat nonce_hex field
    key16 = b"G" * 16
    pt = b"gcm-jsonl-nonce-secret!"
    ct, tag = aes_mod.new(key16, aes_mod.MODE_GCM, nonce=nonce_12).encrypt_and_digest(pt)
    jsonl_file = samples / "gcm_trace.jsonl"
    jsonl_file.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "event": "GCMParameterSpec",
                        "algorithm_hint": "AES-GCM",
                        "key_hex": key16.hex(),
                        "nonce_hex": nonce_12.hex(),
                    }
                ),
                json.dumps(
                    {
                        "event": "Cipher.doFinal",
                        "algorithm_hint": "AES-GCM",
                        "input_hex": (ct + tag).hex(),
                        "output_hex": pt.hex(),
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    solved = _solver.solve_crypto_from_evidence(str(jsonl_file), carve_matches=False)
    assert solved["match_count"] >= 1
    assert any(m["label"] == "AES-GCM-tag" for m in solved["matches"])

    # 4. parse_android_crypto_unpack_result captures GCMParameterSpec in key_iv
    parsed = _parser.parse_android_crypto_unpack_result(str(jsonl_file))
    assert any(item.get("event") == "GCMParameterSpec" for item in parsed["key_iv"])


def test_phase23_pe_fallback_delay_imports_notes_cross_schema_and_rizin_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reverselab_mcp.tools import (
        analysis_notes,
        crypto_unpack,
        debug_scripts,
        procmon_filters,
        rizin_write,
        triage,
    )

    samples_dir = tmp_path / "samples"
    ghidra_dir = tmp_path / "exports" / "windows" / "ghidra"
    pm_dir = tmp_path / "scripts" / "windows" / "procmon"
    dbg_dir = tmp_path / "scripts" / "windows" / "debug"
    notes_dir = tmp_path / "notes"
    patches_dir = tmp_path / "patches"
    for d in (samples_dir, ghidra_dir, pm_dir, dbg_dir, notes_dir, patches_dir):
        d.mkdir(parents=True, exist_ok=True)

    sample = samples_dir / "delay_demo.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(mcp_paths, "PATCHES_DIR", patches_dir)
    monkeypatch.setattr(ghidra_summary, "GHIDRA_EXPORTS_DIR", ghidra_dir)
    monkeypatch.setattr(triage, "RZ_BIN_EXE", tmp_path / "missing-rz-bin.exe")
    monkeypatch.setattr(procmon_filters, "PROCMON_FILTERS_DIR", pm_dir)
    monkeypatch.setattr(debug_scripts, "DEBUG_SCRIPTS_DIR", dbg_dir)
    monkeypatch.setattr(crypto_unpack, "DEBUG_SCRIPTS_DIR", dbg_dir)
    monkeypatch.setattr(crypto_unpack, "EXPORTS_ROOT", tmp_path / "exports")
    monkeypatch.setattr(crypto_unpack, "SCRIPTS_DIR", tmp_path / "scripts")
    monkeypatch.setattr(analysis_notes, "NOTES_DIR", notes_dir)
    monkeypatch.setattr(rizin_write, "PATCHES_DIR", patches_dir)

    fake_pe = {
        "is_pe": True,
        "bits": 64,
        "arch": "x64",
        "imports_flat": [],
        "delay_imports": {
            "winhttp.dll": ["WinHttpSendRequest"],
            "bcrypt.dll": ["BCryptDecrypt"],
        },
        "sections": [
            {
                "name": ".text|raw",
                "raw_offset_hex": "0x400",
                "virtual_address_hex": "0x1000",
                "raw_size": 512,
                "virtual_size": 512,
                "perm": "r-x",
                "flags": ["CODE"],
                "entropy": 5.5,
            }
        ],
        "strings": ["https://c2.example.invalid"],
    }
    monkeypatch.setattr(debug_scripts, "inspect_pe_core", lambda _p: fake_pe)
    monkeypatch.setattr(procmon_filters, "inspect_pe_core", lambda _p: fake_pe)
    monkeypatch.setattr(crypto_unpack, "inspect_pe_core", lambda _p: fake_pe)
    monkeypatch.setattr(triage, "inspect_pe_core", lambda _p: fake_pe)

    # 1. debug_scripts falls back to inspect_pe_core and includes delay_imports
    dbg_res = debug_scripts.make_x64dbg_breakpoint_script(
        sample_path=str(sample), presets="network"
    )
    assert "pe_inspect_fallback" in dbg_res["import_source"]
    assert any(bp["api"] == "WinHttpSendRequest" for bp in dbg_res["api_breakpoints"])

    # 2. procmon_filters infers network preset from delay_imports via pe_inspect_fallback
    pm_res = procmon_filters.make_procmon_filters(sample_path=str(sample))
    assert "pe_inspect_fallback" in pm_res["import_source"]
    assert "network" in pm_res["effective_presets"]

    # 3. crypto_unpack discovers BCryptDecrypt from delay_imports via pe_inspect_fallback
    cu_res = crypto_unpack.make_pe_crypto_unpack_plan(
        sample_path=str(sample), mode="crypto", include_frida=False
    )
    assert "pe_inspect_fallback" in cu_res["import_source"]
    assert "BCryptDecrypt" in cu_res["imported_crypto_apis"]

    # 4. analysis_notes bool guards, cross-schema counts/address/size, libname=None, MD escaping
    with pytest.raises(ToolError, match="integers"):
        analysis_notes.triage_to_notes(str(sample), max_functions=True)
    with pytest.raises(ToolError, match="integers"):
        analysis_notes.triage_to_notes(str(sample), max_imports=True)
    with pytest.raises(ToolError, match="integers"):
        analysis_notes.triage_to_notes(str(sample), max_strings=True)

    summary_file = ghidra_dir / "notes-ghidra-summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "export_schema": "reverselab-ghidra-summary-v2",
                "program": {"name": "delay_demo.exe", "image_base": "0x140000000"},
                "counts": {"functions": 7, "imports": 3, "strings": 4},
                "functions": [
                    {
                        "name": "fn|a`b\nc",
                        "address": "0x140001234",
                        "size": 88,
                    }
                ],
                "imports": [
                    {"libname": None, "namespace": "KERNEL32.DLL", "name": "VirtualAlloc"}
                ],
                "strings": [{"value": "hello_world"}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(triage, "DIEC_EXE", tmp_path / "missing-diec.exe")
    note_res = analysis_notes.triage_to_notes(
        str(sample), summary_path=str(summary_file), overwrite=True
    )
    note_text = Path(note_res["note_path"]).read_text(encoding="utf-8")
    assert "Ghidra functions total: `7`" in note_text
    assert "Ghidra imports total: `3`" in note_text
    assert "Ghidra strings total: `4`" in note_text
    assert "Body Size: `88`" in note_text
    assert "`0x140001234`" in note_text
    assert r".text\|raw" in note_text
    assert r"fn\|a'b c" in note_text
    assert "None!" not in note_text

    # 5. rizin_write timeout/offset guards and directory destination rejection
    with pytest.raises(ToolError, match="positive integer"):
        rizin_write.rizin_write_bytes(str(sample), offset=0, new_bytes_hex="90", timeout=True)
    with pytest.raises(ToolError, match="positive integer"):
        rizin_write.rizin_write_bytes(str(sample), offset=0, new_bytes_hex="90", timeout=0)

    asm_called = []
    monkeypatch.setattr(rizin_write, "rizin_assemble_bytes", lambda **_kw: asm_called.append(1) or {})
    with pytest.raises(ToolError, match="non-negative integer"):
        rizin_write.rizin_assemble_patch(str(sample), offset=True, assembly="nop")
    with pytest.raises(ToolError, match="positive integer"):
        rizin_write.rizin_assemble_patch(str(sample), offset=0, assembly="nop", timeout=True)
    assert asm_called == []

    dest_dir = patches_dir / "existing_dir"
    dest_dir.mkdir(parents=True, exist_ok=True)
    with pytest.raises(ToolError, match="destination must be a file path"):
        rizin_write._resolve_write_destination(sample, str(dest_dir), "", overwrite=True)
