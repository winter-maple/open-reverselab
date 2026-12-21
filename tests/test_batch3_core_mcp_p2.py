"""Batch 3A regression tests for Core & MCP P2 quality and boundary hardening."""

from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

from reverselab_core import electron_inspect, toolchain  # noqa: E402
from reverselab_mcp import error_projection, paths as mcp_paths  # noqa: E402
from reverselab_mcp.effects import EFFECTS, annotation_flags  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    analysis_notes,
    patch_reports,
    sample_crud,
    web_ctf,
    workflow,
    workspace_crud,
)
from reverselab_mcp.tools.android_mumu import _apps, _exec, _paths as android_paths, _transfer  # noqa: E402
from reverselab_mcp.tools.unpack_intake import _common as unpack_common, _replay as unpack_replay, _solver as unpack_solver  # noqa: E402


# ── Group 1: error_projection.py coverage ──


@pytest.mark.parametrize(
    "message,expected_category",
    [
        (
            "IDA Pro not found; set REVERSELAB_IDA_EXE to idat/ida, or set IDA_HOME.",
            "missing_dependency",
        ),
        ("IDA summary exporter missing: scripts/_shared/ida/export_summary.py", "missing_dependency"),
        (
            "Burp Suite JAR not found under tools/ctf-website/burp. Download from PortSwigger.",
            "missing_dependency",
        ),
        (
            "refusing forbidden extra_args flag '--script' for x64dbg; only allowlisted flags are permitted",
            "out_of_bounds",
        ),
        (
            "refusing forbidden Burp extra_args flag '--evil'",
            "out_of_bounds",
        ),
        ("HTTP Error 404: Not Found", "unavailable"),
        ("HTTP Error 503: Service Unavailable", "unavailable"),
        ("<urlopen error [Errno 11001] getaddrinfo failed>", "unavailable"),
        ("timeout after 120s", "execution_failure"),
        ("exceeded 30s", "execution_failure"),
        ("ghidra summary run_id mismatch (expected a, got b)", "execution_failure"),
        ("host python returned non-JSON output: oops", "execution_failure"),
        ("mumu shell pull output was truncated by runner output limit", "execution_failure"),
        ("not a PE/MZ file: sample.bin", "unsupported_target"),
        ("PE optional header is truncated: sample.exe", "unsupported_target"),
        ("mumu-cli is Windows-only; use adb with an explicit serial on macOS/Linux.", "unsupported_target"),
        ("x64dbg is supported on Windows, not on Linux.", "unsupported_target"),
        ("Facet 'missing' not found in evidence ev_demo_1234. Available facets: ['functions']", "invalid_input"),
        ("no static summary found under: exports/windows/ghidra or exports/windows/ida", "invalid_input"),
        ("no battleplan manifest found under reports", "invalid_input"),
        ("cannot parse extra_args: No closing quotation", "invalid_input"),
        ("Cannot resolve board for 'foo.md'. Specify board: ctf-website", "invalid_input"),
        ("patch exceeds file size: offset=4, length=8, size=4", "invalid_input"),
        ("RVA is not mapped to file bytes: 0x9000", "invalid_input"),
        ("VA 0x1000 is below image base 0x400000", "invalid_input"),
        ("file too large for workspace_read_text (999 bytes > max 100 bytes): notes/a.md", "invalid_input"),
        ("source and destination resolve to the same file: patches/a.bin", "conflict"),
        ("sample is already in quarantine", "conflict"),
    ],
)
def test_error_projection_classifies_high_frequency_errors(message: str, expected_category: str) -> None:
    detail = error_projection.project(ToolError(message), message)
    assert detail["category"] == expected_category, f"{message!r} -> {detail}"
    assert detail["remediation"].strip()


def test_error_projection_classifies_timeout_exception_and_keeps_internal_error() -> None:
    assert error_projection.classify(subprocess.TimeoutExpired(["cmd"], 5)) == "execution_failure"
    assert error_projection.classify(AssertionError("unexpected bug")) == "internal_error"


# ── Group 2: android_mumu/_exec.py & _transfer.py ──


def test_exec_shell_as_root_propagates_nonzero_exit_without_mumu_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    mumu_called = {"count": 0}
    adb_calls: list[list[str]] = []

    def fake_adb(args: list[str], serial: str = "", timeout: int = 60, check: bool = True) -> tuple[int, str, str]:
        adb_calls.append(args)
        return 2, "", "tar: missing directory"

    def fake_mumu(*_a: Any, **_kw: Any) -> tuple[int, str, str]:
        mumu_called["count"] += 1
        return 0, "", ""

    monkeypatch.setattr(_exec, "_adb", fake_adb)
    monkeypatch.setattr(_exec, "_mumu_cli", fake_mumu)
    monkeypatch.setattr(_exec, "_is_default_mumu_serial", lambda _s: True)
    monkeypatch.setattr(_exec, "_serial", lambda s="": s or "127.0.0.1:16384")

    with pytest.raises(ToolError, match="returncode=2") as exc_info:
        _exec._shell("tar -czf /sdcard/x.tgz /nope", serial="", as_root=True)
    assert "tar: missing directory" in str(exc_info.value)
    assert error_projection.classify(exc_info.value) == "execution_failure"
    assert mumu_called["count"] == 0
    assert len(adb_calls) == 1

    # check=False returns the real non-zero returncode cleanly
    res = _exec._shell("test -e /missing", serial="", as_root=True, check=False)
    assert res["returncode"] == 2
    assert res["as_root"] is True


def test_transfer_push_quotes_parent_dir_without_subshell_and_archive_propagates_tar_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "payload.bin"
    source.write_bytes(b"HELLO")
    captured_cmds: list[str] = []

    def fake_mumu(args: list[str], timeout: int = 30, check: bool = True) -> tuple[int, str, str]:
        captured_cmds.append(args[args.index("--cmd") + 1])
        return 0, "", ""

    monkeypatch.setattr(_transfer, "_mumu_vmindex", lambda: "0")
    monkeypatch.setattr(_transfer, "_mumu_cli", fake_mumu)

    remote = "/sdcard/My Files/$(id)/out.bin"
    _transfer._push_via_mumu_shell(source, remote, timeout=60)

    setup_cmd = captured_cmds[0]
    assert "$(dirname" not in setup_cmd
    assert "/sdcard/My Files/$(id)" in setup_cmd
    # Parent dir must be single-quoted inside su -c '...'
    assert "mkdir -p '\\''/sdcard/My Files/$(id)'\\''" in setup_cmd

    # _archive_remote_dir must propagate tar failure and still attempt rm -f cleanup
    shell_log: list[tuple[str, bool]] = []

    def fake_shell(command: str, serial: str = "", as_root: bool = False, timeout: int = 30, check: bool = True) -> dict[str, Any]:
        shell_log.append((command, check))
        if command.startswith("tar -czf"):
            raise ToolError("root shell command failed: returncode=1; stderr=tar failed")
        return {"returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(_transfer, "_shell", fake_shell)
    with pytest.raises(ToolError, match="returncode=1"):
        _transfer._archive_remote_dir("/data/data/com.demo.app/", tmp_path / "out.tgz")
    assert any(cmd.startswith("tar -czf") and "-C '/data/data' 'com.demo.app'" in cmd for cmd, _ in shell_log)
    assert shell_log[-1][0].startswith("rm -f") and shell_log[-1][1] is False

    # Archiving "/" must be rejected
    with pytest.raises(ToolError, match="refusing to archive"):
        _transfer._archive_remote_dir("/", tmp_path / "root.tgz")


# ── Group 3: Bounded reads & ASAR collision handling ──


def _build_raw_asar(header_dict: dict[str, Any], payload: bytes) -> bytes:
    header_json = json.dumps(header_dict).encode("utf-8")
    json_len = len(header_json)
    return struct.pack("<IIII", 4, json_len + 8, json_len + 4, json_len) + header_json + payload


def test_asar_header_cap_and_file_dir_collision_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Oversized ASAR header is rejected before reading header bytes
    big_header = _build_raw_asar({"files": {"a.js": {"size": 2, "offset": "0"}, "pad": {"size": 0, "offset": "0"}}}, b"hi")
    big_asar = tmp_path / "big_header.asar"
    big_asar.write_bytes(big_header)

    monkeypatch.setattr(electron_inspect, "MAX_ASAR_HEADER_BYTES", 16)
    archive = electron_inspect.AsarArchive(str(big_asar))
    with pytest.raises(ValueError, match="exceeds maximum allowed limit"):
        archive.load()

    # Restore default header limit for collision tests
    monkeypatch.setattr(electron_inspect, "MAX_ASAR_HEADER_BYTES", 32 * 1024 * 1024)

    # 2. File-vs-directory collision ("foo" file extracted before "foo/bar.js") must not crash with FileExistsError
    collision_header = {
        "files": {
            "foo": {"size": 4, "offset": "0"},
            "foo/bar.js": {"size": 4, "offset": "0"},
            "ok.js": {"size": 4, "offset": "0"},
        }
    }
    collision_asar = tmp_path / "collision.asar"
    collision_asar.write_bytes(_build_raw_asar(collision_header, b"TEST"))

    col_archive = electron_inspect.AsarArchive(str(collision_asar))
    col_archive.load()
    dest = tmp_path / "extracted"
    extracted_count = col_archive.extract_all(str(dest))
    assert extracted_count == 2
    assert (dest / "foo").read_bytes() == b"TEST"
    assert (dest / "ok.js").read_bytes() == b"TEST"

    # 3. inspect_electron_app handles extract_to colliding with an existing file gracefully
    existing_file = tmp_path / "not_a_dir"
    existing_file.write_text("blocker", encoding="utf-8")
    res = electron_inspect.inspect_electron_app(str(collision_asar), extract_to=str(existing_file))
    assert "error" in res and "Failed to extract ASAR archive" in res["error"]

    # 4. Oversized package.json inside ASAR is skipped instead of read unboundedly
    pkg_payload = json.dumps({"name": "huge", "pad": "x" * 200}).encode("utf-8")
    pkg_asar = tmp_path / "huge_pkg.asar"
    pkg_asar.write_bytes(
        _build_raw_asar({"files": {"package.json": {"size": len(pkg_payload), "offset": "0"}}}, pkg_payload)
    )
    monkeypatch.setattr(electron_inspect, "MAX_SCAN_FILE_BYTES", 64)
    res_pkg = electron_inspect.inspect_electron_app(str(pkg_asar))
    assert res_pkg["is_electron"] is True
    assert res_pkg["metadata"] == {}


def test_workspace_crud_and_unpack_common_enforce_max_read_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    notes_dir = tmp_path / "notes"
    samples_dir = tmp_path / "samples"
    notes_dir.mkdir()
    samples_dir.mkdir()

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [notes_dir])
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", tmp_path / "scripts")
    monkeypatch.setattr(workspace_crud, "MAX_WORKSPACE_TEXT_BYTES", 64)

    big_note = notes_dir / "huge.md"
    big_note.write_text("A" * 128, encoding="utf-8")
    with pytest.raises(ToolError, match="file too large") as read_exc:
        workspace_crud.workspace_read_text(str(big_note))
    assert error_projection.classify(read_exc.value) == "invalid_input"

    with pytest.raises(ToolError, match="file too large"):
        workspace_crud.workspace_write_text(str(big_note), "more", mode="append")

    # Replace mode does not need to load the huge old file into memory
    replaced = workspace_crud.workspace_write_text(str(big_note), "small", mode="replace", overwrite=True)
    assert replaced["size_after"] == 5
    assert workspace_crud.workspace_read_text(str(big_note))["content"] == "small"

    # unpack_intake/_common._read_source and _load_json caps
    big_bin = samples_dir / "dump.bin"
    big_bin.write_bytes(b"\x90" * 128)
    big_json = samples_dir / "frida.json"
    big_json.write_text(json.dumps({"data": "x" * 128}), encoding="utf-8")

    monkeypatch.setattr(unpack_common, "MAX_UNPACK_SOURCE_BYTES", 64)
    monkeypatch.setattr(unpack_common, "MAX_UNPACK_JSON_BYTES", 64)
    with pytest.raises(ToolError, match="file too large"):
        unpack_common._read_source(str(big_bin))
    with pytest.raises(ToolError, match="file too large"):
        unpack_common._load_json(str(big_json))


# ── Group 4: paths.py & 5 sibling output resolvers ──


def test_is_relative_to_catches_oserror_and_runtimeerror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_root = tmp_path / "lab-data"
    data_root.mkdir()
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path / "repo")
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", data_root)

    orig_resolve = Path.resolve

    def flaky_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "loop_target":
            raise RuntimeError("Symlink loop")
        if self.name == "os_err_target":
            raise OSError("WinError 448")
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", flaky_resolve)
    assert mcp_paths.is_relative_to(tmp_path / "loop_target", tmp_path / "repo" / "samples") is False
    assert mcp_paths.is_relative_to(tmp_path / "os_err_target", tmp_path / "repo" / "samples") is False


def test_all_output_resolvers_reject_root_directory_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    patches_dir = tmp_path / "patches"
    notes_dir = tmp_path / "notes"
    reports_dir = tmp_path / "reports"
    android_dir = tmp_path / "exports" / "android"
    scripts_dir = tmp_path / "scripts"
    replay_dir = scripts_dir / "crypto_replay"
    samples_dir = tmp_path / "samples"
    for d in (patches_dir, notes_dir, reports_dir, android_dir, replay_dir, samples_dir):
        d.mkdir(parents=True)

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(mcp_paths, "PATCHES_DIR", patches_dir)
    monkeypatch.setattr(analysis_notes, "NOTES_DIR", notes_dir)
    monkeypatch.setattr(patch_reports, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(workflow, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(android_paths, "ANDROID_EXPORTS_DIR", android_dir)
    monkeypatch.setattr(_apps, "ANDROID_EXPORTS_DIR", android_dir)
    monkeypatch.setattr(_transfer, "ANDROID_EXPORTS_DIR", android_dir)

    # 1. paths.resolve_patch_output("patches")
    with pytest.raises(ToolError, match="refusing to write") as e1:
        mcp_paths.resolve_patch_output("patches")
    assert error_projection.classify(e1.value) == "out_of_bounds"

    # 2. analysis_notes._resolve_output_path("notes", ...)
    with pytest.raises(ToolError, match="refusing to write") as e2:
        analysis_notes._resolve_output_path(str(notes_dir), "demo.exe", overwrite=True)
    assert error_projection.classify(e2.value) == "out_of_bounds"

    # 3. patch_reports.generate_patch_report(output_path="reports")
    monkeypatch.setattr(patch_reports, "read_audit_records", lambda: [])
    with pytest.raises(ToolError, match="refusing to write") as e3:
        patch_reports.generate_patch_report(output_path=str(reports_dir))
    assert error_projection.classify(e3.value) == "out_of_bounds"

    # 4. workflow._write_battleplan_report(..., output_path="reports")
    with pytest.raises(ToolError, match="refusing to write") as e4:
        workflow._write_battleplan_report("demo.exe", {}, output_path=str(reports_dir))
    assert error_projection.classify(e4.value) == "out_of_bounds"

    # 5. android_mumu output resolvers (_android_output_path, _app_output_path, screenshot, pull)
    with pytest.raises(ToolError, match="refusing to write"):
        android_paths._android_output_path(str(android_dir), "pref", ".txt")
    with pytest.raises(ToolError, match="refusing to write"):
        android_paths._app_output_path("com.demo.app", "logs", "pref", ".txt", output_path=str(android_dir))

    monkeypatch.setattr(_apps, "_serial", lambda s="": "127.0.0.1:16384")
    monkeypatch.setattr(_apps, "_shell", lambda *_a, **_kw: {"returncode": 0, "stdout": "", "stderr": ""})
    with pytest.raises(ToolError, match="refusing to write"):
        _apps.android_capture_screenshot(output_path=str(android_dir))

    monkeypatch.setattr(_transfer, "_serial", lambda s="": "127.0.0.1:16384")
    with pytest.raises(ToolError, match="refusing to write"):
        _transfer.android_pull_file("/sdcard/a.bin", output_path=str(android_dir))

    # 6. unpack_intake._replay.make_crypto_replay_scaffold(..., output_path=crypto_replay root)
    frida_json = samples_dir / "frida.json"
    frida_json.write_text(json.dumps({"messages": []}), encoding="utf-8")
    monkeypatch.setattr(unpack_replay, "_scripts_dir", lambda: scripts_dir)
    monkeypatch.setattr(unpack_replay, "_unpack_exports_dir", lambda: tmp_path / "exports" / "unpack")
    with pytest.raises(ToolError, match="refusing to write") as e6:
        unpack_replay.make_crypto_replay_scaffold(str(frida_json), output_path=str(replay_dir))
    assert error_projection.classify(e6.value) == "out_of_bounds"


# ── Group 5: reverselab_core/toolchain.py resilient scandir glob ──


def test_toolchain_resilient_glob_isolates_broken_sibling_and_preserves_valid_junctions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    common_dir = tmp_path / "tools" / "common"
    good_dir = common_dir / "ghidra_12.2_PUBLIC"
    broken_dir = common_dir / "ghidra_99.0_PUBLIC"
    (good_dir / "support").mkdir(parents=True)
    (good_dir / "support" / "analyzeHeadless.bat").write_text("", encoding="utf-8")
    broken_dir.mkdir(parents=True)

    # Simulate WinError 448 on broken_dir while good_dir remains healthy
    orig_exists = Path.exists

    def flaky_exists(self: Path) -> bool:
        if self.name == "ghidra_99.0_PUBLIC":
            raise OSError("WinError 448 untrusted mount point")
        return orig_exists(self)

    monkeypatch.setattr(Path, "exists", flaky_exists)

    found = toolchain.find_glob_entry(common_dir, "ghidra_*_PUBLIC", "Ghidra", reverse=True)
    assert found == good_dir

    found_first = toolchain.find_first_glob_entry(
        common_dir, ("ghidra_*_PUBLIC",), "Ghidra", reverse=True
    )
    assert found_first == good_dir

    # Also test per-entry OSError raised directly from scandir iterator
    class _BrokenEntry:
        @property
        def name(self) -> str:
            raise OSError("corrupt dir entry")

        @property
        def path(self) -> str:
            raise OSError("corrupt dir entry")

    class _GoodEntry:
        def __init__(self, target: Path) -> None:
            self.name = target.name
            self.path = str(target)

    class _FakeScanDir:
        def __init__(self, items: list[Any]) -> None:
            self._it = iter(items)

        def __enter__(self) -> Any:
            return self._it

        def __exit__(self, *_a: Any) -> bool:
            return False

    monkeypatch.setattr(
        toolchain.os,
        "scandir",
        lambda _p: _FakeScanDir([_BrokenEntry(), _GoodEntry(good_dir)]),
    )
    assert toolchain._resilient_glob(common_dir, "ghidra_*_PUBLIC") == [good_dir]


def test_toolchain_live_junction_discovery_preserves_local_tools() -> None:
    """Verify valid tool junctions in repo root (if present on this host) are still discovered."""
    if not (ROOT / "tools" / "common").exists():
        pytest.skip("local tools/common not present in this checkout")
    gh_root, _gh_bat = toolchain.find_ghidra(ROOT)
    if any((ROOT / "tools" / "common").iterdir()):
        # If a real ghidra_*_PUBLIC directory/junction exists locally, find_ghidra must not fall back to placeholder
        real_ghidra = [
            p for p in toolchain._resilient_glob(ROOT / "tools" / "common", "ghidra_*_PUBLIC")
        ]
        if real_ghidra:
            assert "placeholder" not in gh_root.name


# ── Group 6: Core/MCP P2 details ──


def test_effects_mark_overwrite_capable_tools_as_may_discard_data() -> None:
    for tool_name in ("triage_to_notes", "rename_sample", "copy_sample"):
        assert EFFECTS[tool_name].get("may_discard_data") is True, tool_name
        assert annotation_flags(tool_name)["destructiveHint"] is True, tool_name


def test_web_ctf_posix_wrapper_ignores_user_login_shell_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "missing" / "sqlmap.py"
    wrapper_bat = tmp_path / "bin" / "sqlmap.bat"
    wrapper_sh = tmp_path / "bin" / "sqlmap.sh"
    wrapper_sh.parent.mkdir(parents=True)
    wrapper_sh.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    monkeypatch.setitem(web_ctf._CTF_TOOL_MAP, "test_sh_tool", {"script": script, "wrapper": wrapper_bat})
    monkeypatch.setattr(web_ctf, "_wrapper_candidates", lambda _p: [wrapper_sh])
    monkeypatch.setattr(web_ctf.os, "access", lambda _p, _m: False)
    monkeypatch.setenv("SHELL", "/usr/bin/fish")

    cmd, meta = web_ctf._tool_command("test_sh_tool")
    assert cmd is not None
    assert cmd[0] != "/usr/bin/fish"
    assert "fish" not in cmd[0].lower()
    assert cmd[1] == str(wrapper_sh)
    assert "POSIX wrapper" in meta["warning"]


def test_solver_skips_degenerate_3des_keys_and_deduplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    des3_mod = pytest.importorskip("Crypto.Cipher.DES3")

    new_calls = {"count": 0}
    orig_new = des3_mod.new

    def spy_new(key: bytes, mode: int, *args: Any, **kwargs: Any) -> Any:
        new_calls["count"] += 1
        return orig_new(key, mode, *args, **kwargs)

    monkeypatch.setattr(des3_mod, "new", spy_new)

    # 64 degenerate 24-byte keys (including duplicates) + 8 inputs + 8 8-byte IVs
    degen_keys = [b"\x00" * 24] * 32 + [bytes([i]) * 24 for i in range(1, 33)]
    ivs = [bytes([i]) * 8 for i in range(8)]
    inputs = [bytes([i]) * 16 for i in range(8)]

    cands, errs = unpack_solver._crypto_transform_candidates(degen_keys, ivs, inputs)
    # DES3.new must NEVER be called for degenerate keys (pre-validated once per unique key)
    assert new_calls["count"] == 0
    # Errors are bounded to at most 1 per unique degenerate key (never 64*64*65*2)
    assert 1 <= len(errs) <= 33
    assert all("3DES skipped degenerate key" in e for e in errs)
    # AES-192 / ARC4 still produced candidates for those 24-byte keys
    assert any(c["label"].startswith("AES-") or c["label"] == "ARC4" for c in cands)

    # Also test duplicate degenerate keys with single input (never hits candidate cap)
    _cands2, errs2 = unpack_solver._crypto_transform_candidates([b"\x00" * 24] * 64, ivs, [b"12345678"])
    assert new_calls["count"] == 0
    assert len(errs2) == 1

    # Valid non-degenerate 3DES key still decrypts accurately
    valid_key = b"0123456789abcdefFEDCBA98"
    pt = b"ABCDEFGH"
    ct = orig_new(valid_key, des3_mod.MODE_ECB).encrypt(pt)
    valid_cands, valid_errs = unpack_solver._crypto_transform_candidates([valid_key], [], [ct])
    assert not valid_errs
    assert any(c["label"] == "3DES-ECB" and bytes.fromhex(c["hex"]) == pt for c in valid_cands)


def test_list_samples_subdir_traversal_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    samples_dir = tmp_path / "samples"
    samples_dir.mkdir()
    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", samples_dir)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)

    with pytest.raises(ToolError, match="invalid path segment") as exc_info:
        sample_crud.list_samples(subdir="..")
    assert error_projection.classify(exc_info.value) == "invalid_input"


def test_exapool_rejects_zero_and_negative_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    path = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "exa_pool_mcp.py"

    def _load(name: str) -> Any:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    for bad in ("0", "0.0", "-0.0", "-1", "-5.5"):
        monkeypatch.setenv("EXA_POOL_TIMEOUT", bad)
        monkeypatch.setenv("EXA_POOL_LOCK_TIMEOUT", bad)
        monkeypatch.setenv("EXA_POOL_COOLDOWN_429", "0")
        mod = _load(f"exa_pool_timeout_{bad.replace('.', '_').replace('-', 'neg')}")
        assert mod.HTTP_TIMEOUT == 60.0
        assert mod.LOCK_TIMEOUT == 10.0
        # Cooldowns still allow 0.0 (disabled cooldown)
        assert mod.COOLDOWN_429 == 0.0

    monkeypatch.setenv("EXA_POOL_TIMEOUT", "12.5")
    monkeypatch.setenv("EXA_POOL_LOCK_TIMEOUT", "2.5")
    mod_ok = _load("exa_pool_timeout_positive")
    assert mod_ok.HTTP_TIMEOUT == 12.5
    assert mod_ok.LOCK_TIMEOUT == 2.5
