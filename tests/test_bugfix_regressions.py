"""Regression tests for bugfixes across ReverseLab MCP tools.

Covers:
1. NTFS junction / DATA_ROOT path resolution in paths.is_relative_to
2. Workspace root & core script protection in workspace_crud
3. Frida binary buffer destination definition in _frida_runtime
4. Inverted as_root ternary in _exec._shell MuMu fallback
5. Shell quoting and chunk size in _transfer
6. Subprocess timeout deadlock guard in runner.py
7. Web CTF kb_read_file prefix stripping and _split_args backslash preservation
8. REA bridge extract_to validation in analyze_electron_app
9. 32-bit PE & image_base calculation in crypto_unpack._x64dbg_script
10. Patch report deduplication for patch_bytes_operation_id
11. Sample quarantine refusal for samples already in quarantine
12. Registry _audit_tool_call operator precedence
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp import config, paths, registry, runner  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import crypto_unpack, patch_reports, rea_bridge, sample_crud, web_ctf, workspace_crud  # noqa: E402
from reverselab_mcp.tools.android_mumu import _exec, _frida_runtime, _transfer  # noqa: E402
from conftest import patch_android_everywhere  # noqa: E402

# ── 1. Junction / DATA_ROOT resolution ──

def test_is_relative_to_with_data_root(tmp_path, monkeypatch):
    data_root = tmp_path / "lab-data"
    repo_root = tmp_path / "open-reverselab"
    data_samples = data_root / "samples" / "ctf"
    data_samples.mkdir(parents=True, exist_ok=True)
    sample_file = data_samples / "target.bin"
    sample_file.write_bytes(b"\x90\x90")

    repo_samples = repo_root / "samples"
    repo_samples.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(config, "DATA_ROOT", data_root)
    monkeypatch.setattr(config, "REVERSE_ROOT", repo_root)
    monkeypatch.setattr(paths, "DATA_ROOT", data_root)
    monkeypatch.setattr(paths, "REVERSE_ROOT", repo_root)

    # Path in DATA_ROOT should match repo root's samples/ equivalent
    assert paths.is_relative_to(sample_file, repo_samples) is True
    # ensure_under should accept it without raising ToolError
    ensured = paths.ensure_under(sample_file, [repo_samples], "test sample")
    assert ensured == sample_file.resolve()

    # Path outside both should be rejected
    outside = tmp_path / "outside" / "evil.bin"
    assert paths.is_relative_to(outside, repo_samples) is False


    monkeypatch.setattr(paths, "DATA_ROOT", None)
    assert paths.is_relative_to(sample_file, repo_samples) is False
    assert paths.is_relative_to(repo_samples / "a.bin", repo_samples) is True

# ── 2. Workspace root & core script protection ──

def test_workspace_delete_refuses_artifact_roots():
    for root in workspace_crud.ARTIFACT_ROOTS:
        with pytest.raises(ToolError, match="refusing to operate on artifact root itself"):
            workspace_crud.workspace_delete_artifact(str(root), dry_run=True)


def test_workspace_refuses_protected_script_dirs():
    test_script = workspace_crud.SCRIPTS_DIR / "windows" / "README.md"
    with pytest.raises(ToolError, match="refusing to write protected core script path"):
        workspace_crud.workspace_write_text(str(test_script), "print('hack')", overwrite=True)

    with pytest.raises(ToolError, match="refusing to delete protected core script path"):
        workspace_crud.workspace_delete_artifact(str(test_script), dry_run=True)

def test_workspace_allows_debug_scripts_override():
    # Debug scripts under scripts/windows/debug are allowed to be managed
    debug_script = workspace_crud.SCRIPTS_DIR / "windows" / "debug" / "probe.txt"
    # Should not raise script protection ToolError (may raise file not found or succeed depending on operation)
    workspace_crud._check_script_protection(debug_script, "write")


# ── 3. Frida binary buffer destination in child script ──

def test_frida_run_script_defines_destination(tmp_path, monkeypatch):
    captured_source = {}
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", tmp_path)
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": serial.strip() or "127.0.0.1:16384")
    patch_android_everywhere(monkeypatch, "append_audit", lambda payload: {"operation_id": "test"})

    def fake_host_frida_json(source: str):
        captured_source["source"] = source
        return {
            "device": {"id": "127.0.0.1:16384", "name": "MuMu", "type": "usb"},
            "target": "1234",
            "mode": "attach",
            "resolved_pid": 1234,
            "spawned_pid": None,
            "messages": [],
            "message_count": 0,
            "messages_dropped": 0,
            "max_messages": 2000,
        }

    monkeypatch.setattr(_frida_runtime, "_host_frida_json", fake_host_frida_json)
    _frida_runtime.android_frida_run_script(target="1234", script_source="console.log(1);")

    assert "destination = Path(" in captured_source["source"]


def test_frida_run_script_atomic_output_preview_budget_and_orphan_cleanup(tmp_path, monkeypatch):
    import json
    import os

    out_dir = tmp_path / "frida_out"
    out_dir.mkdir()
    dest = out_dir / "capture.json"
    fake_pkg_dir = tmp_path / "fake_site"
    fake_pkg_dir.mkdir()
    # Stub `frida` module on PYTHONPATH so the generated helper runs in a real
    # child process through runner.run (exercising the 8 MiB stdout ceiling).
    (fake_pkg_dir / "frida.py").write_text(
        """
class _FakeScript:
    def __init__(self, _src):
        self._cb = None
    def on(self, event, cb):
        if event == "message":
            self._cb = cb
    def load(self):
        blob = b"\\xAB" * 4096
        for idx in range(1200):
            self._cb({"type": "send", "payload": {"event": "buf", "idx": idx}}, blob)
    def unload(self):
        pass

class _FakeSession:
    def create_script(self, src):
        return _FakeScript(src)
    def detach(self):
        pass

class _FakeDevice:
    id = "127.0.0.1:16384"
    name = "MuMu"
    type = "usb"
    def attach(self, _pid):
        return _FakeSession()

class _FakeMgr:
    def enumerate_devices(self):
        return [_FakeDevice()]

def get_device_manager():
    return _FakeMgr()
""",
        encoding="utf-8",
    )

    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", tmp_path)
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": serial.strip() or "127.0.0.1:16384")
    patch_android_everywhere(monkeypatch, "append_audit", lambda payload: {"operation_id": "test"})

    captured_stdout_len: list[int] = []

    def run_helper_in_real_subprocess(helper_source: str) -> dict:
        env = os.environ.copy()
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{fake_pkg_dir}{os.pathsep}{prev_pp}" if prev_pp else str(fake_pkg_dir)
        code, stdout, stderr = runner.run([sys.executable, "-"], timeout=60, env=env, input_text=helper_source)
        assert code == 0, f"helper subprocess failed: {stderr}"
        captured_stdout_len.append(len(stdout))
        assert len(stdout) < 4096
        return json.loads(stdout)

    monkeypatch.setattr(_frida_runtime, "_host_frida_json", run_helper_in_real_subprocess)

    res = _frida_runtime.android_frida_run_script(
        target="1234",
        script_source="send({ok: 1});",
        duration_seconds=1,
        output_path=str(dest),
    )
    assert captured_stdout_len and captured_stdout_len[0] < 4096
    assert dest.is_file()
    assert res["message_count"] == 1200
    assert len(res["result"]["messages"]) == 1200
    assert res["result"]["preview_bytes_total"] == _frida_runtime.MAX_FRIDA_PREVIEW_TOTAL_BYTES
    assert res["result"]["preview_truncated"] is True
    assert res["result"]["messages"][0]["data_preview_bytes"] == 4096
    assert res["result"]["messages"][-1]["data_preview_bytes"] == 0
    assert res["result"]["messages"][-1]["data_preview_omitted"] is True
    assert (out_dir / "capture.buf0000.bin").is_file()
    assert (out_dir / "capture.buf1199.bin").is_file()

    # Failure mid-run must clean up newly created orphan .buf*.bin sidecars while keeping unrelated files.
    fail_dest = out_dir / "failcap.json"
    unrelated = out_dir / "keep_me.bin"
    unrelated.write_bytes(b"keep")

    def failing_host_frida(_helper_source: str) -> dict:
        (out_dir / "failcap.buf0000.bin").write_bytes(b"orphan1")
        (out_dir / "failcap.buf0001.bin").write_bytes(b"orphan2")
        raise ToolError("host frida helper failed: simulated timeout")

    monkeypatch.setattr(_frida_runtime, "_host_frida_json", failing_host_frida)
    with pytest.raises(ToolError, match="simulated timeout"):
        _frida_runtime.android_frida_run_script(
            target="1234",
            script_source="send({ok: 1});",
            output_path=str(fail_dest),
        )
    assert not (out_dir / "failcap.buf0000.bin").exists()
    assert not (out_dir / "failcap.buf0001.bin").exists()
    assert unrelated.is_file()


# ── 4. Inverted as_root ternary in MuMu shell fallback ──

def test_exec_shell_mumu_fallback_as_root(monkeypatch):
    captured_cmds = []

    def fake_adb(*args, **kwargs):
        raise RuntimeError("adb failed")

    def fake_mumu_cli(args, timeout=30, check=True):
        cmd_idx = args.index("--cmd") + 1
        captured_cmds.append(args[cmd_idx])
        return 0, "ok", ""

    monkeypatch.setattr(_exec, "_adb", fake_adb)
    monkeypatch.setattr(_exec, "_is_default_mumu_serial", lambda s: True)
    monkeypatch.setattr(_exec, "_mumu_vmindex", lambda: "0")
    monkeypatch.setattr(_exec, "_mumu_cli", fake_mumu_cli)

    _exec._shell("ls /data", serial="", as_root=True)
    assert len(captured_cmds) == 1
    assert captured_cmds[0].startswith("su -c ")

    captured_cmds.clear()
    _exec._shell("ls /data", serial="", as_root=False)
    assert len(captured_cmds) == 1
    assert captured_cmds[0] == "ls /data"


# ── 5. Shell quoting & chunk size in _transfer ──

def test_transfer_chunk_size(tmp_path, monkeypatch):
    import base64
    import re

    raw = bytes(range(256)) * 200  # 51,200 bytes -> 68,268 base64 chars -> 3 chunks (32768 + 32768 + 2732)
    source = tmp_path / "payload.bin"
    source.write_bytes(raw)
    remote_path = "/data/local/tmp/payload.bin"
    remote_b64 = f"{remote_path}.reverselab.b64"

    captured_calls: list[tuple[str, bool]] = []

    def fake_mumu_cli(args, timeout=30, check=True):
        cmd = args[args.index("--cmd") + 1]
        captured_calls.append((cmd, check))
        return 0, "", ""

    monkeypatch.setattr(_transfer, "_mumu_vmindex", lambda: "0")
    monkeypatch.setattr(_transfer, "_mumu_cli", fake_mumu_cli)

    _transfer._push_via_mumu_shell(source, remote_path, timeout=60)

    # 1 setup + 3 append chunks + 1 finalize
    assert len(captured_calls) == 5
    setup_cmd = captured_calls[0][0]
    append_cmds = [cmd for cmd, _ in captured_calls[1:-1]]
    finalize_cmd = captured_calls[-1][0]

    assert "mkdir -p" in setup_cmd and remote_b64 in setup_cmd
    assert "base64 -d" in finalize_cmd and "rm -f" in finalize_cmd and remote_b64 in finalize_cmd

    reconstructed_chunks: list[str] = []
    for cmd in append_cmds:
        assert "printf %s" in cmd and ">>" in cmd
        # _su_cmd wraps the inner shell command in single quotes, escaping inner quotes as '\''
        m = re.search(r"printf %s '\\''([A-Za-z0-9+/=]+)'\\'' >>", cmd)
        assert m is not None, f"unexpected append command format: {cmd[:120]}"
        reconstructed_chunks.append(m.group(1))

    assert [len(c) for c in reconstructed_chunks] == [32768, 32768, 2732]
    assert base64.b64decode("".join(reconstructed_chunks)) == raw

    # Failure mid-stream must trigger best-effort cleanup of the remote temporary .reverselab.b64 file
    cleanup_calls: list[tuple[str, bool]] = []

    def failing_mumu_cli(args, timeout=30, check=True):
        cmd = args[args.index("--cmd") + 1]
        cleanup_calls.append((cmd, check))
        if len(cleanup_calls) == 3:
            raise RuntimeError("simulated chunk write failure")
        return 0, "", ""

    monkeypatch.setattr(_transfer, "_mumu_cli", failing_mumu_cli)

    with pytest.raises(RuntimeError, match="simulated chunk write failure"):
        _transfer._push_via_mumu_shell(source, remote_path, timeout=60)

    # 1 setup + 1st chunk + 2nd chunk (raises) + 1 cleanup rm -f
    assert len(cleanup_calls) == 4
    cleanup_cmd, cleanup_check = cleanup_calls[-1]
    assert cleanup_check is False
    assert "rm -f" in cleanup_cmd and remote_b64 in cleanup_cmd


# ── 6. Subprocess timeout deadlock guard in runner.py ──

def test_runner_deadlock_guard():
    # Verify _terminate_proc uses proc.wait(timeout=3) (never racing communicate() against reader threads)
    # and a real noisy child process times out cleanly without deadlocking.
    import inspect
    import subprocess
    import time

    run_src = inspect.getsource(runner.run)
    term_src = inspect.getsource(runner._terminate_proc)
    assert "_terminate_proc(" in run_src
    assert "proc.wait(timeout=3)" in term_src
    assert "proc.communicate(" not in term_src

    child_code = (
        "import sys, time\n"
        "for _ in range(50):\n"
        "    sys.stdout.write('O' * 4096 + '\\n')\n"
        "    sys.stderr.write('E' * 4096 + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    sys.stderr.flush()\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        runner.run([sys.executable, "-c", child_code], timeout=1, input_text="ping\n")
    elapsed = time.monotonic() - started
    assert elapsed < 8.0, f"runner.run timeout cleanup took too long ({elapsed:.2f}s)"


# ── 7. Web CTF kb_read_file & _split_args ──

def test_kb_read_file_strips_prefix():
    result = web_ctf.kb_read_file("kb/ctf-website/techniques/13-signature/05-length-extension.md")
    assert "error" not in result
    assert result.get("board") == "ctf-website"
    assert "content" in result


def test_split_args_preserves_windows_backslashes():
    args = r'-r exports\windows\requests\test.req --batch'
    tokens = web_ctf._split_args(args)
    assert tokens == ["-r", r"exports\windows\requests\test.req", "--batch"]

    args_drive = '-r "' + "X:" + r'\lab-data\req.txt"'
    tokens_drive = web_ctf._split_args(args_drive)
    assert tokens_drive == ["-r", "X:" + r"\lab-data\req.txt"]


    args_escaped_json = r'--data "{\"id\": 1}" -r exports\windows\requests\test.req'
    assert web_ctf._split_args(args_escaped_json) == ["--data", '{"id": 1}', "-r", r"exports\windows\requests\test.req"]

# ── 8. REA bridge analyze_electron_app extract_to guard ──

def test_analyze_electron_app_extract_to_guard(tmp_path):
    outside_dest = tmp_path / "outside_extract"
    with pytest.raises(ToolError, match="outside allowed roots"):
        rea_bridge.analyze_electron_app(path=str(ROOT / "tests" / "conftest.py"), extract_to=str(outside_dest))


# ── 9. Crypto unpack image_base & 32-bit RVA calculation ──

def test_crypto_unpack_32bit_image_base(tmp_path, monkeypatch):
    monkeypatch.setattr(crypto_unpack, "DEBUG_SCRIPTS_DIR", tmp_path)
    focus_funcs = [
        {"entry": "0x401234", "name": "sub_401234", "score": 10},
    ]
    script_path = crypto_unpack._x64dbg_script("sample32.exe", "crypto", ["VirtualAlloc"], focus_funcs)
    content = script_path.read_text(encoding="utf-8")
    assert "bp mod.main()+0x1234" in content


def test_crypto_unpack_64bit_image_base(tmp_path, monkeypatch):
    monkeypatch.setattr(crypto_unpack, "DEBUG_SCRIPTS_DIR", tmp_path)
    focus_funcs = [
        {"entry": "0x140002500", "name": "sub_140002500", "score": 20},
    ]
    script_path = crypto_unpack._x64dbg_script("sample64.exe", "unpack", ["VirtualProtect"], focus_funcs)
    content = script_path.read_text(encoding="utf-8")
    assert "bp mod.main()+0x2500" in content


# ── 10. Patch reports deduplication ──

def test_patch_reports_deduplicates_child_patch_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(patch_reports, "REPORTS_DIR", tmp_path)
    mock_audit = [
        {
            "action": "patch_bytes",
            "operation_id": "child-op-1",
            "source_path": "sample.exe",
            "destination_path": "sample.pat.exe",
        },
        {
            "action": "patch_pattern",
            "operation_id": "parent-op-1",
            "patch_bytes_operation_id": "child-op-1",
            "source_path": "sample.exe",
            "destination_path": "sample.pat.exe",
        },
        {
            "action": "patch_bytes",
            "operation_id": "standalone-op-2",
            "source_path": "standalone.exe",
            "destination_path": "standalone.pat.exe",
        },
    ]

    monkeypatch.setattr(patch_reports, "read_audit_records", lambda: mock_audit)
    report = patch_reports.generate_patch_report()
    assert report["records_included"] == 2


# ── 11. Quarantine sample already in quarantine ──

def test_quarantine_sample_already_quarantined(tmp_path, monkeypatch):
    q_dir = tmp_path / "samples" / "_quarantine"
    q_dir.mkdir(parents=True, exist_ok=True)
    sample_file = q_dir / "bad.bin"
    sample_file.write_bytes(b"bad")

    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", tmp_path / "samples")
    monkeypatch.setattr(sample_crud, "SAMPLE_QUARANTINE_DIR", q_dir)
    monkeypatch.setattr(sample_crud, "ALLOWED_ROOTS", [tmp_path / "samples"])

    with pytest.raises(ToolError, match="sample is already in quarantine"):
        sample_crud.quarantine_sample(str(sample_file))


    monkeypatch.setattr(sample_crud, "DATA_ROOT", None)
    with pytest.raises(ToolError, match="outside samples directory"):
        sample_crud._relative_to_samples(tmp_path / "elsewhere" / "x.bin")

# ── 12. Registry _audit_tool_call operator precedence ──

def test_registry_audit_operator_precedence(monkeypatch):
    captured_audit = []
    monkeypatch.setattr(registry, "append_audit", lambda record: captured_audit.append(record))

    def dummy_func():
        pass

    # "some_path" has a non-string value 12345; should NOT be included in artifacts
    response = {
        "status": "ok",
        "output_path": "C:\\valid\\path.txt",
        "invalid_path": 12345,
    }

    registry._audit_tool_call(dummy_func, (), {}, response, "ok")
    assert len(captured_audit) == 1
    artifacts = captured_audit[0]["artifacts"]
    assert "output_path" in artifacts
    assert "invalid_path" not in artifacts


# ── 13. Regex-accelerated search_pattern (overlapping + wildcard) ──

def test_search_pattern_regex_overlapping_and_wildcard(tmp_path, monkeypatch):
    from reverselab_mcp.tools import mutations

    sample = tmp_path / "overlap.bin"
    sample.write_bytes(b"\x90\x90\x90\x48\x8b\x05\x90\x90")
    monkeypatch.setattr(mutations, "resolve_file", lambda _p: sample)

    res = mutations.search_pattern(str(sample), "90 90", start_offset=0, max_matches=10)
    offsets = [m["offset"] for m in res["matches"]]
    assert offsets == [0, 1, 6]

    res_wild = mutations.search_pattern(str(sample), "48 ?? 05", start_offset=0, max_matches=10)
    assert [m["offset"] for m in res_wild["matches"]] == [3]
    assert res_wild["matches"][0]["matched_bytes_hex"] == "488B05"


# ── 14. Multi-word tokenized kb_router scoring ──

def test_kb_router_multi_word_tokenized_scoring():
    res = web_ctf.kb_router("triage pe-structure", board="pe-reverse")
    assert res["total"] > 0
    top_ids = [item["id"] for item in res["top"]]
    assert "triage" in top_ids or "pe-structure" in top_ids


# ── 15. MCP profile_summary counts ──

def test_profile_summary_reports_all_profiles():
    summary = registry.profile_summary()
    assert summary["total_tool_count"] >= 115
    for p in ("core", "pe", "android", "ctf", "all"):
        assert p in summary["profiles"]
    assert summary["profiles"]["core"]["tool_count"] < summary["profiles"]["all"]["tool_count"]
    assert summary["profiles"]["core"]["reduction_pct"] > 50.0
