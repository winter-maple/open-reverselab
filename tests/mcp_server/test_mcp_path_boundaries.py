"""Regression tests for the MCP path/shell boundaries.

Covers the gaps found in the 2026-10-12 workspace review:
- `_app_output_dir` / `_package_output_dir` let `..\\..\\evil` escape exports/android
- `_pull_via_mumu_shell` / `_push_via_mumu_shell` only escaped `"`, leaving $(...) live
- `_frida_binary` interpolated version/arch into cache paths and the download URL
- `ensure_child_path` is the shared guard those now go through
"""

from __future__ import annotations

from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.paths import ensure_child_path  # noqa: E402
from reverselab_mcp.tools import android_mumu  # noqa: E402
from conftest import patch_android_everywhere  # noqa: E402


# ── ensure_child_path ──

def test_ensure_child_path_accepts_plain_segment(tmp_path):
    result = ensure_child_path(tmp_path, "com.example.app", label="test")

    assert result == (tmp_path / "com.example.app").resolve()


@pytest.mark.parametrize(
    "segment",
    [
        "..",
        ".",
        "../../../evil",
        "..\\..\\..\\evil",
        "sub/dir",
        "sub\\dir",
        " leading-space",
        "trailing-space ",
        "",
        "a\x00b",
        "C:evil",
        "file.txt:stream",
        "CON",
        "NUL.txt",
        "COM1",
    ],
)
def test_ensure_child_path_rejects_escaping_segments(tmp_path, segment):
    with pytest.raises(ToolError):
        ensure_child_path(tmp_path, segment, label="test")


def test_ensure_child_path_rejects_traversal_across_multiple_segments(tmp_path):
    with pytest.raises(ToolError):
        ensure_child_path(tmp_path, "ok", "..", "..", "evil", label="test")


def test_error_projection_classifies_reserved_device_name_as_invalid_input():
    from reverselab_mcp.error_projection import classify

    assert classify(ToolError("test uses a reserved device name: 'CON'")) == "invalid_input"


# ── android output dirs ──

@pytest.mark.parametrize("package_name", [r"..\..\..\evil", "../../../evil", ".."])
def test_app_output_dir_refuses_traversal(tmp_path, monkeypatch, package_name):
    exports = tmp_path / "exports" / "android"
    exports.mkdir(parents=True)
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports)
    patch_android_everywhere(monkeypatch, "_find_existing_app_output_dir", lambda _name: None)

    destination = android_mumu._app_output_dir(package_name)

    assert destination.resolve().is_relative_to(exports.resolve()), (
        f"{package_name!r} escaped exports/android -> {destination}"
    )


def test_app_output_dir_keeps_normal_package_name(tmp_path, monkeypatch):
    exports = tmp_path / "exports" / "android"
    exports.mkdir(parents=True)
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports)
    patch_android_everywhere(monkeypatch, "_find_existing_app_output_dir", lambda _name: None)

    destination = android_mumu._app_output_dir("com.example.app")

    assert destination.name == "com.example.app"
    assert destination.is_dir()


def test_package_output_dir_refuses_traversal(tmp_path, monkeypatch):
    exports = tmp_path / "exports" / "android"
    exports.mkdir(parents=True)
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports)
    patch_android_everywhere(monkeypatch, "_find_existing_app_output_dir", lambda _name: None)

    destination = android_mumu._package_output_dir(r"..\..\evil")

    assert destination.resolve().is_relative_to(exports.resolve())


# ── shell quoting ──

def _find_posix_sh() -> str | None:
    """Locate a POSIX `sh` executable, including Git for Windows when not on PATH."""
    import shutil

    found = shutil.which("sh")
    if found:
        return found
    git_exe = shutil.which("git")
    if git_exe:
        git_root = Path(git_exe).resolve().parents[1]
        for rel in ("bin/sh.exe", "usr/bin/sh.exe"):
            cand = git_root / rel
            if cand.is_file():
                return str(cand)
    return None


@pytest.mark.parametrize(
    "value",
    [
        "/data/local/tmp/app",
        "/sdcard/My Files/a b.bin",
        "/tmp/it's here",
        '/tmp/$(touch /tmp/pwned)',
        "/tmp/`touch /tmp/pwned`",
        '/tmp/"; touch /tmp/pwned; echo "',
        "/tmp/a&&touch /tmp/pwned",
    ],
)
def test_sh_quote_survives_round_trip_through_shell(value):
    """The quoted form must survive POSIX tokenization and evaluate back under `sh -c`."""
    import shlex
    import subprocess

    quoted = android_mumu._sh_quote(value)
    # Pure-Python POSIX shell lexer round-trip always runs (even on Windows without sh)
    assert shlex.split(quoted) == [value]
    assert quoted.startswith("'") and quoted.endswith("'")

    sh_exe = _find_posix_sh()
    if sh_exe is None:
        pytest.skip("POSIX sh executable not available")
    result = subprocess.run(
        [sh_exe, "-c", f"printf %s {quoted}"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert result.stdout == value


def test_su_cmd_quotes_the_whole_payload():
    inner = "base64 '/tmp/$(id)'"
    wrapped = android_mumu._su_cmd(inner)

    assert wrapped.startswith("su -c '")
    assert "$(id)" in wrapped  # 内容保留
    # 关键：$( ) 落在单引号内，外层 shell 不会展开它
    assert wrapped.count("'") >= 2


def test_pull_via_mumu_shell_does_not_leave_expansion_live(tmp_path, monkeypatch):
    captured: dict[str, list[str]] = {}

    def fake_mumu_cli(args, timeout=0, check=False):
        captured["args"] = args
        return 0, "", ""

    patch_android_everywhere(monkeypatch, "_mumu_cli", fake_mumu_cli)
    patch_android_everywhere(monkeypatch, "_mumu_vmindex", lambda: "0")

    android_mumu._pull_via_mumu_shell("/tmp/$(touch /tmp/pwned)", tmp_path / "out.bin")

    cmd = captured["args"][-1]
    # 整条命令必须被单引号包住，$( ) 才不会在设备侧展开
    assert cmd.startswith("su -c '")
    assert "$(touch /tmp/pwned)" in cmd


# ── frida binary resolution ──

@pytest.mark.parametrize("version", ["..\\..\\evil", "../../evil", "17.17.0; rm -rf /", ""])
def test_frida_binary_rejects_bad_version(tmp_path, monkeypatch, version):
    patch_android_everywhere(monkeypatch, "REVERSE_ROOT", tmp_path)

    with pytest.raises(ToolError):
        android_mumu._frida_binary(version, "android-x86_64")


@pytest.mark.parametrize("arch", ["..\\evil", "android x86_64", "a/b", ""])
def test_frida_binary_rejects_bad_arch(tmp_path, monkeypatch, arch):
    patch_android_everywhere(monkeypatch, "REVERSE_ROOT", tmp_path)

    with pytest.raises(ToolError):
        android_mumu._frida_binary("17.17.0", arch)


def test_frida_binary_rejects_non_elf_payload(tmp_path, monkeypatch):
    """A truncated download or an HTML error page must not be installed as a
    frida-server binary."""
    import lzma

    patch_android_everywhere(monkeypatch, "REVERSE_ROOT", tmp_path)
    cache = tmp_path / "tools" / "android" / "mobile" / "frida"
    cache.mkdir(parents=True)
    archive = cache / "frida-server-17.17.0-android-x86_64.xz"
    archive.write_bytes(lzma.compress(b"<html>404 Not Found</html>"))

    with pytest.raises(ToolError):
        android_mumu._frida_binary("17.17.0", "android-x86_64")


def test_frida_binary_accepts_valid_elf(tmp_path, monkeypatch):
    import lzma

    patch_android_everywhere(monkeypatch, "REVERSE_ROOT", tmp_path)
    cache = tmp_path / "tools" / "android" / "mobile" / "frida"
    cache.mkdir(parents=True)
    archive = cache / "frida-server-17.17.0-android-x86_64.xz"
    payload = b"\x7fELF" + b"\x00" * (2 * 1024 * 1024)
    archive.write_bytes(lzma.compress(payload))

    binary = android_mumu._frida_binary("17.17.0", "android-x86_64")

    assert binary.read_bytes() == payload


@pytest.mark.parametrize("remote_path", ["/", "/data/local/tmp/", "/data/../etc/passwd", "relative/path"])
def test_frida_install_params_reject_invalid_remote_paths(remote_path):
    from reverselab_mcp.tools.android_mumu import _frida_runtime

    with pytest.raises(ToolError):
        _frida_runtime._validate_frida_install_params("17.32.1", "android-x86_64", remote_path)


@pytest.mark.parametrize("serial", ["", "   ", "-s", "--help", "127.0.0.1:16384;id", "127.0.0.1 16384"])
def test_frida_validate_adb_serial_rejects_unsafe_values(serial):
    from reverselab_mcp.tools.android_mumu import _frida_runtime

    with pytest.raises(ToolError):
        _frida_runtime._validate_adb_serial(serial)


def test_import_sample_move_source_blocks_protected_repo_files(tmp_path, monkeypatch):
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import sample_crud

    repo = tmp_path / "repo"
    (repo / "scripts" / "misc").mkdir(parents=True)
    (repo / "exports" / "staging").mkdir(parents=True)
    (repo / "samples").mkdir(parents=True)

    root_doc = repo / "AGENTS.md"
    root_doc.write_text("# agents\n", encoding="utf-8")
    core_script = repo / "scripts" / "misc" / "check.py"
    core_script.write_text("print('ok')\n", encoding="utf-8")
    staged_bin = repo / "exports" / "staging" / "drop.bin"
    staged_bin.write_bytes(b"DATA")

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", repo)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [repo])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(sample_crud, "REVERSE_ROOT", repo)
    monkeypatch.setattr(sample_crud, "ALLOWED_ROOTS", [repo])
    monkeypatch.setattr(sample_crud, "DATA_ROOT", None)
    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", repo / "samples")

    # Moving protected root/script files out of the repo must be refused
    for protected in (root_doc, core_script):
        with pytest.raises(ToolError, match="refusing to move protected repository file"):
            sample_crud.import_sample(str(protected), move_source=True)
        assert protected.exists()

    # Copying (move_source=False) stays allowed and leaves source untouched
    copied = sample_crud.import_sample(str(root_doc), destination_name="agents_copy.md", move_source=False)
    assert root_doc.exists()
    assert Path(copied["destination_path"]).is_file()

    # Moving from an allowed workspace data dir (exports/) succeeds
    moved = sample_crud.import_sample(str(staged_bin), move_source=True)
    assert not staged_bin.exists()
    assert Path(moved["destination_path"]).read_bytes() == b"DATA"


def test_import_sample_move_source_protects_data_root_audit_evidence_and_list_samples_subdir(
    tmp_path,
    monkeypatch,
):
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import sample_crud

    repo = tmp_path / "repo"
    data = tmp_path / "lab-data"
    for p in (
        repo / "samples",
        repo / "exports" / "misc" / "audit",
        repo / "exports" / "evidence",
        data / "notes",
        data / "exports" / "staging",
        data / "exports" / "misc" / "audit",
        data / "exports" / "evidence",
    ):
        p.mkdir(parents=True)

    repo_audit = repo / "exports" / "misc" / "audit" / "reverse_lab_tools_audit.jsonl"
    repo_audit.write_text("{}\n", encoding="utf-8")
    repo_ev = repo / "exports" / "evidence" / "ev_demo_1234.json"
    repo_ev.write_text("{}", encoding="utf-8")
    data_note = data / "notes" / "important.md"
    data_note.write_text("# secret\n", encoding="utf-8")
    data_env = data / ".env"
    data_env.write_text("TOKEN=1\n", encoding="utf-8")
    data_audit = data / "exports" / "misc" / "audit" / "reverse_lab_tools_audit.jsonl"
    data_audit.write_text("{}\n", encoding="utf-8")
    data_ev = data / "exports" / "evidence" / "ev_data_5678.json"
    data_ev.write_text("{}", encoding="utf-8")
    data_staged = data / "exports" / "staging" / "drop.bin"
    data_staged.write_bytes(b"DATA_DROP")

    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", repo)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [repo, data])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", data)
    monkeypatch.setattr(sample_crud, "REVERSE_ROOT", repo)
    monkeypatch.setattr(sample_crud, "ALLOWED_ROOTS", [repo, data])
    monkeypatch.setattr(sample_crud, "DATA_ROOT", data)
    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", repo / "samples")
    monkeypatch.setattr(sample_crud, "AUDIT_DIR", repo / "exports" / "misc" / "audit")
    monkeypatch.setattr(sample_crud, "AUDIT_LOG", repo_audit)
    monkeypatch.setattr(sample_crud, "EVIDENCE_DIR", repo / "exports" / "evidence")

    # Audit logs and evidence ledger files under both REVERSE_ROOT and DATA_ROOT cannot be moved.
    for protected in (repo_audit, repo_ev, data_audit, data_ev):
        with pytest.raises(ToolError, match="refusing to move protected audit/evidence file"):
            sample_crud.import_sample(str(protected), move_source=True)
        assert protected.exists()

    # Non-movable top-level paths under DATA_ROOT (notes/, .env) are blocked just like under REVERSE_ROOT.
    for protected in (data_note, data_env):
        with pytest.raises(ToolError, match="refusing to move protected repository file"):
            sample_crud.import_sample(str(protected), move_source=True)
        assert protected.exists()

    # Movable staging file under DATA_ROOT/exports/staging/ still succeeds.
    moved = sample_crud.import_sample(str(data_staged), move_source=True)
    assert not data_staged.exists()
    assert Path(moved["destination_path"]).read_bytes() == b"DATA_DROP"

    # list_samples(subdir=...) rejects traversal / dot-only / absolute segments instead of slugging to 'sample'.
    for bad_subdir in ("..", "../outside", "..\\outside", "ok/../escape", ".", "...", "/etc", "C:\\Windows"):
        with pytest.raises(ToolError, match="invalid"):
            sample_crud.list_samples(subdir=bad_subdir)


def test_error_projection_does_not_shadow_resource_not_found():
    from reverselab_mcp.error_projection import classify

    assert classify(ToolError("device not found: 127.0.0.1:16384")) == "unavailable"
    for msg in (
        "file not found: /tmp/a.bin",
        "manifest not found: cases/demo/ai_manifest.json",
        "process not found: com.demo.app",
        "Evidence or summary not found: exports/none.json",
    ):
        assert classify(ToolError(msg)) == "invalid_input", msg

    assert classify(ToolError("ADB binary not found on PATH")) == "missing_dependency"


def test_workspace_crud_boundary_before_existence_and_ctf_save_request_slug(tmp_path, monkeypatch):
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import web_ctf, workspace_crud

    ws = tmp_path / "ws"
    (ws / "exports" / "ctf-website").mkdir(parents=True)
    monkeypatch.setattr(mcp_paths, "REVERSE_ROOT", ws)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [ws])
    monkeypatch.setattr(mcp_paths, "DATA_ROOT", None)
    monkeypatch.setattr(workspace_crud, "TEXT_ROOTS", [ws / "notes", ws / "exports"])
    monkeypatch.setattr(web_ctf, "REVERSE_ROOT", ws)
    monkeypatch.setattr(web_ctf, "CTF_EXPORTS_DIR", ws / "exports" / "ctf-website")

    # Nonexistent path outside workspace must fail with boundary error (no existence oracle)
    outside_missing = tmp_path / "outside" / "never_existed.txt"
    with pytest.raises(ToolError, match="outside allowed roots"):
        workspace_crud.workspace_read_text(str(outside_missing))

    # ctf_save_request filename traversal is neutralized inside case dir
    saved = web_ctf.ctf_save_request(
        "GET / HTTP/1.1\r\nHost: demo\r\n\r\n",
        case_name="demo_case",
        filename="../../escaped.txt",
    )
    saved_path = (ws / saved["path"]).resolve()
    assert saved_path.is_relative_to((ws / "exports" / "ctf-website" / "demo_case").resolve())
    assert saved_path.is_file()
