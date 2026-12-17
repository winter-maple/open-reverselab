"""Regression tests for the MCP path/shell boundaries.

Covers the gaps found in the 2026-10-12 workspace review:
- `_app_output_dir` / `_package_output_dir` let `..\\..\\evil` escape exports/android
- `_pull_via_mumu_shell` / `_push_via_mumu_shell` only escaped `"`, leaving $(...) live
- `_frida_binary` interpolated version/arch into cache paths and the download URL
- `ensure_child_path` is the shared guard those now go through
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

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
    ],
)
def test_ensure_child_path_rejects_escaping_segments(tmp_path, segment):
    with pytest.raises(ToolError):
        ensure_child_path(tmp_path, segment, label="test")


def test_ensure_child_path_rejects_traversal_across_multiple_segments(tmp_path):
    with pytest.raises(ToolError):
        ensure_child_path(tmp_path, "ok", "..", "..", "evil", label="test")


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
        return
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
