"""Unit tests for expanded reverselab_core shared kernel modules."""

from __future__ import annotations

import json
import struct
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from reverselab_core.electron_inspect import inspect_electron_app
from reverselab_core.go_inspect import BUILDINFO_MAGIC, inspect_go_binary
from reverselab_core.http_safety import SafeRedirectHandler, validate_http_url
from reverselab_core.manifest import load_manifest, resolve_manifest_path, save_manifest
from reverselab_core.shell_safety import CMD_METACHARS, reject_cmd_metachars

ROOT = Path(__file__).resolve().parents[1]


def test_root_pyproject_toml_valid_and_requires_311() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["name"] == "open-reverselab"
    assert data["project"]["requires-python"] == ">=3.11"
    assert "reverselab_core" in data["tool"]["setuptools"]["packages"]


def test_http_safety_validates_scheme_and_blocks_file_redirect() -> None:
    assert validate_http_url("https://example.com/a") is None
    assert validate_http_url("http://127.0.0.1:8080") is None
    assert validate_http_url("file:///etc/passwd") is not None
    assert validate_http_url("gopher://127.0.0.1:6379") is not None

    handler = SafeRedirectHandler()
    req = urllib.request.Request("http://example.com/start")
    with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")  # type: ignore[arg-type]


def test_shell_safety_rejects_cmd_metachars() -> None:
    assert "&" in CMD_METACHARS
    assert reject_cmd_metachars(["--safe", "value_123"]) is None
    err = reject_cmd_metachars(["ok", "a&calc"])
    assert err is not None and "'&'" in err


def test_manifest_atomic_roundtrip_and_boundary(tmp_path: Path) -> None:
    manifest_path = tmp_path / "cases" / "demo" / "ai_manifest.json"
    payload = {"schema": "v1", "target": {"url": "http://127.0.0.1:8000"}}
    save_manifest(manifest_path, payload)
    assert load_manifest(manifest_path) == payload
    # No lingering temporary sibling files
    assert list(manifest_path.parent.glob("*.tmp")) == []

    resolved = resolve_manifest_path(str(manifest_path), tmp_path)
    assert resolved == manifest_path.resolve()

    other = tmp_path / "other.json"
    other.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="expected ai_manifest.json"):
        resolve_manifest_path(str(other), tmp_path)


def test_rea_bridge_imports_reverselab_core_directly_without_scripts_reverse_dep() -> None:
    src = (
        ROOT
        / "tools"
        / "skills"
        / "mcp"
        / "ReverseLabToolsMCP"
        / "reverselab_mcp"
        / "tools"
        / "rea_bridge.py"
    ).read_text(encoding="utf-8")
    assert "from reverselab_core.go_inspect" in src
    assert "from reverselab_core.electron_inspect" in src
    assert "scripts/general/go_inspect.py" not in src
    assert "scripts/electron/inspect_electron.py" not in src


def test_go_and_electron_inspect_core_smoke(tmp_path: Path) -> None:
    # Minimal synthetic Go buildinfo payload (inline encoding, ptr_size=8, flags=2)
    ver = b"go1.23.0"
    mod = b"path\texample.com/demo\nmod\texample.com/demo\tv0.1.0\n"
    blob = (
        b"MZ"
        + b"\x00" * 62
        + BUILDINFO_MAGIC
        + bytes([8, 2])
        + b"\x00" * 16
        + bytes([len(ver)])
        + ver
        + bytes([len(mod)])
        + mod
    )
    go_bin = tmp_path / "demo.exe"
    go_bin.write_bytes(blob)
    go_res = inspect_go_binary(str(go_bin))
    assert go_res["is_go"] is True
    assert go_res["compiler_version"] == "go1.23.0"
    assert go_res["module_path"] == "example.com/demo"

    # Minimal synthetic Electron ASAR archive
    js_code = b"ipcMain.handle('ping', () => 'pong');\nnew BrowserWindow({ webPreferences: { nodeIntegration: true } });\n"
    header = json.dumps({"files": {"main.js": {"size": len(js_code), "offset": "0"}}}).encode("utf-8")
    pad_len = (4 - (len(header) % 4)) % 4
    header_padded = header + b"\x00" * pad_len
    pickle_len = 4 + len(header_padded)
    payload_size = 4 + pickle_len
    asar_bytes = struct.pack("<IIII", 4, payload_size, pickle_len, len(header)) + header_padded + js_code
    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(asar_bytes)
    elec_res = inspect_electron_app(str(asar_path))
    assert elec_res["is_electron"] is True
    assert elec_res["ipc_channel_count"] == 1
    assert any(f["setting"] == "nodeIntegration" for f in elec_res["security_findings"])
