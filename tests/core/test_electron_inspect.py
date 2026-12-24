import json
import struct
from conftest import load_script_module

inspect_electron = load_script_module(
    "scripts/electron/inspect_electron.py", "inspect_electron_test"
)
AsarArchive = inspect_electron.AsarArchive
inspect_electron_app = inspect_electron.inspect_electron_app


def create_test_asar(files: dict[str, str]) -> bytes:
    """Helper to create a valid in-memory ASAR archive."""
    header_files = {}
    offset = 0
    payload = b""
    for name, content in files.items():
        b = content.encode("utf-8")
        header_files[name] = {"size": len(b), "offset": str(offset)}
        payload += b
        offset += len(b)

    header_dict = {"files": header_files}
    header_json = json.dumps(header_dict).encode("utf-8")
    json_len = len(header_json)

    header_bytes = (
        struct.pack("<IIII", 4, json_len + 8, json_len + 4, json_len)
        + header_json
    )
    return header_bytes + payload


def test_asar_archive_read_and_extract(tmp_path):
    files = {
        "package.json": '{"name": "test-app", "version": "1.0.0"}',
        "index.js": 'console.log("hello world");',
    }
    asar_bytes = create_test_asar(files)
    asar_file = tmp_path / "app.asar"
    asar_file.write_bytes(asar_bytes)

    archive = AsarArchive(str(asar_file))
    archive.load()
    assert "package.json" in archive.files
    assert "index.js" in archive.files
    assert archive.read_file("package.json") == files["package.json"].encode("utf-8")

    out_dir = tmp_path / "extracted"
    extracted_count = archive.extract_all(str(out_dir))
    assert extracted_count == 2
    assert (out_dir / "package.json").exists()
    assert (out_dir / "index.js").read_text(encoding="utf-8") == files["index.js"]


def test_inspect_electron_directory(tmp_path):
    app_dir = tmp_path / "electron_app"
    app_dir.mkdir()
    (app_dir / "package.json").write_text(
        json.dumps({
            "name": "sample-desktop",
            "version": "2.4.0",
            "main": "main.js",
            "dependencies": {"electron": "^30.0.0"},
        }),
        encoding="utf-8",
    )
    (app_dir / "main.js").write_text(
        """
        const { app, BrowserWindow, ipcMain } = require('electron');
        const win = new BrowserWindow({
            webPreferences: {
                nodeIntegration: true,
                contextIsolation: false
            }
        });
        ipcMain.handle('get-auth-token', async (e) => 'token-123');
        """,
        encoding="utf-8",
    )
    (app_dir / "preload.js").write_text(
        """
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('desktopAPI', {
            fetchToken: () => ipcRenderer.invoke('get-auth-token')
        });
        """,
        encoding="utf-8",
    )

    report = inspect_electron_app(str(app_dir))
    assert report["is_electron"] is True
    assert report["metadata"]["name"] == "sample-desktop"
    assert report["metadata"]["main_entry"] == "main.js"

    # Security findings check
    settings = {f["setting"] for f in report["security_findings"]}
    assert "nodeIntegration" in settings
    assert "contextIsolation" in settings

    # ContextBridge check
    apis = [b["api_name"] for b in report["context_bridge_apis"]]
    assert "desktopAPI" in apis

    # IPC channels check
    channels = {c["channel"]: c for c in report["ipc_channels"]}
    assert "get-auth-token" in channels
    assert len(channels["get-auth-token"]["main_handlers"]) == 1
    assert len(channels["get-auth-token"]["renderer_invocations"]) == 1
    assert channels["get-auth-token"]["is_unpaired"] is False


def test_inspect_electron_asar(tmp_path):
    files = {
        "package.json": json.dumps({"name": "packaged-app", "main": "background.js"}),
        "background.js": "ipcMain.on('ping', (event) => event.reply('pong'));",
        "renderer.js": "ipcRenderer.send('ping');",
    }
    asar_file = tmp_path / "packaged.asar"
    asar_file.write_bytes(create_test_asar(files))

    report = inspect_electron_app(str(asar_file))
    assert report["is_electron"] is True
    assert report["target_type"] == "asar"
    assert report["metadata"]["name"] == "packaged-app"
    channels = {c["channel"] for c in report["ipc_channels"]}
    assert "ping" in channels


def test_asar_extract_all_blocks_root_overwrite_and_disk_bomb(tmp_path):
    import pytest

    payload = b"X" * 1024
    # Reuse the same (offset=0, size=1024) across 5 entries plus root-targeting `.` and empty name.
    header_files = {
        ".": {"size": 4, "offset": "0"},
        "": {"size": 4, "offset": "0"},
        "../escape.js": {"size": 4, "offset": "0"},
        "f1.js": {"size": len(payload), "offset": "0"},
        "f2.js": {"size": len(payload), "offset": "0"},
        "f3.js": {"size": len(payload), "offset": "0"},
        "f4.js": {"size": len(payload), "offset": "0"},
    }
    header_json = json.dumps({"files": header_files}).encode("utf-8")
    json_len = len(header_json)
    asar_bytes = struct.pack("<IIII", 4, json_len + 8, json_len + 4, json_len) + header_json + payload
    asar_file = tmp_path / "bomb.asar"
    asar_file.write_bytes(asar_bytes)

    archive = AsarArchive(str(asar_file))
    archive.load()

    # Byte-cap enforcement stops shared-offset disk bombs
    dest_bytes = tmp_path / "out_bytes"
    with pytest.raises(ValueError, match="max_total_bytes"):
        archive.extract_all(str(dest_bytes), max_total_bytes=2048, max_files=100)
    assert not (tmp_path / "escape.js").exists()

    # File-count cap enforcement
    dest_files = tmp_path / "out_files"
    with pytest.raises(ValueError, match="max_files"):
        archive.extract_all(str(dest_files), max_total_bytes=1024 * 1024, max_files=2)

    # Normal extraction skips `.`, empty name, and `../escape.js`
    dest_ok = tmp_path / "out_ok"
    extracted = archive.extract_all(str(dest_ok), max_total_bytes=1024 * 1024, max_files=10)
    assert extracted == 4
    assert dest_ok.is_dir()
    assert not (tmp_path / "escape.js").exists()


def test_inspect_electron_minified_prefs_and_node_modules_filename(tmp_path):
    files = {
        "package.json": json.dumps({"name": "min-app", "main": "main.js"}),
        "main.js": (
            "new BrowserWindow({webPreferences:{"
            "nodeIntegration:!0,contextIsolation:!1,webSecurity:false}});"
        ),
        "src/check_node_modules.js": "ipcMain.on('audit-channel', () => {});",
        "node_modules/pkg/index.js": "ipcMain.on('ignored-vendor-channel', () => {});",
    }
    asar_file = tmp_path / "minified.asar"
    asar_file.write_bytes(create_test_asar(files))

    report = inspect_electron_app(str(asar_file))
    assert report["is_electron"] is True
    findings = {f["setting"]: f["value"] for f in report["security_findings"]}
    assert findings == {
        "nodeIntegration": True,
        "contextIsolation": False,
        "webSecurity": False,
    }
    channels = {c["channel"] for c in report["ipc_channels"]}
    assert "audit-channel" in channels
    assert "ignored-vendor-channel" not in channels
