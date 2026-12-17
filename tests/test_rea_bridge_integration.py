import json
import shutil
import subprocess
import sys
from pathlib import Path
import pytest

MCP_ROOT = Path(__file__).resolve().parents[1] / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp import config as mcp_config, evidence_ledger, paths as mcp_paths  # noqa: E402
from reverselab_mcp.tools import rea_bridge  # noqa: E402
from conftest import go_command  # noqa: E402


@pytest.fixture(autouse=True)
def _allow_external_tmp_path_and_isolate_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow pytest's external system tmp_path and keep test evidence out of repo exports/."""
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [*mcp_paths.ALLOWED_ROOTS, tmp_path])
    monkeypatch.setattr(mcp_config, "ALLOWED_ROOTS", [*mcp_config.ALLOWED_ROOTS, tmp_path])
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "evidence")


def _make_asar(dest: Path, files: dict[str, str]) -> Path:
    import struct
    header_files = {}
    offset = 0
    payload = b""
    for name, content in files.items():
        b = content.encode("utf-8")
        header_files[name] = {"size": len(b), "offset": str(offset)}
        payload += b
        offset += len(b)

    header_json = json.dumps({"files": header_files}).encode("utf-8")
    json_len = len(header_json)
    header = struct.pack("<IIII", 4, json_len + 8, json_len + 4, json_len) + header_json
    dest.write_bytes(header + payload)
    return dest


def test_electron_analysis_to_evidence_view_pipeline(tmp_path):
    asar_path = tmp_path / "app.asar"
    _make_asar(
        asar_path,
        {
            "package.json": json.dumps({"name": "desktop-agent", "version": "1.0.0", "main": "main.js"}),
            "main.js": (
                "const { ipcMain, BrowserWindow } = require('electron');\n"
                "const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\n"
                "ipcMain.handle('sec-cmd-1', () => {});\n"
                "ipcMain.handle('sec-cmd-2', () => {});\n"
                "ipcMain.handle('other-cmd', () => {});\n"
            ),
            "preload.js": (
                "const { ipcRenderer, contextBridge } = require('electron');\n"
                "contextBridge.exposeInMainWorld('agentApi', { call: () => ipcRenderer.invoke('sec-cmd-1') });\n"
            ),
        },
    )

    # 1. Run analyze_electron_app
    report = rea_bridge.analyze_electron_app(str(asar_path))
    assert report["is_electron"] is True
    assert "evidence_id" in report
    ev_id = report["evidence_id"]
    assert ev_id.startswith("ev_analyze_electron_app_")

    # 2. Slicing with inspect_analysis_view (summary facet)
    summary_view = rea_bridge.inspect_analysis_view(ev_id, facet="summary")
    assert "ipc_channels" in summary_view["available_facets"]
    assert summary_view["facet_counts"]["ipc_channels"] == 3

    # 3. Paginating ipc_channels facet
    page = rea_bridge.inspect_analysis_view(ev_id, facet="ipc_channels", offset=0, limit=2)
    assert page["total_available"] == 3
    assert len(page["items"]) == 2
    assert page["has_more"] is True
    assert page["next_offset"] == 2

    # 4. Filter query on ipc_channels
    filtered = rea_bridge.inspect_analysis_view(
        ev_id, facet="ipc_channels", offset=0, limit=10, filter_query="sec-cmd"
    )
    assert filtered["total_filtered"] == 2
    assert len(filtered["items"]) == 2

    # 5. Check security_findings facet
    sec_page = rea_bridge.inspect_analysis_view(ev_id, facet="security_findings", offset=0, limit=10)
    settings = {item["setting"] for item in sec_page["items"]}
    assert "nodeIntegration" in settings
    assert "contextIsolation" in settings


@pytest.mark.skipif(shutil.which("go") is None, reason="Go compiler not installed")
def test_go_inspection_to_evidence_view_pipeline(tmp_path):
    src = tmp_path / "main.go"
    src.write_text("""package main
import "fmt"
func CoreSecurityRoutine() { fmt.Println("active") }
func main() { CoreSecurityRoutine() }
""")
    exe = tmp_path / "app.exe"
    subprocess.run(go_command("build", "-o", str(exe), str(src)), check=True, cwd=str(tmp_path))

    # 1. Run inspect_go_binary
    report = rea_bridge.inspect_go_binary(str(exe), max_user_funcs=50)
    assert report["is_go"] is True
    assert "evidence_id" in report
    ev_id = report["evidence_id"]
    assert ev_id.startswith("ev_inspect_go_binary_")

    # 2. Slice user_functions facet with filter_query
    view = rea_bridge.inspect_analysis_view(
        ev_id, facet="user_functions", offset=0, limit=20, filter_query="CoreSecurityRoutine"
    )
    assert view["total_filtered"] >= 1
    assert any("CoreSecurityRoutine" in fn for fn in view["items"])
    # 3. Check evidence ledger listing
    records_resp = rea_bridge.list_evidence_records(limit=20)
    assert records_resp["total_records"] > 0
    assert any(r["evidence_id"] == ev_id for r in records_resp["records"])
