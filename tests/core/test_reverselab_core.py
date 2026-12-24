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

ROOT = Path(__file__).resolve().parents[2]


def test_root_pyproject_toml_valid_and_requires_311() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["name"] == "open-reverselab"
    assert data["project"]["requires-python"] == ">=3.11"
    packages_cfg = data["tool"]["setuptools"]["packages"]
    if isinstance(packages_cfg, list):
        assert "reverselab_core" in packages_cfg
    else:
        assert "reverselab_core*" in packages_cfg["find"]["include"]
    assert data["project"]["scripts"]["open-reverselab"] == "reverselab_core.cli:main"


def test_workspace_discovery_and_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from reverselab_core.workspace import (
        WorkspacePaths,
        discover_workspace_root,
        has_workspace_markers,
        is_linked_worktree,
    )

    ws = tmp_path / "ws"
    ws.mkdir()
    assert not has_workspace_markers(ws)
    (ws / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
    (ws / ".mcp.json").write_text("{}\n", encoding="utf-8")
    assert has_workspace_markers(ws)

    sub = ws / "a" / "b"
    sub.mkdir(parents=True)
    monkeypatch.delenv("REVERSELAB_ROOT", raising=False)
    root, overridden = discover_workspace_root(search_starts=(sub,))
    assert root == ws.resolve()
    assert overridden is False

    override_dir = tmp_path / "override"
    override_dir.mkdir()
    monkeypatch.setenv("REVERSELAB_ROOT", str(override_dir))
    root2, overridden2 = discover_workspace_root(search_starts=(sub,))
    assert root2 == override_dir.resolve()
    assert overridden2 is True

    monkeypatch.delenv("REVERSELAB_ROOT", raising=False)
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    with pytest.raises(RuntimeError, match="REVERSELAB_ROOT"):
        discover_workspace_root(search_starts=(empty,), structural_fallback=empty)

    monkeypatch.setenv("REVERSELAB_ROOT", "   ")
    root_ws, overridden_ws = discover_workspace_root(search_starts=(sub,))
    assert root_ws == ws.resolve()
    assert overridden_ws is False

    paths = WorkspacePaths.from_root(ws)
    assert paths.exports_root == ws.resolve() / "exports"
    assert paths.exports_triage_dir == ws.resolve() / "exports" / "windows" / "triage"
    assert paths.audit_log == ws.resolve() / "exports" / "misc" / "audit" / "reverse_lab_tools_audit.jsonl"
    assert paths.generated_roots == [paths.exports_root, paths.patches_dir, paths.projects_dir, paths.reports_dir]

    assert not is_linked_worktree(ws)
    (ws / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
    assert is_linked_worktree(ws)


def test_binary_primitives_pe_address_parity_and_adapter_shims(tmp_path: Path) -> None:
    from reverselab_core import (
        _binary,
        apk_inspect,
        electron_inspect,
        elf_inspect,
        firmware_inspect,
        go_inspect,
        macho_inspect,
        pe_inspect,
        python_bundle_inspect,
        rust_inspect,
    )
    from reverselab_core.adapters import (
        apk,
        electron,
        elf,
        firmware,
        go,
        macho,
        pe,
        python_bundle,
        rust,
    )
    from reverselab_core.bench.fixtures import PE_BRANCH_FILE_OFFSET, PE_BRANCH_RVA, build_pe_dotnet_fixture
    from reverselab_mcp import pe as mcp_pe
    from reverselab_mcp.errors import ToolError

    # _binary primitives
    assert _binary.shannon_entropy(b"") == 0.0
    assert _binary.shannon_entropy(b"AAAA", decimals=3) == 0.0
    assert _binary.shannon_entropy(bytes(range(256)), decimals=3) == 8.0
    assert _binary.shannon_entropy(bytes(range(256)), decimals=4) == 8.0
    assert _binary.read_cstr(b"abc\x00def", 0, require_nul=True) == "abc"
    assert _binary.read_cstr(b"abcdef", 0, max_len=4, require_nul=True) == ""
    assert _binary.read_cstr(b" hi \x00x", 0, end_limit=6, strip=True) == "hi"
    assert _binary.u16_le(b"\x34\x12", 0) == 0x1234
    assert _binary.u32_le(b"\x78\x56\x34\x12", 0) == 0x12345678
    assert _binary.u64_le(b"\x01\x00\x00\x00\x00\x00\x00\x80", 0) == 0x8000000000000001

    sample = tmp_path / "demo.exe"
    sample.write_bytes(build_pe_dotnet_fixture())
    head, tail, size = _binary.read_head_and_tail(sample, head_size=16, tail_size=16)
    assert head[:2] == b"MZ"
    assert len(tail) == 16
    assert size == sample.stat().st_size

    # Unified PE address resolution parity (ValueError in core -> ToolError in MCP wrapper)
    assert pe.pe_info(sample) == mcp_pe.pe_info(sample)
    assert pe.rva_to_offset(sample, PE_BRANCH_RVA)["file_offset"] == PE_BRANCH_FILE_OFFSET
    assert mcp_pe.rva_to_offset(sample, PE_BRANCH_RVA)["file_offset"] == PE_BRANCH_FILE_OFFSET
    with pytest.raises(ValueError, match="not bool"):
        pe.address_to_offset(sample, True)  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="not bool"):
        mcp_pe.address_to_offset(sample, True)  # type: ignore[arg-type]

    # Backward-compatibility shims forward exact callables
    assert apk_inspect.inspect_apk is apk.inspect_apk
    assert electron_inspect.inspect_electron_app is electron.inspect_electron_app
    assert elf_inspect.inspect_elf is elf.inspect_elf
    assert firmware_inspect.inspect_firmware_image is firmware.inspect_firmware_image
    assert go_inspect.inspect_go_binary is go.inspect_go_binary
    assert go_inspect.BUILDINFO_MAGIC == go.BUILDINFO_MAGIC
    assert macho_inspect.inspect_macho is macho.inspect_macho
    assert pe_inspect.inspect_pe is pe.inspect_pe
    assert pe_inspect.address_to_offset is pe.address_to_offset
    assert python_bundle_inspect.inspect_python_bundle is python_bundle.inspect_python_bundle
    assert rust_inspect.inspect_rust_binary is rust.inspect_rust_binary


def test_http_safety_validates_scheme_and_blocks_file_redirect() -> None:
    assert validate_http_url("https://example.com/a") is None
    assert validate_http_url("http://127.0.0.1:8080") is None
    assert validate_http_url("file:///etc/passwd") is not None
    assert validate_http_url("gopher://127.0.0.1:6379") is not None
    assert validate_http_url("http://example.invalid/\r\nX: 1") is not None
    assert validate_http_url("http://example.invalid/\x00") is not None
    assert validate_http_url("http://example.invalid:99999") is not None
    assert validate_http_url("http://example.invalid:abc") is not None

    handler = SafeRedirectHandler()
    req = urllib.request.Request("http://example.com/start")
    with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")  # type: ignore[arg-type]
    with pytest.raises(urllib.error.URLError, match="unsafe redirect target"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://")  # type: ignore[arg-type]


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
        / "reverselab_mcp"
        / "tools"
        / "rea_bridge.py"
    ).read_text(encoding="utf-8")
    assert "from reverselab_core.adapters import" in src
    assert "inspect_go_binary" in src
    assert "inspect_electron_app" in src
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

    # Synthetic Mach-O 64-bit little-endian ARM64 Go binary
    macho_ver = b"go1.23.0"
    macho_mod = b"path\texample.invalid/agent\n"
    macho_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    macho_blob = (
        macho_hdr
        + b"\x00" * 32
        + BUILDINFO_MAGIC
        + bytes([8, 2])
        + b"\x00" * 16
        + bytes([len(macho_ver)])
        + macho_ver
        + bytes([len(macho_mod)])
        + macho_mod
    )
    macho_go = tmp_path / "agent_arm64.macho"
    macho_go.write_bytes(macho_blob)
    macho_res = inspect_go_binary(str(macho_go))
    assert macho_res["is_go"] is True
    assert macho_res["format"] == "macho"
    assert macho_res["architecture"] == "arm64"
    assert macho_res["compiler_version"] == "go1.23.0"
    assert macho_res["module_path"] == "example.invalid/agent"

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


def test_toolchain_resolve_tool_by_id_supports_safe_probe_and_command(tmp_path: Path) -> None:
    from reverselab_core.toolchain import resolve_tool_by_id

    tool_a = tmp_path / "tools" / "bin" / "alpha.exe"
    tool_b = tmp_path / "tools" / "bin" / "beta.exe"
    tool_a.parent.mkdir(parents=True)
    tool_a.write_bytes(b"MZ")
    tool_b.write_bytes(b"MZ")
    reg = tmp_path / "tools" / "ai-tool-registry.json"
    reg.write_text(
        json.dumps(
            {
                "tools": [
                    {"id": "demo.alpha", "safe_probe": {"path": "tools/bin/alpha.exe"}},
                    {"id": "demo.beta", "command": "tools/bin/beta.exe"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert resolve_tool_by_id("demo.alpha", tmp_path) == tool_a.resolve()
    assert resolve_tool_by_id("demo.beta", tmp_path) == tool_b.resolve()


def test_resolve_manifest_path_checks_boundary_before_existence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    ws = tmp_path / "ws"
    ws.mkdir()
    outside_missing = tmp_path / "outside" / "ai_manifest.json"
    with pytest.raises(ValueError, match="outside workspace root"):
        resolve_manifest_path(str(outside_missing), ws)


def test_asar_extract_all_blocks_windows_reserved_device_names(tmp_path: Path) -> None:
    from reverselab_core.electron_inspect import AsarArchive

    payload = b"hello"
    header = json.dumps(
        {
            "files": {
                "sub": {"files": {"CON.txt": {"size": len(payload), "offset": "0"}}},
                "LPT1": {"files": {"bad.js": {"size": len(payload), "offset": "0"}}},
                "safe.js": {"size": len(payload), "offset": "0"},
            }
        }
    ).encode("utf-8")
    pad_len = (4 - (len(header) % 4)) % 4
    header_padded = header + b"\x00" * pad_len
    pickle_len = 4 + len(header_padded)
    payload_size = 4 + pickle_len
    asar_path = tmp_path / "reserved.asar"
    asar_path.write_bytes(struct.pack("<IIII", 4, payload_size, pickle_len, len(header)) + header_padded + payload)

    out_dir = tmp_path / "extracted"
    archive = AsarArchive(str(asar_path))
    archive.load()
    extracted = archive.extract_all(str(out_dir))
    assert extracted == 1
    assert (out_dir / "safe.js").read_bytes() == payload
    assert not (out_dir / "sub").exists()
    assert not (out_dir / "LPT1").exists()


def test_phase4_boards_http_safety_stdio_and_kb_index_sync(tmp_path: Path) -> None:
    import ssl
    import urllib.request

    from reverselab_core.boards import (
        KB_BOARDS,
        KB_TO_WORKSPACE_BOARD,
        WORKSPACE_BOARDS,
        WORKSPACE_TO_KB_BOARDS,
        kb_boards_for_workspace,
        workspace_board_for_kb,
    )
    from reverselab_core.http_safety import StrictProxyHandler, ssl_context
    from reverselab_core.kb_index_sync import dump_kb_index, is_routable, mirror_bundled_kb_index
    from reverselab_core.stdio import configure_utf8_stdio

    # Workspace <-> KB canonical board mapping covers every board
    assert set(WORKSPACE_TO_KB_BOARDS) == set(WORKSPACE_BOARDS)
    assert set(KB_TO_WORKSPACE_BOARD) == set(KB_BOARDS)
    assert kb_boards_for_workspace("android") == ("apk-reverse",)
    assert kb_boards_for_workspace("windows") == ("pe-reverse", "windows")
    assert kb_boards_for_workspace("misc") == ()
    assert workspace_board_for_kb("apk") == "android"
    assert workspace_board_for_kb("pe") == "windows"
    with pytest.raises(ValueError, match="unknown workspace board"):
        kb_boards_for_workspace("nonexistent")

    # Shared SSL context & StrictProxyHandler
    assert ssl_context(verify=True).verify_mode == ssl.CERT_REQUIRED
    insecure_ctx = ssl_context(verify=False)
    assert insecure_ctx.verify_mode == ssl.CERT_NONE
    assert insecure_ctx.check_hostname is False

    handler = StrictProxyHandler({"http": "http://u:p@127.0.0.1:8080", "https": "http://u:p@127.0.0.1:8080"})
    req = urllib.request.Request("https://example.invalid/ping")
    assert handler.proxy_open(req, "http://u:p@127.0.0.1:8080", "https") is None
    assert req.get_header("Proxy-authorization", "").startswith("Basic ")
    with pytest.raises(RuntimeError, match="https://"):
        handler.proxy_open(urllib.request.Request("https://example.invalid/ping"), "https://127.0.0.1:8443", "https")

    # Safe stdio configuration helper
    configure_utf8_stdio()

    # Shared KB index sync helpers
    assert is_routable("ghidra") is True
    assert is_routable("x64") is False
    assert is_routable("hook") is False

    rendered = dump_kb_index({"board": "general", "entries": [{"id": "demo", "signals": ["ghidra"], "files": ["a.md"]}]})
    assert json.loads(rendered)["entries"][0]["id"] == "demo"

    src_index = tmp_path / "kb" / "general" / "techniques" / "kb-index.json"
    src_index.parent.mkdir(parents=True)
    src_index.write_text(rendered, encoding="utf-8")
    assert mirror_bundled_kb_index("general", src_index, tmp_path, check=True) is True
    assert mirror_bundled_kb_index("general", src_index, tmp_path, check=False) is True
    assert mirror_bundled_kb_index("general", src_index, tmp_path, check=True) is False


def test_kb_index_sync_handles_scalar_signals_and_malformed_index(tmp_path: Path) -> None:
    from reverselab_core.kb_index_sync import collect_article_signals, rebuild_board, sync_board

    article = tmp_path / "sample.md"
    article.write_text(
        "---\nsignals: \"frida\"\nkeywords: 42\n---\n# Body\n",
        encoding="utf-8",
    )
    curated, keywords = collect_article_signals(article)
    assert curated == ["frida"]
    assert keywords == []

    tech_dir = tmp_path / "kb" / "general" / "techniques"
    tech_dir.mkdir(parents=True)
    index_path = tech_dir / "kb-index.json"

    # Non-object kb-index.json raises ValueError cleanly
    index_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        rebuild_board("general", root=tmp_path)
    with pytest.raises(ValueError, match="JSON object"):
        sync_board("general", root=tmp_path)

    # Non-list signals/files inside entries are tolerated
    (tech_dir / "sample.md").write_text("---\nsignals:\n  - ghidra\n---\n", encoding="utf-8")
    index_path.write_text(
        json.dumps({"board": "general", "entries": ["bad", {"id": "e1", "signals": "oops", "files": ["sample.md"]}]}),
        encoding="utf-8",
    )
    res = rebuild_board("general", root=tmp_path, write=True)
    assert res["entries"] == 1
    assert sync_board("general", root=tmp_path, check=True) == 0


def test_cli_profile_respects_per_root_profile_file_in_same_process(tmp_path: Path, monkeypatch, capsys) -> None:
    from reverselab_core import cli

    monkeypatch.delenv("REVERSELAB_MCP_PROFILE", raising=False)
    root_a = tmp_path / "ws_a"
    root_b = tmp_path / "ws_b"
    root_a.mkdir()
    root_b.mkdir()

    assert cli.main(["profile", "--set", "pe", "--root", str(root_a), "--json"]) == 0
    set_out = json.loads(capsys.readouterr().out)
    assert set_out["active_profile"] == "pe"

    assert cli.main(["profile", "--root", str(root_a), "--json"]) == 0
    info_a = json.loads(capsys.readouterr().out)
    assert info_a["active_profile"] == "pe"

    assert cli.main(["profile", "--root", str(root_b), "--json"]) == 0
    info_b = json.loads(capsys.readouterr().out)
    assert info_b["active_profile"] == "all"


def test_resolve_manifest_path_rejects_empty_nul_and_directory(tmp_path: Path) -> None:
    for bad in ("", "   ", "cases/bad\x00/ai_manifest.json"):
        with pytest.raises(ValueError):
            resolve_manifest_path(bad, tmp_path)

    dir_manifest = tmp_path / "cases" / "dir-case" / "ai_manifest.json"
    dir_manifest.mkdir(parents=True)
    with pytest.raises(FileNotFoundError, match="manifest not found"):
        resolve_manifest_path(str(dir_manifest), tmp_path)


def test_kb_search_guards_scalar_signals_files_and_bad_priority(tmp_path: Path) -> None:
    from reverselab_core.kb_search import score_entry, search_board_dir, search_entries

    scalar_entry = {"id": "e1", "signals": "jwt", "files": "a.md", "priority": "high"}
    assert score_entry("jw", scalar_entry) == 0
    assert score_entry("a.", scalar_entry) == 0

    entries = [
        {"id": "jwt_str_prio", "signals": ["jwt"], "files": ["a.md"], "priority": "high"},
        {"id": "jwt_bool_prio", "signals": ["jwt"], "files": ["b.md"], "priority": True},
        {"id": "jwt_nan_prio", "signals": ["jwt"], "files": ["c.md"], "priority": float("nan")},
        {"id": "jwt_real_prio", "signals": ["jwt"], "files": ["d.md"], "priority": 5},
    ]
    results = search_entries("jwt", entries, board="ctf-website")
    assert results[0]["entry"]["id"] == "jwt_real_prio"
    assert all(r["priority"] == 0 for r in results[1:])

    tech_dir = tmp_path / "techniques"
    tech_dir.mkdir()
    (tech_dir / "kb-index.json").write_text(
        json.dumps(
            {
                "version": "1",
                "entries": [
                    {"id": "jwt_ok", "signals": "jwt", "files": "jwt.md", "priority": "bad"},
                ],
            }
        ),
        encoding="utf-8",
    )
    hits, err = search_board_dir("jwt", "ctf-website", tech_dir)
    assert err == ""
    assert len(hits) == 1
    assert hits[0]["signals"] == []
    assert hits[0]["files"] == []
    assert hits[0]["priority"] == 0




