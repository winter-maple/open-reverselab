"""Comprehensive P1 regression tests for H1 (path/ASAR boundaries), H2 (NTFS junction safety), and H4 (release gate)."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core import electron_inspect, toolchain, winlinks  # noqa: E402
from reverselab_mcp import config, paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import (  # noqa: E402
    crypto_unpack,
    debug_scripts,
    ioc_extract,
    mutations,
    procmon_filters,
    rea_bridge,
    sample_crud,
    sigma_stub,
    unpack_intake,
    workspace_crud,
    yara_stub,
)

public_release_check = load_script_module("scripts/misc/public_release_check.py", "public_release_check_p1")
GATE = ROOT / "scripts" / "misc" / "public_release_check.py"


def _make_asar(dest: Path, files: dict[str, tuple[int, int]] | dict[str, str], payload: bytes | None = None) -> Path:
    if payload is None:
        header_files: dict[str, dict[str, Any]] = {}
        offset = 0
        raw_payload = b""
        for name, content in files.items():
            assert isinstance(content, str)
            b = content.encode("utf-8")
            header_files[name] = {"size": len(b), "offset": str(offset)}
            raw_payload += b
            offset += len(b)
    else:
        header_files = {
            name: {"offset": str(off), "size": sz}
            for name, (off, sz) in files.items()  # type: ignore[misc]
        }
        raw_payload = payload

    header_json = json.dumps({"files": header_files}).encode("utf-8")
    json_len = len(header_json)
    header = struct.pack("<IIII", 4, json_len + 8, json_len + 4, json_len) + header_json
    dest.write_bytes(header + raw_payload)
    return dest


def _isolate_mcp_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    dirs = {
        "root": tmp_path,
        "exports": tmp_path / "exports",
        "iocs": tmp_path / "exports" / "windows" / "iocs",
        "sigma": tmp_path / "exports" / "windows" / "sigma",
        "yara": tmp_path / "exports" / "windows" / "yara",
        "unpack": tmp_path / "exports" / "unpack",
        "notes": tmp_path / "notes",
        "patches": tmp_path / "patches",
        "projects": tmp_path / "projects",
        "reports": tmp_path / "reports",
        "samples": tmp_path / "samples",
        "scripts": tmp_path / "scripts",
        "debug": tmp_path / "scripts" / "windows" / "debug",
        "procmon": tmp_path / "scripts" / "windows" / "procmon",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(config, "DATA_ROOT", None)
    monkeypatch.setattr(config, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(paths, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(paths, "DATA_ROOT", None)
    monkeypatch.setattr(paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(paths, "GENERATED_ROOTS", [dirs["exports"], dirs["patches"], dirs["projects"], dirs["reports"]])

    monkeypatch.setattr(ioc_extract, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(ioc_extract, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(sigma_stub, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(sigma_stub, "SIGMA_EXPORTS_DIR", dirs["sigma"])
    monkeypatch.setattr(yara_stub, "IOC_EXPORTS_DIR", dirs["iocs"])
    monkeypatch.setattr(yara_stub, "YARA_EXPORTS_DIR", dirs["yara"])
    monkeypatch.setattr(crypto_unpack, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(crypto_unpack, "DEBUG_SCRIPTS_DIR", dirs["debug"])
    monkeypatch.setattr(crypto_unpack, "SCRIPTS_DIR", dirs["scripts"])
    monkeypatch.setattr(debug_scripts, "DEBUG_SCRIPTS_DIR", dirs["debug"])
    monkeypatch.setattr(procmon_filters, "PROCMON_FILTERS_DIR", dirs["procmon"])
    monkeypatch.setattr(unpack_intake, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(unpack_intake, "UNPACK_EXPORTS_DIR", dirs["unpack"])
    monkeypatch.setattr(rea_bridge, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(sample_crud, "SAMPLES_DIR", dirs["samples"])
    monkeypatch.setattr(sample_crud, "DATA_ROOT", None)
    monkeypatch.setattr(mutations, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mutations, "DATA_ROOT", None)
    monkeypatch.setattr(
        mutations, "GENERATED_ROOTS", [dirs["exports"], dirs["patches"], dirs["projects"], dirs["reports"]]
    )
    monkeypatch.setattr(mutations, "PATCHES_DIR", dirs["patches"])
    monkeypatch.setattr(mutations, "PROJECTS_DIR", dirs["projects"])
    monkeypatch.setattr(mutations, "REPORTS_DIR", dirs["reports"])
    monkeypatch.setattr(workspace_crud, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(workspace_crud, "DATA_ROOT", None)
    monkeypatch.setattr(workspace_crud, "EXPORTS_ROOT", dirs["exports"])
    monkeypatch.setattr(workspace_crud, "NOTES_DIR", dirs["notes"])
    monkeypatch.setattr(workspace_crud, "REPORTS_DIR", dirs["reports"])
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", dirs["scripts"])
    monkeypatch.setattr(workspace_crud, "PATCHES_DIR", dirs["patches"])
    monkeypatch.setattr(workspace_crud, "PROJECTS_DIR", dirs["projects"])
    monkeypatch.setattr(
        workspace_crud,
        "ARTIFACT_ROOTS",
        [dirs["notes"], dirs["reports"], dirs["scripts"], dirs["exports"], dirs["patches"], dirs["projects"]],
    )
    monkeypatch.setattr(workspace_crud, "ALLOWED_SCRIPT_OVERRIDE_DIRS", [dirs["debug"], dirs["procmon"]])
    return dirs


# ── H1: with_suffix() escape, ensure_under() resolved path usage, root_itself, ASAR limits ──


def test_h1_with_suffix_root_escape_rejected_across_ioc_sigma_yara(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dirs = _isolate_mcp_roots(tmp_path, monkeypatch)
    note = dirs["notes"] / "finding.md"
    note.write_text("C2 URL: https://c2.example.invalid/beacon\n", encoding="utf-8")

    # 1. ioc_extract: output_path="exports/windows/iocs" must be rejected and NOT create exports/windows/iocs.json
    with pytest.raises(ToolError, match="root directory itself"):
        ioc_extract.extract_iocs_from_summary(note_path=str(note), output_path="exports/windows/iocs")
    assert not (dirs["exports"] / "windows" / "iocs.json").exists()
    assert not (dirs["exports"] / "windows" / "iocs.md").exists()

    # Valid extraction succeeds and produces IOC JSON for downstream tests
    ok_ioc = ioc_extract.extract_iocs_from_summary(note_path=str(note), output_path="exports/windows/iocs/demo")
    assert Path(ok_ioc["json_path"]).parent == dirs["iocs"].resolve()
    assert Path(ok_ioc["markdown_path"]).parent == dirs["iocs"].resolve()

    # refine_ioc_sources also blocks root escape
    with pytest.raises(ToolError, match="root directory itself"):
        ioc_extract.refine_ioc_sources(ok_ioc["json_path"], output_path="exports/windows/iocs")
    assert not (dirs["exports"] / "windows" / "iocs.json").exists()

    # 2. sigma_stub: output_path="exports/windows/sigma" must be rejected and NOT create exports/windows/sigma.yml
    with pytest.raises(ToolError, match="root directory itself"):
        sigma_stub.make_sigma_stub(ioc_json_path=ok_ioc["json_path"], output_path="exports/windows/sigma")
    assert not (dirs["exports"] / "windows" / "sigma.yml").exists()
    assert not (dirs["exports"] / "windows" / "sigma.json").exists()

    # 3. yara_stub: output_path="exports/windows/yara" must be rejected and NOT create exports/windows/yara.yar
    with pytest.raises(ToolError, match="root directory itself"):
        yara_stub.make_yara_stub(ioc_json_path=ok_ioc["json_path"], output_path="exports/windows/yara")
    assert not (dirs["exports"] / "windows" / "yara.yar").exists()
    assert not (dirs["exports"] / "windows" / "yara.json").exists()


def test_h1_crypto_debug_procmon_unpack_parser_and_rea_bridge_reject_root_and_use_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dirs = _isolate_mcp_roots(tmp_path, monkeypatch)

    # crypto_unpack._plan_path rejects root itself & returns resolved path
    with pytest.raises(ToolError, match="directory root itself"):
        crypto_unpack._plan_path("demo.exe", "both", "exports/unpack")
    plan_dest = crypto_unpack._plan_path("demo.exe", "both", "exports/unpack/sub/../plan.json")
    assert plan_dest == (dirs["unpack"] / "plan.json").resolve()
    assert ".." not in plan_dest.parts

    # debug_scripts._resolve_output_path rejects root itself & returns resolved path
    with pytest.raises(ToolError, match="directory root itself"):
        debug_scripts._resolve_output_path("scripts/windows/debug", "demo.exe")
    dbg_dest = debug_scripts._resolve_output_path("scripts/windows/debug/sub/../bp.txt", "demo.exe")
    assert dbg_dest == (dirs["debug"] / "bp.txt").resolve()

    # procmon_filters._resolve_output_path rejects root itself (no scripts/windows/procmon.csv escape)
    with pytest.raises(ToolError, match="directory root itself"):
        procmon_filters._resolve_output_path("scripts/windows/procmon", "demo.exe")
    assert not (dirs["scripts"] / "windows" / "procmon.csv").exists()
    pm_dest = procmon_filters._resolve_output_path("scripts/windows/procmon/sub/../plan.md", "demo.exe")
    assert pm_dest == (dirs["procmon"] / "plan.md").resolve()

    # unpack_intake._parser rejects root itself & writes resolved path
    frida_json = dirs["exports"] / "frida.json"
    frida_json.write_text(json.dumps({"messages": []}), encoding="utf-8")
    with pytest.raises(ToolError, match="directory root itself"):
        unpack_intake.parse_android_crypto_unpack_result(str(frida_json), output_path="exports/unpack")
    parsed_ok = unpack_intake.parse_android_crypto_unpack_result(
        str(frida_json), output_path="exports/unpack/sub/../parsed.json"
    )
    assert Path(parsed_ok["output_path"]) == (dirs["unpack"] / "parsed.json").resolve()

    # rea_bridge.analyze_electron_app rejects extract_to="exports" (root itself)
    asar_path = dirs["samples"] / "app.asar"
    _make_asar(asar_path, {"main.js": "console.log(1);"})
    with pytest.raises(ToolError, match="exports root directory itself"):
        rea_bridge.analyze_electron_app(str(asar_path), extract_to="exports")


def test_h1_electron_asar_bomb_and_directory_junction_guard(tmp_path: Path) -> None:
    # Shared (offset, size) bomb across many entries
    payload = b"A" * 512
    bomb_entries = {
        ".": (0, 4),
        "": (0, 4),
        "a/..": (0, 4),
        **{f"copy_{i}.js": (0, len(payload)) for i in range(10)},
    }
    asar_path = _make_asar(tmp_path / "shared_bomb.asar", bomb_entries, payload=payload)
    arc = electron_inspect.AsarArchive(str(asar_path))
    arc.load()

    with pytest.raises(ValueError, match="max_total_bytes"):
        arc.extract_all(str(tmp_path / "ext_bytes"), max_total_bytes=1024, max_files=100)

    with pytest.raises(ValueError, match="max_files"):
        arc.extract_all(str(tmp_path / "ext_files"), max_total_bytes=1024 * 1024, max_files=3)

    # inspect_electron_app directory mode must not traverse NTFS junction
    if sys.platform == "win32":
        import _winapi

        ext_dir = tmp_path / "outside_electron"
        ext_dir.mkdir()
        (ext_dir / "leak.js").write_text("ipcMain.handle('leaked-channel', () => {});", encoding="utf-8")

        app_dir = tmp_path / "app_dir"
        app_dir.mkdir()
        (app_dir / "package.json").write_text('{"name":"demo","dependencies":{"electron":"^30.0.0"}}', encoding="utf-8")
        (app_dir / "main.js").write_text("ipcMain.handle('local-channel', () => {});", encoding="utf-8")
        _winapi.CreateJunction(str(ext_dir), str(app_dir / "linked_sub"))

        report = electron_inspect.inspect_electron_app(str(app_dir))
        channels = {c["channel"] for c in report["ipc_channels"]}
        assert "local-channel" in channels
        assert "leaked-channel" not in channels


# ── H2: Junction protection bypasses, safe_walk, safe_rmtree, DATA_ROOT script root, toolchain ──


def test_h2_workspace_crud_script_protection_blocks_data_root_override_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    data = tmp_path / "lab-data"
    repo_debug = repo / "scripts" / "windows" / "debug"
    data_debug = data / "scripts" / "windows" / "debug"
    repo_debug.mkdir(parents=True)
    data_debug.mkdir(parents=True)

    monkeypatch.setattr(paths, "REVERSE_ROOT", repo)
    monkeypatch.setattr(paths, "DATA_ROOT", data)
    monkeypatch.setattr(workspace_crud, "REVERSE_ROOT", repo)
    monkeypatch.setattr(workspace_crud, "DATA_ROOT", data)
    monkeypatch.setattr(workspace_crud, "SCRIPTS_DIR", repo / "scripts")
    monkeypatch.setattr(workspace_crud, "ALLOWED_SCRIPT_OVERRIDE_DIRS", [repo_debug])

    # Must refuse operating on DATA_ROOT equivalent of override dir itself
    with pytest.raises(ToolError, match="protected script directory itself"):
        workspace_crud._check_script_protection(data_debug.resolve(), "delete")

    # Child file inside DATA_ROOT equivalent remains allowed
    workspace_crud._check_script_protection((data_debug / "bp.txt").resolve(), "write")


def test_h2_junction_bypass_sub_dotdot_and_safe_delete_list_and_toolchain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        pytest.skip("NTFS junction tests require Windows")

    import _winapi

    dirs = _isolate_mcp_roots(tmp_path, monkeypatch)
    external = tmp_path / "external_real_data"
    (external / "sub").mkdir(parents=True)
    precious = external / "sub" / "precious.bin"
    precious.write_bytes(b"KEEP_ME")

    # 1. workspace_crud: exports/junc/sub/.. must be blocked by _check_not_junction_mount
    junc = dirs["exports"] / "junc"
    _winapi.CreateJunction(str(external), str(junc))

    with pytest.raises(ToolError, match="junction/symlink mount point"):
        workspace_crud.workspace_delete_artifact("exports/junc/sub/..", dry_run=False)
    with pytest.raises(ToolError, match="junction/symlink mount point"):
        mutations.delete_generated_artifact("exports/junc/sub/..", dry_run=False)
    assert precious.is_file()

    # 2. Deleting a regular parent directory containing a child junction uses safe_rmtree
    # and removes ONLY the junction, leaving external_real_data untouched.
    parent_case = dirs["exports"] / "case_with_junc"
    parent_case.mkdir()
    (parent_case / "local.txt").write_text("temp", encoding="utf-8")
    _winapi.CreateJunction(str(external), str(parent_case / "ext_link"))

    workspace_crud.workspace_delete_artifact(str(parent_case), dry_run=False)
    assert not parent_case.exists()
    assert precious.is_file() and precious.read_bytes() == b"KEEP_ME"

    # Also test _remove_path directly on a Windows directory junction (os.rmdir, no PermissionError)
    direct_junc = dirs["exports"] / "direct_junc"
    _winapi.CreateJunction(str(external), str(direct_junc))
    workspace_crud._remove_path(direct_junc)
    assert not direct_junc.exists()
    assert precious.is_file()

    # 3. list_generated_artifacts and list_samples must NOT traverse junctions or crash
    _winapi.CreateJunction(str(external), str(dirs["samples"] / "ext_samples"))
    (dirs["samples"] / "real.bin").write_bytes(b"1234")
    listed_samples = sample_crud.list_samples()
    sample_names = [s["name"] for s in listed_samples["samples"]]
    assert sample_names == ["real.bin"]

    listed_gen = mutations.list_generated_artifacts(root="exports")
    assert all("precious.bin" not in item["path"] for item in listed_gen["artifacts"])

    # 4. toolchain.resolve_registry_path with ** must NOT traverse junctions, and preserves absolute prefixes
    ext_tools = tmp_path / "external_tools" / "Cutter-v9.9.9"
    ext_tools.mkdir(parents=True)
    ext_cutter = ext_tools / "cutter.exe"
    ext_cutter.write_bytes(b"external")
    os.utime(ext_cutter, (1_900_000_000, 1_900_000_000))

    local_tools = tmp_path / "tools" / "windows" / "Cutter-v2.5.0"
    local_tools.mkdir(parents=True)
    local_cutter = local_tools / "cutter.exe"
    local_cutter.write_bytes(b"local")
    os.utime(local_cutter, (1_800_000_000, 1_800_000_000))

    _winapi.CreateJunction(str(ext_tools), str(tmp_path / "tools" / "windows" / "Cutter-junc"))
    resolved_tool = toolchain.resolve_registry_path("tools/windows/Cutter-*/**/cutter.exe", tmp_path)
    assert resolved_tool == local_cutter.resolve()

    # Absolute wildcard pattern must retain its drive/root prefix
    abs_pattern = str(ext_tools.parent / "Cutter-*" / "**" / "cutter.exe")
    resolved_abs = toolchain.resolve_registry_path(abs_pattern, tmp_path)
    assert resolved_abs == ext_cutter.resolve()


def test_h2_has_reparse_ancestor_and_safe_walk_cross_platform(tmp_path: Path) -> None:
    # Even without Windows junctions, test symlink handling where OS permits it
    outside = tmp_path / "outside"
    (outside / "nested").mkdir(parents=True)
    (outside / "nested" / "secret.txt").write_text("secret", encoding="utf-8")

    ws = tmp_path / "ws"
    (ws / "dir").mkdir(parents=True)
    (ws / "dir" / "ok.txt").write_text("ok", encoding="utf-8")

    link = ws / "dir" / "sym"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        # Verify non-reparse behavior at minimum, then report the symlink skip honestly
        assert winlinks.has_reparse_ancestor(ws / "dir" / "ok.txt", stop_at=ws) is False
        pytest.skip(f"symlink creation not permitted: {exc}")

    assert winlinks.has_reparse_ancestor(link / "nested" / "..", stop_at=ws) is True
    walked = [Path(r) / f for r, _d, fs in winlinks.safe_walk(ws) for f in fs]
    assert ws / "dir" / "ok.txt" in walked
    assert all("secret.txt" not in str(p) for p in walked)

    winlinks.safe_rmtree(ws / "dir")
    assert not (ws / "dir").exists()
    assert (outside / "nested" / "secret.txt").is_file()


# ── H4: public_release_check kb/mcps tightening ──


def test_h4_public_release_check_kb_subdir_and_mcps_json_are_scanned(tmp_path: Path) -> None:
    # 1. scripts/kb/secret.env must NOT be exempted (only top-level kb/ is exempted)
    scripts_kb = tmp_path / "scripts" / "kb"
    scripts_kb.mkdir(parents=True)
    key_name = "API_" + "KEY"
    secret_val = "live_secret_" + "value_9999"
    (scripts_kb / "leak.env").write_text(f"{key_name}={secret_val}\n", encoding="utf-8")

    # 2. mcps/config.json must be scanned with JSON credential regex (not fall into `else:`)
    mcps_dir = tmp_path / "mcps"
    mcps_dir.mkdir(parents=True)
    json_key = "api_" + "key"
    (mcps_dir / "config.json").write_text(
        json.dumps({"color": "#123", json_key: secret_val}) + "\n",
        encoding="utf-8",
    )

    # 3. Top-level kb/ remains exempted for synthetic examples
    top_kb = tmp_path / "kb" / "demo"
    top_kb.mkdir(parents=True)
    (top_kb / "example.md").write_text(f"{key_name}={secret_val}\n", encoding="utf-8")

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(
        "scripts/kb/leak.env\nmcps/config.json\nkb/demo/example.md\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    joined = "\n".join(failures).replace("\\", "/")
    assert "scripts/kb/leak.env" in joined, failures
    assert "mcps/config.json" in joined, failures
    assert "kb/demo/example.md" not in joined, failures


def test_resolve_registry_path_preserves_junction_and_symlink_prefix(tmp_path: Path) -> None:
    ext_bin = tmp_path / "ext_bin"
    ext_bin.mkdir(parents=True)
    wrapper = ext_bin / "wrapper.bat"
    wrapper.write_text("@echo off\r\n", encoding="utf-8")

    ws = tmp_path / "ws"
    tools_dir = ws / "tools"
    tools_dir.mkdir(parents=True)
    link_bin = tools_dir / "bin"

    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(ext_bin), str(link_bin))
    else:
        try:
            link_bin.symlink_to(ext_bin, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

    expected = ws.resolve() / "tools" / "bin" / "wrapper.bat"
    assert toolchain.resolve_registry_path("tools/bin/wrapper.bat", ws) == expected
    assert toolchain.resolve_registry_path("tools/bin/wrapper*.bat", ws) == expected
    assert toolchain.resolve_registry_path("tools\\bin\\wrapper.bat", ws) == expected
