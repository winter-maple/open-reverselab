"""P2 工程配置守卫 + Android 核心文件传输与高层 Recipe 确定性行为测试。"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from conftest import patch_android_everywhere

ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp import audit as mcp_audit  # noqa: E402
from reverselab_mcp import paths as mcp_paths  # noqa: E402
from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools.android_mumu import _recipes, _transfer  # noqa: E402


def _read_audit_entries() -> list[dict[str, Any]]:
    log_path = mcp_audit.audit_log_path()
    if not log_path.exists():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ── 1. Android 文件传输行为测试：android_push_file / android_pull_file ──


def test_android_push_file_rejects_outside_allowed_roots_and_empty_remote(tmp_path, monkeypatch):
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "payload.bin"
    outside_file.write_bytes(b"outside")
    inside_file = allowed_dir / "ok.bin"
    inside_file.write_bytes(b"ok")

    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [allowed_dir])

    with pytest.raises(ToolError, match="outside allowed roots"):
        _transfer.android_push_file(str(outside_file), "/data/local/tmp/payload.bin")

    with pytest.raises(ToolError, match="remote_path is required"):
        _transfer.android_push_file(str(inside_file), "   ")


def test_android_push_file_routes_via_adb_and_mumu_fallback_with_audit(tmp_path, monkeypatch):
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    local_file = allowed_dir / "sample.bin"
    local_file.write_bytes(b"hello-android")
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [allowed_dir])

    adb_calls: list[tuple[list[str], str]] = []

    def fake_adb(args, serial="", timeout=60, check=True):
        adb_calls.append((list(args), serial))
        return 0, "1 file pushed", ""

    patch_android_everywhere(monkeypatch, "_adb", fake_adb)

    res = _transfer.android_push_file(str(local_file), "/data/local/tmp/sample.bin", serial="127.0.0.1:16384")
    assert res["returncode"] == 0
    assert res["remote_path"] == "/data/local/tmp/sample.bin"
    assert res["source_path"] == str(local_file.resolve())
    assert adb_calls == [(["push", str(local_file.resolve()), "/data/local/tmp/sample.bin"], "127.0.0.1:16384")]

    entries = _read_audit_entries()
    assert len(entries) == 1
    assert entries[0]["action"] == "android_push_file"
    assert entries[0]["operation_id"] == res["operation_id"]

    # ADB 失败且命中默认 MuMu serial 时，回退 _push_via_mumu_shell
    mumu_pushed: list[tuple[Path, str]] = []

    def failing_adb(*_args, **_kwargs):
        raise RuntimeError("adb offline")

    def fake_mumu_push(src: Path, remote: str, timeout: int = 300):
        mumu_pushed.append((src, remote))

    patch_android_everywhere(monkeypatch, "_adb", failing_adb)
    patch_android_everywhere(monkeypatch, "_is_default_mumu_serial", lambda _s: True)
    monkeypatch.setattr(_transfer, "_push_via_mumu_shell", fake_mumu_push)

    fallback_res = _transfer.android_push_file(str(local_file), "/data/local/tmp/fallback.bin")
    assert fallback_res["returncode"] == 0
    assert mumu_pushed == [(local_file.resolve(), "/data/local/tmp/fallback.bin")]
    assert len(_read_audit_entries()) == 2


def test_android_pull_file_enforces_export_boundary_and_routes_cleanly(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    outside_dest = tmp_path / "escaped.bin"
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)

    with pytest.raises(ToolError, match="remote_path is required"):
        _transfer.android_pull_file("  ")

    with pytest.raises(ToolError, match="outside"):
        _transfer.android_pull_file("/data/local/tmp/a.bin", output_path=str(outside_dest))

    # 合法显式路径：走 _adb 并落盘在隔离 exports_dir 内
    explicit_dest = exports_dir / "pulled" / "dump.bin"

    def fake_adb(args, serial="", timeout=60, check=True):
        assert args[0] == "pull"
        Path(args[2]).write_bytes(b"pulled-bytes")
        return 0, "1 file pulled", ""

    patch_android_everywhere(monkeypatch, "_adb", fake_adb)

    res = _transfer.android_pull_file(
        "/data/local/tmp/dump.bin",
        serial="127.0.0.1:16384",
        output_path=str(explicit_dest),
    )
    assert res["returncode"] == 0
    assert Path(res["destination_path"]).resolve() == explicit_dest.resolve()
    assert explicit_dest.read_bytes() == b"pulled-bytes"

    # 默认输出路径 + ADB 失败回退 _pull_via_mumu_shell
    def failing_adb(*_args, **_kwargs):
        raise RuntimeError("adb disconnected")

    def fake_mumu_pull(remote: str, dest: Path, timeout: int = 300):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(f"from:{remote}".encode())

    patch_android_everywhere(monkeypatch, "_adb", failing_adb)
    patch_android_everywhere(monkeypatch, "_is_default_mumu_serial", lambda _s: True)
    monkeypatch.setattr(_transfer, "_pull_via_mumu_shell", fake_mumu_pull)

    default_res = _transfer.android_pull_file("/data/local/tmp/auto.dex")
    pulled_path = Path(default_res["destination_path"]).resolve()
    assert pulled_path.is_relative_to(exports_dir)
    assert pulled_path.read_bytes() == b"from:/data/local/tmp/auto.dex"
    assert len(_read_audit_entries()) == 2
    assert all(e["action"] == "android_pull_file" for e in _read_audit_entries())


# ── 2. Android 高层 Recipe 确定性行为测试 ──


def _patch_http_observation_deps(
    monkeypatch,
    exports_dir: Path,
    *,
    frida_ready: bool = True,
    captured_frida: dict[str, Any] | None = None,
) -> None:
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(_recipes.time, "sleep", lambda _secs: None)

    patch_android_everywhere(
        monkeypatch,
        "android_current_activity",
        lambda serial="": {
            "serial": serial,
            "lines": ["mCurrentFocus=Window{1 u0 com.demo.app/com.demo.app.MainActivity}"],
        },
    )
    patch_android_everywhere(
        monkeypatch,
        "android_frida_status",
        lambda serial="": {
            "serial": serial,
            "frida_server_running": frida_ready,
            "matched_device": frida_ready,
        },
    )
    patch_android_everywhere(
        monkeypatch,
        "android_frida_ensure_server",
        lambda serial="": (_ for _ in ()).throw(RuntimeError("frida-server not installed")),
    )
    patch_android_everywhere(
        monkeypatch,
        "android_frida_processes",
        lambda serial="", query="", limit=50: {
            "serial": serial,
            "query": query,
            "processes": [{"pid": 4242, "name": "com.demo.app"}],
            "processes_returned": 1,
        },
    )

    def fake_run_script(target, script_source, serial="", mode="attach", duration=8, output_path=""):
        if captured_frida is not None:
            captured_frida["target"] = target
            captured_frida["script_source"] = script_source
            captured_frida["output_path"] = output_path
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "messages": [
                {"type": "send", "payload": {"event": "okhttp_newcall", "url": "https://api.example.test/v1"}},
            ]
        }
        out.write_text(json.dumps(payload), encoding="utf-8")
        return {
            "target": target,
            "mode": mode,
            "duration": duration,
            "output_path": str(out),
            "result": payload,
        }

    patch_android_everywhere(monkeypatch, "android_frida_run_script", fake_run_script)

    def fake_logcat_dump(serial="", output_path="", clear_before=False, max_lines=800):
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("01-01 00:00:00.000  4242  4242 I com.demo.app: request ok\n", encoding="utf-8")
        return {"serial": serial, "output_path": str(out), "lines": 1}

    patch_android_everywhere(monkeypatch, "android_logcat_dump", fake_logcat_dump)


def test_android_http_observation_recipe_validation_and_execution(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    captured: dict[str, Any] = {}
    _patch_http_observation_deps(monkeypatch, exports_dir, frida_ready=True, captured_frida=captured)

    with pytest.raises(ToolError, match="package_name is required"):
        _recipes.android_http_observation_recipe("  ")

    with pytest.raises(ToolError, match="template_ids_csv"):
        _recipes.android_http_observation_recipe("com.demo.app", template_ids_csv=" , ")

    with pytest.raises(ToolError, match="outside"):
        _recipes.android_http_observation_recipe(
            "com.demo.app",
            template_ids_csv="okhttp_newcall",
            output_path=str(tmp_path / "outside.json"),
        )

    res = _recipes.android_http_observation_recipe(
        package_name="com.demo.app",
        serial="127.0.0.1:16384",
        observe_seconds=2,
        template_ids_csv="webview_navigation,okhttp_newcall",
    )

    out_path = Path(res["output_path"]).resolve()
    assert out_path.is_file()
    assert out_path.is_relative_to(exports_dir)
    assert Path(captured["output_path"]).resolve().is_relative_to(exports_dir)
    assert "template: webview_navigation" in captured["script_source"]
    assert "template: okhttp_newcall" in captured["script_source"]
    assert res["selected_target"] == "com.demo.app"
    assert res["summary"]["templates_requested"] == ["webview_navigation", "okhttp_newcall"]
    assert res["summary"]["frida_message_summary"]["event_counts"].get("okhttp_newcall") == 1
    assert json.loads(out_path.read_text(encoding="utf-8"))["package_name"] == "com.demo.app"
    assert _read_audit_entries()[-1]["action"] == "android_http_observation_recipe"

    # Frida 不可用时应优雅降级 skipped=True，不崩溃且产物仍落隔离目录
    _patch_http_observation_deps(monkeypatch, exports_dir, frida_ready=False)
    degraded = _recipes.android_http_observation_recipe(
        package_name="com.demo.app",
        observe_seconds=1,
        template_ids_csv="okhttp_newcall",
    )
    assert degraded["summary"]["frida_run"]["skipped"] is True
    assert Path(degraded["output_path"]).resolve().is_relative_to(exports_dir)


def test_android_crypto_unpack_recipe_wraps_templates_and_writes_isolated_output(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    captured: dict[str, Any] = {}
    _patch_http_observation_deps(monkeypatch, exports_dir, frida_ready=True, captured_frida=captured)

    with pytest.raises(ToolError, match="package_name is required"):
        _recipes.android_crypto_unpack_recipe("")

    res = _recipes.android_crypto_unpack_recipe(
        package_name="com.demo.app",
        serial="127.0.0.1:16384",
        observe_seconds=1,
    )

    assert res["recipe"] == "android_crypto_unpack_recipe"
    assert len(res["focus"]) == 4
    requested = set(res["summary"]["templates_requested"])
    assert {"crypto_cipher", "crypto_key_iv", "java_classloader_dex", "native_dlopen", "native_register_natives"} <= requested
    assert "template: crypto_cipher" in captured["script_source"]
    assert "template: native_register_natives" in captured["script_source"]
    out_path = Path(res["output_path"]).resolve()
    assert out_path.is_file() and out_path.is_relative_to(exports_dir)


def test_android_package_fs_recipe_validation_and_isolated_manifest(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)

    with pytest.raises(ToolError, match="package_name is required"):
        _recipes.android_package_fs_recipe("")

    with pytest.raises(ToolError, match="invalid subdir name"):
        _recipes.android_package_fs_recipe("com.demo.app", subdirs_csv="shared_prefs,../etc")

    monkeypatch.setattr(_recipes, "_package_private_dirs", lambda pkg, serial="": [f"/data/user/0/{pkg}"])
    monkeypatch.setattr(_recipes, "_remote_dir_exists", lambda path, serial="", as_root=True: True)
    monkeypatch.setattr(
        _recipes,
        "_list_remote_tree",
        lambda path, serial="", max_depth=2, max_entries=200: [f"{path}/prefs.xml"],
    )

    def fake_archive(remote_dir: str, local_dest: Path, serial: str = "", timeout: int = 600):
        local_dest.parent.mkdir(parents=True, exist_ok=True)
        local_dest.write_bytes(b"fake-tgz")
        return {
            "remote_dir": remote_dir,
            "local_archive": str(local_dest),
            "size_bytes": len(b"fake-tgz"),
        }

    monkeypatch.setattr(_recipes, "_archive_remote_dir", fake_archive)

    res = _recipes.android_package_fs_recipe(
        package_name="com.demo.app",
        serial="127.0.0.1:16384",
        include_archives=True,
        subdirs_csv="shared_prefs,databases",
    )

    out_path = Path(res["output_path"]).resolve()
    manifest_path = Path(res["manifest_path"]).resolve()
    pkg_dir = Path(res["package_output_dir"]).resolve()
    assert out_path.is_file() and out_path.is_relative_to(exports_dir)
    assert manifest_path.is_file() and manifest_path.is_relative_to(exports_dir)
    assert pkg_dir.is_dir() and pkg_dir.is_relative_to(exports_dir)
    assert len(res["results"]["archives"]) == 2
    for arch in res["results"]["archives"]:
        assert Path(arch["local_archive"]).resolve().is_relative_to(exports_dir)
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["subdirs_requested"] == ["shared_prefs", "databases"]
    assert _read_audit_entries()[-1]["action"] == "android_package_fs_recipe"


def test_android_runtime_file_watch_recipe_computes_diffs_and_writes_isolated_output(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)
    monkeypatch.setattr(_recipes.time, "sleep", lambda _secs: None)

    with pytest.raises(ToolError, match="package_name is required"):
        _recipes.android_runtime_file_watch_recipe(" ")

    with pytest.raises(ToolError, match="invalid subdir name"):
        _recipes.android_runtime_file_watch_recipe("com.demo.app", subdirs_csv="/etc/passwd")

    snapshots = iter(
        [
            {
                "package_name": "com.demo.app",
                "subdirs": ["shared_prefs"],
                "roots": [
                    {
                        "path": "/data/user/0/com.demo.app",
                        "exists": True,
                        "selected_subdirs": [
                            {
                                "path": "/data/user/0/com.demo.app/shared_prefs",
                                "name": "shared_prefs",
                                "exists": True,
                                "listing": ["/data/user/0/com.demo.app/shared_prefs/old.xml"],
                            }
                        ],
                    }
                ],
            },
            {
                "package_name": "com.demo.app",
                "subdirs": ["shared_prefs"],
                "roots": [
                    {
                        "path": "/data/user/0/com.demo.app",
                        "exists": True,
                        "selected_subdirs": [
                            {
                                "path": "/data/user/0/com.demo.app/shared_prefs",
                                "name": "shared_prefs",
                                "exists": True,
                                "listing": ["/data/user/0/com.demo.app/shared_prefs/session.xml"],
                            }
                        ],
                    }
                ],
            },
        ]
    )

    monkeypatch.setattr(_recipes, "_snapshot_package_subdirs", lambda *_args, **_kwargs: next(snapshots))
    patch_android_everywhere(
        monkeypatch,
        "android_start_package",
        lambda pkg, activity="", serial="": {"package_name": pkg, "started": True},
    )
    patch_android_everywhere(
        monkeypatch,
        "android_current_activity",
        lambda serial="": {"serial": serial, "lines": ["com.demo.app/.MainActivity"]},
    )

    res = _recipes.android_runtime_file_watch_recipe(
        package_name="com.demo.app",
        serial="127.0.0.1:16384",
        launch=True,
        observe_seconds=1,
        subdirs_csv="shared_prefs",
    )

    out_path = Path(res["output_path"]).resolve()
    assert out_path.is_file() and out_path.is_relative_to(exports_dir)
    diffs = res["summary"]["diffs"]
    assert len(diffs) == 1
    assert diffs[0]["added"] == ["/data/user/0/com.demo.app/shared_prefs/session.xml"]
    assert diffs[0]["removed"] == ["/data/user/0/com.demo.app/shared_prefs/old.xml"]
    assert _read_audit_entries()[-1]["action"] == "android_runtime_file_watch_recipe"


# ── 3. P2 工程配置与隐私兜底守卫测试 ──


def test_gitignore_covers_re_databases_captures_keys_and_probe_evidence():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    expected_rules = [
        "*.i64",
        "*.idb",
        "*.bndb",
        "*.pcap",
        "*.pcapng",
        "*.har",
        "*.dmp",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "*.egg-info/",
        "lost_update_evidence.json",
    ]
    for rule in expected_rules:
        assert rule in gitignore.splitlines(), f".gitignore missing rule: {rule}"

    probe_names = [
        "sample.i64",
        "sample.pcapng",
        "cert.pem",
        "open_reverselab.egg-info/",
        "lost_update_evidence.json",
    ]
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "check-ignore", *probe_names],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"git check-ignore failed: {proc.stderr}"
    ignored = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    assert ignored == set(probe_names)


def test_gitattributes_enforces_lf_for_posix_ai_bin_wrappers():
    attrs = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "tools/bin/ai_* text eol=lf" in attrs

    posix_scripts = [
        "tools/bin/ai_context",
        "tools/bin/ai_finding",
        "tools/bin/ai_tool",
        "tools/bin/ai_toolcheck",
    ]
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "check-attr", "eol", *posix_scripts, "tools/bin/ai_context.bat"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"git check-attr failed: {proc.stderr}"
    eol_map = {}
    for line in proc.stdout.splitlines():
        if ": eol: " in line:
            path_part, eol_val = line.split(": eol: ", 1)
            eol_map[path_part.strip()] = eol_val.strip()
    for script in posix_scripts:
        assert eol_map.get(script) == "lf", f"{script} must resolve to eol=lf, got {eol_map.get(script)!r}"
    assert eol_map.get("tools/bin/ai_context.bat") == "crlf"


def test_ruff_and_pyproject_configs_have_security_lint_and_zero_core_deps():
    ruff_cfg = tomllib.loads((ROOT / "ruff.toml").read_text(encoding="utf-8"))
    selected = set(ruff_cfg["lint"]["select"])
    required_bandit = {"S102", "S105", "S106", "S107", "S108", "S301", "S307", "S501", "S506", "S602", "S605"}
    assert required_bandit <= selected, f"missing Bandit rules: {sorted(required_bandit - selected)}"
    assert "S108" in ruff_cfg["lint"]["per-file-ignores"].get("tests/**", [])

    root_pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert root_pyproject["project"]["dependencies"] == []
    opt_deps = root_pyproject["project"]["optional-dependencies"]
    dev_names = {dep.split(">=")[0].split("<")[0].split("[")[0].strip().lower() for dep in opt_deps["dev"]}
    assert {"pytest", "pyyaml", "ruff", "uv", "pyrefly"} <= dev_names
    for group in ("pdf", "pe", "proxy", "ctf"):
        assert group in opt_deps and opt_deps[group], f"missing optional group: {group}"

    exa_pyproject = tomllib.loads(
        (ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "pyproject.toml").read_text(encoding="utf-8")
    )
    exa_dev = exa_pyproject.get("dependency-groups", {}).get("dev", [])
    exa_dev_names = {dep.split(">=")[0].split("<")[0].strip().lower() for dep in exa_dev}
    assert {"pytest", "pyyaml"} <= exa_dev_names


def test_mcp_optional_example_is_valid_json_with_complete_ghidra_uv_args():
    raw = (ROOT / ".mcp.optional.example.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    assert isinstance(data, dict)
    servers = data["mcpServers"]
    ghidra = servers["ghidra"]
    assert ghidra["command"] == "uv"
    args = ghidra["args"]
    assert args[0] == "run"
    assert "--no-project" in args
    assert "--with" in args
    assert "python" in args
    assert "tools/skills/mcp/GhidraMCP/bridge_mcp_ghidra.py" in args
    assert "--ghidra-server" in args
    assert "jshook" in servers


def test_env_example_documents_core_vars_and_passes_public_release_check(tmp_path):
    env_example = ROOT / ".env.example"
    text = env_example.read_text(encoding="utf-8")
    assert "do NOT automatically parse" in text or "not auto" in text.lower()
    for var in (
        "REVERSELAB_ROOT=",
        "REVERSELAB_DATA_ROOT=",
        "REVERSELAB_MCP_PROFILE=",
        "REVERSELAB_HOST_PYTHON=",
        "REVERSELAB_STATIC_BACKEND=",
        "REVERSELAB_IDA_EXE=",
        "IDA_HOME=",
        "GHIDRA_HEADLESS_BAT=",
        "MUMU_CLI_EXE=",
        "ANDROID_SDK_PLATFORM_TOOLS=",
        "ILSPYCMD_COMMAND=",
        "TSHARK_COMMAND=",
        "CAPINFOS_COMMAND=",
        "WASM_OBJDUMP=",
        "WASM2WAT=",
        "EXA_POOL_HOME=",
    ):
        assert var in text, f".env.example missing {var}"

    paths_file = tmp_path / "env_only.txt"
    paths_file.write_text(".env.example\n", encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "misc" / "public_release_check.py"),
            "--paths-from",
            str(paths_file),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f".env.example failed public_release_check: {proc.stdout}\n{proc.stderr}"
    assert json.loads(proc.stdout)["overall"] == "PASS"


def test_android_frida_input_guards_and_clean_target(tmp_path, monkeypatch):
    from reverselab_mcp.tools.android_mumu import _frida_runtime

    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)
    patch_android_everywhere(monkeypatch, "_serial", lambda s="": s or "127.0.0.1:16384")

    with pytest.raises(ToolError, match="integer"):
        _frida_runtime.android_frida_processes(limit=True)
    with pytest.raises(ToolError, match="invalid limit"):
        _frida_runtime.android_frida_processes(limit="1; import os")  # type: ignore[arg-type]
    with pytest.raises(ToolError, match="integer"):
        _frida_runtime.android_frida_run_script(" 1234 ", "send(1)", duration_seconds=True)

    captured_scripts: list[str] = []

    def _fake_host_frida(source: str):
        captured_scripts.append(source)
        if "enumerate_processes" in source:
            return {"processes": [], "processes_returned": 0}
        return {"device": {"id": "127.0.0.1:16384"}, "message_count": 0, "messages_dropped": 0, "messages": []}

    monkeypatch.setattr(_frida_runtime, "_host_frida_json", _fake_host_frida)
    _frida_runtime.android_frida_processes(limit=5)
    assert "limit = 5" in captured_scripts[-1]

    run_res = _frida_runtime.android_frida_run_script("  com.demo.app  ", "send(1)", duration_seconds=1)
    assert run_res["target"] == "com.demo.app"
    assert _read_audit_entries()[-1]["target"] == "com.demo.app"

    seen_cmds: list[str] = []
    monkeypatch.setattr(
        _frida_runtime,
        "_shell",
        lambda cmd, **_kw: seen_cmds.append(cmd) or {"stdout": ""},
    )
    monkeypatch.setattr(_frida_runtime, "_host_frida_json", lambda _src: {"devices": [], "matched_device": None})
    _frida_runtime.android_frida_status()
    assert seen_cmds == ["ps -A | grep '[f]rida-server'"]


def test_android_pull_package_apk_sanitizes_and_dedupes_and_package_validation(tmp_path, monkeypatch):
    from reverselab_mcp.tools.android_mumu import _apps

    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)
    patch_android_everywhere(monkeypatch, "_serial", lambda s="": s or "127.0.0.1:16384")

    with monkeypatch.context() as mp:
        mp.setattr(
            _apps,
            "android_package_paths",
            lambda pkg, serial="": {
                "paths": ["/data/app/a/base.apk", "/data/app/b/base.apk", "/data/app/c/CON.apk"]
            },
        )

        def _fake_pull(args, **_kw):
            Path(args[2]).write_bytes(b"apk")
            return 0, "ok", ""

        mp.setattr(_apps, "_adb", _fake_pull)
        pulled = _apps.android_pull_package_apk("com.demo.app")
        names = [Path(item["destination_path"]).name for item in pulled["pulled"]]
        assert names == ["base.apk", "1_base.apk", "safe_CON.apk"]
        out_dir = Path(pulled["output_dir"]).resolve()
        for item in pulled["pulled"]:
            assert Path(item["destination_path"]).resolve().is_relative_to(out_dir)

    with pytest.raises(ToolError, match="invalid Android package_name"):
        _apps.android_start_package("../evil")
    with pytest.raises(ToolError, match="invalid Android package_name"):
        _apps.android_force_stop("a;id")
    with pytest.raises(ToolError, match="invalid Android package_name"):
        _apps.android_package_paths("bad pkg")
    with pytest.raises(ToolError, match="invalid Android package_name"):
        _apps.android_package_info("bad/pkg")
    with pytest.raises(ToolError, match="integer"):
        _apps.android_list_packages(limit=True)
    with pytest.raises(ToolError, match="integer"):
        _apps.android_logcat_dump(max_lines=True)


def test_android_pull_file_safe_suffix_and_snapshot_single_probe(tmp_path, monkeypatch):
    exports_dir = (tmp_path / "android_exports").resolve()
    exports_dir.mkdir()
    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", exports_dir)
    patch_android_everywhere(monkeypatch, "_serial", lambda s="": s or "127.0.0.1:16384")

    def _fake_pull(args, **_kw):
        Path(args[2]).write_bytes(b"data")
        return 0, "ok", ""

    patch_android_everywhere(monkeypatch, "_adb", _fake_pull)
    pulled = _transfer.android_pull_file("/data/local/tmp/weird.a:b")
    dest_name = Path(pulled["destination_path"]).name
    assert dest_name.endswith(".bin")
    assert ":" not in dest_name

    probe_calls: list[str] = []

    def _fake_exists(path: str, **_kw) -> bool:
        probe_calls.append(path)
        return path == "/data/user/0/com.demo.app"

    monkeypatch.setattr(_transfer, "_package_private_dirs", lambda _pkg, _ser: ["/data/user/0/com.demo.app"])
    monkeypatch.setattr(_transfer, "_remote_dir_exists", _fake_exists)
    _transfer._snapshot_package_subdirs("com.demo.app", subdirs=["files", "databases"])
    assert probe_calls.count("/data/user/0/com.demo.app/files") == 1
    assert probe_calls.count("/data/user/0/com.demo.app/databases") == 1
