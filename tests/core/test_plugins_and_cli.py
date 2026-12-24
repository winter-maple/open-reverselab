"""Tests for v3.0 entry_points plugin system, zero-clone CLI, and opt-in MCP plugins."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core import cli  # noqa: E402
from reverselab_core.bench.fixtures import (  # noqa: E402
    build_apk_fixture,
    build_elf64_fixture,
    build_firmware_image_fixture,
    build_macho_arm64_fixture,
    build_patch_diff_summaries,
)
from reverselab_core.plugins import (  # noqa: E402
    ADAPTER_ENTRYPOINT_GROUP,
    MCP_TOOL_ENTRYPOINT_GROUP,
    AdapterPlugin,
    detect_adapter_for_file,
    discover_adapter_plugins,
    discover_mcp_tool_plugins,
    get_builtin_adapters,
    inspect_with_adapter,
)
from reverselab_mcp import registry as mcp_registry  # noqa: E402


class _FakeEntryPoint:
    def __init__(self, name: str, obj: object, *, dist_name: str = "demo-pkg", value: str = "demo:plugin") -> None:
        self.name = name
        self._obj = obj
        self.value = value
        self.dist = SimpleNamespace(name=dist_name, version="0.1.0")

    def load(self) -> object:
        if isinstance(self._obj, Exception):
            raise self._obj
        return self._obj


def test_builtin_adapters_auto_detect_apk_elf_macho_and_firmware(tmp_path):
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert {"apk", "elf", "python_bundle", "electron", "go", "macho", "rust", "firmware"} <= set(builtins)

    apk_path = tmp_path / "sample.bin"
    apk_path.write_bytes(build_apk_fixture())
    assert detect_adapter_for_file(apk_path, builtins) == builtins["apk"]

    macho_path = tmp_path / "ios_no_ext"
    macho_path.write_bytes(build_macho_arm64_fixture())
    assert detect_adapter_for_file(macho_path, builtins) == builtins["macho"]

    fw_path = tmp_path / "router_no_ext"
    fw_path.write_bytes(build_firmware_image_fixture())
    assert detect_adapter_for_file(fw_path, builtins) == builtins["firmware"]

    elf_path = tmp_path / "target_no_ext"
    elf_path.write_bytes(build_elf64_fixture())
    res = inspect_with_adapter(elf_path, include_entry_points=False)
    assert res["adapter"] == "elf"
    assert res["source"] == "builtin"
    assert res["findings"]["arch"] == "x86_64"


def test_entry_point_adapter_discovery_and_error_isolation(tmp_path):
    custom_plugin = AdapterPlugin(
        name="custom_firmware",
        formats=(".fwimg",),
        inspect_fn=lambda p: {"magic": p.read_bytes()[:4].hex(), "size": p.stat().st_size},
        description="Custom firmware header inspector",
        version="1.2.3",
        priority=80,
    )

    def _fake_eps(*, group: str = ""):
        assert group == ADAPTER_ENTRYPOINT_GROUP
        return [
            _FakeEntryPoint("custom_fw", lambda: custom_plugin, dist_name="acme-fw"),
            _FakeEntryPoint("broken_plugin", RuntimeError("missing native lib"), dist_name="bad-pkg"),
            _FakeEntryPoint("bad_type", lambda: "not-an-adapter", dist_name="wrong-pkg"),
        ]

    discovered = discover_adapter_plugins(entry_points_fn=_fake_eps)
    assert "custom_firmware" in discovered["plugins"]
    assert discovered["plugins"]["custom_firmware"].source == "entry_point:acme-fw"
    assert len(discovered["errors"]) == 2

    fw = tmp_path / "router.fwimg"
    fw.write_bytes(b"FW01hello")
    out = inspect_with_adapter(fw, entry_points_fn=_fake_eps)
    assert out["adapter"] == "custom_firmware"
    assert out["source"] == "entry_point:acme-fw"
    assert out["findings"] == {"magic": "46573031", "size": 9}


def test_mcp_tool_plugins_are_opt_in_and_isolated():
    registered: list[str] = []

    class _FakeServer:
        def tool(self, name: str):
            def _dec(fn):
                registered.append(name)
                return fn

            return _dec

    def _register_plugin(server, _safe_call):
        server.tool("third_party_echo")(lambda x: {"echo": x})

    def _fake_eps(*, group: str = ""):
        assert group == MCP_TOOL_ENTRYPOINT_GROUP
        return [
            _FakeEntryPoint("third_party", _register_plugin, dist_name="third-party-re"),
            _FakeEntryPoint("failing_ep", RuntimeError("boom"), dist_name="broken-re"),
        ]

    # Disabled by default
    server = _FakeServer()
    res_off = mcp_registry.load_mcp_plugins(server, enabled=False, entry_points_fn=_fake_eps)
    assert res_off["enabled"] is False
    assert registered == []

    # Discover without executing
    disc = discover_mcp_tool_plugins(entry_points_fn=_fake_eps)
    assert len(disc["plugins"]) == 2
    assert registered == []

    # Opt-in loads good plugin and isolates failing plugin
    res_on = mcp_registry.load_mcp_plugins(server, enabled=True, entry_points_fn=_fake_eps)
    assert res_on["enabled"] is True
    assert res_on["loaded"] == ["third_party"]
    assert len(res_on["errors"]) == 1
    assert registered == ["third_party_echo"]


def test_cli_inspect_diff_plugins_case_and_bench(tmp_path, capsys):
    # 1. plugins --json
    assert cli.main(["plugins", "--json"]) == 0
    plugins_out = json.loads(capsys.readouterr().out)
    assert any(a["name"] == "elf" for a in plugins_out["adapters"])

    # 2. inspect --json
    elf = tmp_path / "demo.elf"
    elf.write_bytes(build_elf64_fixture())
    assert cli.main(["inspect", str(elf), "--json"]) == 0
    ins_out = json.loads(capsys.readouterr().out)
    assert ins_out["adapter"] == "elf"
    assert ins_out["findings"]["checksec"]["relro"] == "full"

    # 3. diff --json
    before, after = build_patch_diff_summaries()
    p_before = tmp_path / "v1.json"
    p_after = tmp_path / "v2.json"
    p_before.write_text(json.dumps(before), encoding="utf-8")
    p_after.write_text(json.dumps(after), encoding="utf-8")
    assert cli.main(["diff", str(p_before), str(p_after), "--json"]) == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["modified_functions"][0]["name"] == "parse_auth_header"

    # 4. case --create + --report
    (tmp_path / "cases").mkdir()
    assert cli.main(["case", "cli-demo", "--root", str(tmp_path), "--create", "--target", "demo.elf", "--json"]) == 0
    case_out = json.loads(capsys.readouterr().out)
    assert case_out["case"] == "cli-demo"
    assert cli.main(["case", "cli-demo", "--root", str(tmp_path), "--report"]) == 0
    assert "# Investigation Report: cli-demo" in capsys.readouterr().out

    # 5. bench --list-tasks --json
    assert cli.main(["bench", "--list-tasks", "--json"]) == 0
    tasks_out = json.loads(capsys.readouterr().out)
    assert len(tasks_out) == 18


def test_unknown_adapter_and_missing_file_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        inspect_with_adapter(tmp_path / "missing.bin")
    plain = tmp_path / "note.txt"
    plain.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="could not auto-detect adapter"):
        inspect_with_adapter(plain, include_entry_points=False)
    with pytest.raises(ValueError, match="unknown adapter"):
        inspect_with_adapter(plain, adapter_name="no_such_adapter", include_entry_points=False)


def test_cli_profile_command_metadata_facade_and_tool_autodiscovery(tmp_path, capsys):
    from reverselab_mcp.contracts import (
        get_tool_metadata,
        list_all_tool_metadata,
        validate_metadata_consistency,
    )
    from reverselab_mcp.effects import READ_ONLY, annotation_flags, effect_flags
    from reverselab_mcp.profiles import VALID_PROFILES, is_tool_in_profile
    from reverselab_mcp.tools import load_all_tools

    # 1. Auto-discovery loads all public tool modules/subpackages
    loaded = load_all_tools()
    for expected in ("evidence_views", "rea_bridge", "toolbox", "web_ctf", "workflow", "android_mumu"):
        assert expected in loaded

    # 2. Unified metadata facade
    consistency = validate_metadata_consistency()
    assert consistency["ok"] is True, consistency
    assert consistency["tool_count"] == 136
    all_meta = list_all_tool_metadata()
    assert len(all_meta) == 136
    hash_meta = get_tool_metadata("hash_file")
    assert hash_meta.annotations["readOnlyHint"] is True
    assert "core" in hash_meta.profiles

    # 3. Inline @_tool(effects=..., profiles=...) metadata declaration
    @mcp_registry._tool(
        name="_probe_inline_meta_tool",
        effects=READ_ONLY,
        profiles=frozenset({"core"}),
    )
    def _probe_inline_meta_tool() -> dict[str, bool]:
        return {"ok": True}

    assert effect_flags("_probe_inline_meta_tool") == frozenset()
    assert annotation_flags("_probe_inline_meta_tool")["readOnlyHint"] is True
    assert is_tool_in_profile("_probe_inline_meta_tool", "core") is True
    assert is_tool_in_profile("_probe_inline_meta_tool", "pe") is False
    assert "core" in VALID_PROFILES

    # 4. CLI `profile --list` and `profile --set`
    assert cli.main(["profile", "--list", "--json"]) == 0
    prof_out = json.loads(capsys.readouterr().out)
    assert prof_out["total_tool_count"] == 136

    assert cli.main(["profile", "--set", "pe", "--root", str(tmp_path), "--json"]) == 0
    set_out = json.loads(capsys.readouterr().out)
    assert set_out["active_profile"] == "pe"
    assert (tmp_path / ".reverselab-local" / "mcp-profile").read_text(encoding="utf-8").strip() == "pe"

    assert cli.main(["profile", "--set", "no_such_profile", "--root", str(tmp_path)]) == 2


def test_cli_kb_subcommand_repo_and_bundled_fallback(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. List boards
    assert cli.main(["kb", "--list-boards", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["boards"]) == 5
    assert all(b["index_exists"] for b in listed["boards"])

    # 2. Board-filtered WASM query
    assert cli.main(["kb", "WASM WebAssembly", "--board", "ctf-website", "--json"]) == 0
    wasm_out = json.loads(capsys.readouterr().out)
    assert wasm_out["board"] == "ctf-website"
    assert wasm_out["hit_count"] >= 1
    assert wasm_out["hits"][0]["id"] == "js-runtime"

    # 3. Cross-board PCAP query
    assert cli.main(["kb", "PCAP Wireshark 流量", "--json"]) == 0
    pcap_out = json.loads(capsys.readouterr().out)
    assert pcap_out["board"] == "all"
    assert any(h["board"] == "general" and h["id"] == "protocol" for h in pcap_out["hits"])

    # 4. Bundled fallback when --root has no kb/ directory
    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir()
    assert cli.main(["kb", "JWT alg none", "--root", str(empty_ws), "--json"]) == 0
    bundled_out = json.loads(capsys.readouterr().out)
    assert bundled_out["hit_count"] >= 1

    # 5. Human-readable output (non-JSON)
    assert cli.main(["kb", "--list-boards"]) == 0
    boards_text = capsys.readouterr().out
    assert "ctf-website" in boards_text
    assert "general" in boards_text

    assert cli.main(["kb", "WASM WebAssembly", "--board", "ctf-website"]) == 0
    wasm_text = capsys.readouterr().out
    assert "js-runtime" in wasm_text

    # 6. Reject missing query and unknown board
    assert cli.main(["kb"]) == 2
    assert cli.main(["kb", "JWT", "--board", "bogus_board"]) == 2


def test_cli_diff_human_output_and_kb_repo_bundled_paths_and_routing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Human-readable `open-reverselab diff` uses relevance_score without KeyError
    before_json = tmp_path / "before.json"
    after_json = tmp_path / "after.json"
    before_json.write_text(
        json.dumps({"functions": [{"name": "verify_token", "size": 40, "callees": ["strcpy"]}]}),
        encoding="utf-8",
    )
    after_json.write_text(
        json.dumps({"functions": [{"name": "verify_token", "size": 72, "callees": ["strncpy"]}]}),
        encoding="utf-8",
    )
    assert cli.main(["diff", str(before_json), str(after_json)]) == 0
    diff_text = capsys.readouterr().out
    assert "~1 modified" in diff_text
    assert "[score=" in diff_text
    assert "verify_token" in diff_text

    # 2. Inside repo (no --root), `kb --list-boards` resolves to repo with real .md paths
    assert cli.main(["kb", "--list-boards", "--json"]) == 0
    repo_boards = json.loads(capsys.readouterr().out)["boards"]
    assert all(b["source"] == "repo" for b in repo_boards)

    # 3. With empty --root, falls back to bundled and projects canonical kb/<board>/... paths
    empty_ws = tmp_path / "empty_kb_ws"
    empty_ws.mkdir()
    assert cli.main(["kb", "JWT alg none", "--root", str(empty_ws), "--json"]) == 0
    bundled = json.loads(capsys.readouterr().out)
    assert bundled["hit_count"] >= 1
    for hit in bundled["hits"]:
        for f in hit["files"]:
            assert "_bundled_kb" not in f
            assert f.startswith(f"kb/{hit['board']}/techniques/")

    # 4. Top-1 routing verification for the 5 fixed KB queries
    checks = [
        ("PCAP 流量分析", "general", "protocol"),
        ("CRC32 自定义多项式 哈希", "general", "crypto"),
        ("WebAssembly wasm", "general", "methodology"),
        ("绕过 SSL 证书校验", "apk-reverse", "tls-pinning"),
        ("so 逆向 JNI_OnLoad 动态注册", "apk-reverse", "06-jni-register-natives-tracing"),
    ]
    for query, board, expected_id in checks:
        assert cli.main(["kb", query, "--board", board, "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["hits"], f"no KB hits for ({board}, {query!r})"
        assert out["hits"][0]["id"] == expected_id, f"unexpected top hit for ({board}, {query!r}): {out['hits'][:3]}"


def test_cli_returns_exit_2_on_malformed_inputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-valid", encoding="utf-8")
    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")

    # _cmd_diff malformed / non-dict JSON
    assert cli.main(["diff", str(bad_json), str(bad_json)]) == 2
    assert cli.main(["diff", str(list_json), str(list_json)]) == 2

    # _cmd_bench missing/bad --grade and unknown --preset / --tasks
    assert cli.main(["bench", "--grade", str(tmp_path / "missing.json")]) == 2
    assert cli.main(["bench", "--grade", str(bad_json)]) == 2
    assert cli.main(["bench", "--grade", str(list_json)]) == 2
    assert cli.main(["bench", "--tasks", "nonexistent_task"]) == 2
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["bench", "--preset", "nonexistent_preset"])
    assert exc_info.value.code == 2

    # _cmd_case corrupt ai_manifest.json
    case_dir = tmp_path / "cases" / "broken-case"
    case_dir.mkdir(parents=True)
    (case_dir / "ai_manifest.json").write_text("{corrupt", encoding="utf-8")
    assert cli.main(["case", "broken-case", "--root", str(tmp_path)]) == 2
    assert capsys.readouterr().err


def test_discover_adapter_plugins_rejects_bool_priority_and_string_formats() -> None:
    bad_prio = AdapterPlugin(
        name="bad_prio",
        formats=(".bp",),
        inspect_fn=lambda p: {},
        priority=True,  # type: ignore[arg-type]
    )
    bad_fmt = AdapterPlugin(
        name="bad_fmt",
        formats=".bf",  # type: ignore[arg-type]
        inspect_fn=lambda p: {},
        priority=50,
    )

    def _fake_eps(*, group: str = ""):
        return [
            _FakeEntryPoint("ep_prio", bad_prio, dist_name="bad-prio-pkg"),
            _FakeEntryPoint("ep_fmt", bad_fmt, dist_name="bad-fmt-pkg"),
        ]

    disc = discover_adapter_plugins(include_builtins=False, entry_points_fn=_fake_eps)
    assert disc["plugins"] == {}
    assert len(disc["errors"]) == 2

