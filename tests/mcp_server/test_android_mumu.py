from __future__ import annotations

import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.tools import android_mumu  # noqa: E402
from conftest import patch_android_everywhere  # noqa: E402


def test_loader_aware_template_is_declared_and_renderable():
    catalog = android_mumu.android_frida_template_library()
    template_ids = {item["template_id"] for item in catalog["templates"]}

    assert "native_module_load_hook" in template_ids
    rendered = android_mumu.android_frida_render_template(
        "native_module_load_hook", '{"library_name":"libguard.so"}'
    )

    script = rendered["script_source"]
    assert "native_module.loaded" in script
    assert "native_module.load_failed" in script
    assert "retval.isNull()" in script
    assert "android_dlopen_ext" in script
    assert "libguard.so" in script


def test_loader_aware_template_rejects_missing_library_name():
    try:
        android_mumu.android_frida_render_template("native_module_load_hook")
    except ToolError as exc:
        assert "missing placeholders" in str(exc)
    else:
        raise AssertionError("missing library_name must fail")


def test_register_natives_template_emits_bounded_mapping_evidence():
    rendered = android_mumu.android_frida_render_template("native_register_natives")
    script = rendered["script_source"]

    assert "RegisterNatives.method" in script
    assert "RegisterNatives.truncated" in script
    assert "Math.min(this.count, 64)" in script
    assert "jni_signature" in script
    assert "declaring_class" in script
    assert "strings_truncated" in script
    assert "Memory.readUtf8String(address, 256)" in script
    assert "function_in_module_range" in script
    assert "native_address" in script


def test_shell_mumu_fallback_escapes_quotes_without_python_312_syntax(monkeypatch):
    called = {}

    patch_android_everywhere(monkeypatch, "IS_WINDOWS", True)
    patch_android_everywhere(monkeypatch, "_is_default_mumu_serial", lambda serial: True)
    patch_android_everywhere(monkeypatch, "_mumu_cli_available", lambda: True)
    patch_android_everywhere(monkeypatch, "_adb", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("adb unavailable")))
    patch_android_everywhere(
        monkeypatch,
        "_mumu_cli",
        lambda args, **kwargs: (called.update({"args": args}) or (0, "", "")),
    )

    android_mumu._shell('echo "quoted"', as_root=True)

    assert "su -c 'echo \"quoted\"'" in called["args"]


def test_mumu_fallback_gate_is_disabled_when_cli_is_absent(monkeypatch):
    patch_android_everywhere(monkeypatch, "IS_WINDOWS", True)
    patch_android_everywhere(monkeypatch, "MUMU_CLI_EXE", Path("C:/definitely/not/here/mumu-cli.exe"))
    patch_android_everywhere(monkeypatch, "_adb", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("adb unavailable")))
    patch_android_everywhere(
        monkeypatch,
        "_mumu_cli",
        lambda args, **kwargs: (_ for _ in ()).throw(AssertionError("mumu-cli must not be invoked")),
    )

    # A 127.0.0.1:* serial looks like MuMu, but the CLI is what serves the
    # fallback; without it the original adb error must surface.
    assert android_mumu._is_default_mumu_serial("127.0.0.1:5555") is False
    try:
        android_mumu._shell("id")
    except RuntimeError as exc:
        assert "adb unavailable" in str(exc)
    else:
        raise AssertionError("adb failure must propagate when mumu-cli is unavailable")


def test_root_shell_candidates_prefer_known_dialect_then_fall_through():
    android_mumu._ROOT_SU_DIALECTS.clear()

    default_order = android_mumu._root_shell_candidates("id", serial="127.0.0.1:5555")
    assert [name for name, _ in default_order] == list(android_mumu._ROOT_SU_DIALECTS_ORDER)
    assert default_order[0][1] == "su -c 'id'"

    android_mumu._ROOT_SU_DIALECTS["127.0.0.1:5555"] = "su_who"
    preferred_order = android_mumu._root_shell_candidates("id", serial="127.0.0.1:5555")
    assert preferred_order[0][0] == "su_who"
    assert preferred_order[0][1] == "su 0 sh -c 'id'"
    # every dialect is still attempted as a fallback
    assert {name for name, _ in preferred_order} == set(android_mumu._ROOT_SU_DIALECTS_ORDER)

    android_mumu._ROOT_SU_DIALECTS.clear()


def test_root_shell_candidates_escape_embedded_quotes():
    android_mumu._ROOT_SU_DIALECTS.clear()

    candidates = dict(android_mumu._root_shell_candidates("echo 'a b' && echo \"c\" && echo $Bar", serial="127.0.0.1:5555"))

    assert candidates["su_c"].endswith("'") and "'\\''a b'\\''" in candidates["su_c"] and "$Bar" in candidates["su_c"]
    assert "'\\''a b'\\''" in candidates["su_who"]

    android_mumu._ROOT_SU_DIALECTS.clear()


def test_su_dialect_errors_are_distinguished_from_command_failures():
    assert android_mumu._is_su_dialect_error("su: invalid uid/gid '-c'")
    assert android_mumu._is_su_dialect_error("su: failed to exec -c: No such file or directory")
    assert not android_mumu._is_su_dialect_error("")
    assert not android_mumu._is_su_dialect_error("grep: no such file")


def test_bridge_prelude_defines_lazy_globals_without_eager_bridge_load():
    prelude = android_mumu._frida_bridge_prelude()

    # globals are defined via getters so the bridge is only fetched on first use
    assert "Object.defineProperty(globalThis, name" in prelude
    assert "__rlBridge('Java')" in prelude
    assert "__rlBridge('ObjC')" in prelude
    # the request/response round trip matches what frida-tools answers
    assert "frida:load-bridge" in prelude
    assert "frida:bridge-loaded" in prelude
    # assignment must happen inside the recv callback; recv().wait() yields no payload
    assert "recv('frida:bridge-loaded', function (msg) {" in prelude
    assert "cached = Script.evaluate(" in prelude


def test_export_helper_supports_both_frida_api_generations():
    helper = android_mumu._frida_export_helper_js()

    assert "Module.findGlobalExportByName" in helper      # Frida 17+
    assert "Process.findModuleByName" in helper           # Frida 17+ module lookup
    assert "Module.findExportByName(moduleName, exportName)" in helper  # legacy fallback


def test_rendered_templates_are_self_contained():
    rendered = android_mumu.android_frida_render_template("native_dlopen")["script_source"]

    assert android_mumu._FRIDA_PRELUDE_MARKER in rendered
    assert "__rlBridge('Java')" in rendered
    # no legacy-only lookups may survive in template bodies
    for removed in ("Module.findExportByName(null", "Module.getExportByName(", "Module.findBaseAddress("):
        assert removed not in rendered


def test_run_script_does_not_double_prepend_prelude(tmp_path, monkeypatch):
    captured = {}

    def fake_host(source: str):
        captured["source"] = source
        return {"device": {}, "target": "x", "mode": "attach", "resolved_pid": 1, "spawned_pid": None, "messages": [], "message_count": 0}

    patch_android_everywhere(monkeypatch, "ANDROID_EXPORTS_DIR", tmp_path)
    patch_android_everywhere(monkeypatch, "_host_frida_json", fake_host)
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": "127.0.0.1:5555")
    patch_android_everywhere(monkeypatch, "append_audit", lambda payload: {"operation_id": "test"})
    patch_android_everywhere(
        monkeypatch,
        "_android_output_path",
        lambda *a, **k: tmp_path / "_test.json",
    )

    rendered = android_mumu.android_frida_render_template("native_dlopen")["script_source"]
    android_mumu.android_frida_run_script(target="com.example", script_source=rendered, duration_seconds=1)

    assert captured["source"].count("function __rlFindExport") == 1

    android_mumu.android_frida_run_script(target="com.example", script_source="send({a:1});", duration_seconds=1)

    assert captured["source"].count("function __rlFindExport") == 1


def test_crypto_recipe_templates_are_registered():
    catalog = android_mumu.android_frida_template_library()
    template_ids = {item["template_id"] for item in catalog["templates"]}
    requested = [item.strip() for item in android_mumu.ANDROID_CRYPTO_UNPACK_TEMPLATES.split(",")]

    assert requested
    assert set(requested).issubset(template_ids)


def test_explicit_non_tcp_serial_is_not_replaced_by_reachable_tcp_candidate(monkeypatch):
    # emulator-5554 / 真机 serial 不含 ":"，_tcp_open 恒为 False。旧实现让它输给
    # 任何可达的 TCP 候选端口（AVD 被静默换成 127.0.0.1:5555），frida 匹配不到
    # 设备，于是服务端明明在跑却报 frida_server_running=false。
    patch_android_everywhere(monkeypatch, "_mumu_info", lambda: {})
    patch_android_everywhere(
        monkeypatch, "_tcp_open", lambda serial, timeout_seconds=0.5: serial == "127.0.0.1:5555"
    )

    assert android_mumu._serial("emulator-5554") == "emulator-5554"


def test_explicit_tcp_serial_is_not_replaced_when_offline_while_empty_discovers_open_candidate(monkeypatch):
    patch_android_everywhere(monkeypatch, "_mumu_info", lambda: {})
    patch_android_everywhere(
        monkeypatch, "_tcp_open", lambda serial, timeout_seconds=0.5: serial == "127.0.0.1:5555"
    )

    # 显式传入的 TCP serial（即使当前离线）绝不可静默切换到本机其他开放模拟器
    assert android_mumu._serial("127.0.0.1:16384") == "127.0.0.1:16384"
    # 仅在 serial 为空时执行自动发现，回落到可达候选
    assert android_mumu._serial("") == "127.0.0.1:5555"


def test_adb_connect_returns_fast_path_for_adb_managed_device(monkeypatch):
    # AVD / 真机由 adb server 直接托管。旧实现无条件走 `adb connect <tcp>`，对
    # emulator-5554 会白等 20s 超时，还往 adb server 里塞一个 offline 垃圾 transport。
    calls = []

    patch_android_everywhere(monkeypatch, "_online_adb_serials", lambda: ["emulator-5554"])
    patch_android_everywhere(monkeypatch, "_mumu_info", lambda: {})
    patch_android_everywhere(monkeypatch, "_tcp_open", lambda serial, timeout_seconds=0.5: False)
    patch_android_everywhere(monkeypatch, "_adb", lambda *args, **kwargs: (calls.append(args) or (0, "", "")))

    result = android_mumu.android_adb_connect("emulator-5554")

    assert result["connected"] is True
    assert result["already_connected"] is True
    assert result["serial"] == "emulator-5554"
    assert calls == []


def test_adb_connect_still_uses_tcp_path_when_no_adb_device(monkeypatch):
    patch_android_everywhere(monkeypatch, "_online_adb_serials", list)
    patch_android_everywhere(monkeypatch, "_mumu_info", lambda: {})
    patch_android_everywhere(
        monkeypatch, "_tcp_open", lambda serial, timeout_seconds=0.5: serial == "127.0.0.1:5555"
    )
    patch_android_everywhere(monkeypatch, "_adb", lambda args, **kwargs: (0, "connected to 127.0.0.1:5555", ""))

    result = android_mumu.android_adb_connect("")

    assert result["connected"] is True
    assert result["serial"] == "127.0.0.1:5555"


def test_clip_output_truncates_long_payloads():
    # 未截断的大段输出会在客户端超时后把服务端阻塞在管道 write 上
    long_text = "x" * (android_mumu._OUTPUT_CLIP_CHARS + 500)

    clipped = android_mumu._clip_output(long_text)

    assert len(clipped) < len(long_text)
    assert "truncated 500 chars" in clipped
    assert android_mumu._clip_output("short") == "short"


def test_ensure_server_returns_job_handle_when_slow(monkeypatch):
    # 慢于 wait_seconds 时必须返回 job_id，而不是把调用方挂到 MCP 客户端超时
    release = threading.Event()

    def slow(serial, version, arch, remote_path="/data/local/tmp/frida-server", force=False):
        release.wait(10)
        return {"operation_id": "op-slow", "method": "powershell"}

    patch_android_everywhere(monkeypatch, "_android_frida_ensure_server_blocking", slow)
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": "emulator-5554")

    handle = android_mumu.android_frida_ensure_server("emulator-5554", wait_seconds=1)

    assert handle["status"] == "running"
    assert handle["job_id"]
    assert "next" in handle

    release.set()
    snapshot = handle
    for _ in range(100):
        snapshot = android_mumu.android_frida_install_status(handle["job_id"])
        if snapshot["status"] != "running":
            break
        time.sleep(0.1)

    assert snapshot["status"] == "finished"
    assert snapshot["operation_id"] == "op-slow"


def test_ensure_server_returns_result_directly_when_fast(monkeypatch):
    patch_android_everywhere(
        monkeypatch,
        "_android_frida_ensure_server_blocking",
        lambda serial, version, arch, remote_path="/data/local/tmp/frida-server", force=False: {
            "operation_id": "op-fast",
            "method": "powershell",
        },
    )
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": "emulator-5554")

    result = android_mumu.android_frida_ensure_server("emulator-5554", wait_seconds=5)

    assert result["status"] == "finished"
    assert result["operation_id"] == "op-fast"


def test_ensure_server_passes_force_through(monkeypatch):
    captured = {}

    def fake(serial, version, arch, remote_path="/data/local/tmp/frida-server", force=False):
        captured["force"] = force
        return {"operation_id": "op-force", "method": "powershell"}

    patch_android_everywhere(monkeypatch, "_android_frida_ensure_server_blocking", fake)
    patch_android_everywhere(monkeypatch, "_serial", lambda serial="": "emulator-5554")

    android_mumu.android_frida_ensure_server("emulator-5554", wait_seconds=5, force=True)

    assert captured["force"] is True


def test_install_status_rejects_unknown_job():
    try:
        android_mumu.android_frida_install_status("does-not-exist")
    except ToolError as exc:
        assert "unknown job_id" in str(exc)
    else:
        raise AssertionError("unknown job_id must raise")


def test_gcm_and_flutter_frida_templates_and_recipe_bool_guards():
    catalog = android_mumu.android_frida_template_library()
    ids = {item["template_id"] for item in catalog["templates"]}
    assert "flutter_boringssl_unpin" in ids

    crypto_js = android_mumu.android_frida_render_template("crypto_key_iv")["script_source"]
    assert "GCMParameterSpec" in crypto_js
    assert "crypto_nonce" in crypto_js
    assert "nonce_hex_preview" in crypto_js

    flutter_js = android_mumu.android_frida_render_template("flutter_boringssl_unpin")["script_source"]
    assert "libflutter.so" in flutter_js
    assert "ssl_verify_peer_cert" in flutter_js
    assert "MethodChannel" in flutter_js

    calls = [
        lambda: android_mumu.android_app_baseline(package_name="com.example.app", logcat_lines=True),
        lambda: android_mumu.android_pull_artifact_recipe("com.example.app", max_logcat_lines=True),
        lambda: android_mumu.android_package_fs_recipe("com.example.app", max_depth=True),
        lambda: android_mumu.android_package_fs_recipe("com.example.app", max_entries=True),
        lambda: android_mumu.android_runtime_file_watch_recipe("com.example.app", observe_seconds=True),
        lambda: android_mumu.android_runtime_file_watch_recipe("com.example.app", max_depth=True),
        lambda: android_mumu.android_runtime_file_watch_recipe("com.example.app", max_entries=True),
        lambda: android_mumu.android_http_observation_recipe("com.example.app", observe_seconds=True),
        lambda: android_mumu.android_http_observation_recipe("com.example.app", logcat_lines=True),
    ]
    for fn in calls:
        try:
            fn()
        except ToolError as exc:
            assert "must be an integer" in str(exc)
        else:
            raise AssertionError("boolean integer argument must raise ToolError")
