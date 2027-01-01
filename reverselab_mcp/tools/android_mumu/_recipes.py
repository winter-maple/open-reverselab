"""编排类工具：baseline、取证 recipe、文件监视、http/加密观察组合链。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from ...artifact_edges import FRIDA_CRYPTO_RESULT_SCHEMA_V1
from ...audit import append_audit, audit_log_path
from ...errors import ToolError
from ...registry import _tool
from ...effects import EXECUTES_FOREIGN, READS_DEVICE_TO_ARTIFACT
from ...profiles import ANDROID_CORE
from ...utils import slug
from ._apps import (
    _focused_logcat_lines,
    android_capture_screenshot,
    android_clear_logcat,
    android_current_activity,
    android_install_apk,
    android_logcat_dump,
    android_package_info,
    android_package_paths,
    android_pull_package_apk,
    android_start_package,
)
from ._exec import _shell
from ._frida_runtime import (
    _activity_pid_candidates,
    _frida_message_event_summary,
    _select_frida_target_process,
    android_frida_ensure_server,
    android_frida_processes,
    android_frida_run_script,
    android_frida_status,
)
from ._frida_templates import _frida_bridge_prelude, _frida_export_helper_js, android_frida_render_template
from ._paths import _app_output_path, _package_output_dir
from ._serial import _serial
from ._transfer import (
    _archive_remote_dir,
    _build_runtime_diff,
    _list_remote_tree,
    _package_private_dirs,
    _remote_dir_exists,
    _snapshot_package_subdirs,
    _validate_package_name,
    _validate_subdirs,
)


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ToolError(f"{name} must be an integer")
    return int(value)


def _list_third_party_packages(serial: str) -> list[str]:
    dump = _shell("pm list packages -3", serial=serial, timeout=60)
    return [
        line.split(":", 1)[1].strip()
        for line in dump.get("stdout", "").splitlines()
        if line.startswith("package:") and line.split(":", 1)[1].strip()
    ]


@_tool(
    effects={'writes_to_device': True, 'destroys_device_state': True, 'launches_process': True, 'writes_filesystem': True, 'idempotent': False},
    profiles=ANDROID_CORE,
)
def android_app_baseline(
    package_name: str = "",
    apk_path: str = "",
    serial: str = "",
    reinstall: bool = False,
    grant_permissions: bool = False,
    launch: bool = True,
    clear_logcat_first: bool = True,
    logcat_lines: int = 400,
    output_path: str = "",
) -> dict[str, Any]:
    """安装/启动 APK 或已装包，收集 Activity、APK 路径、package info、logcat、Frida 进程基线。"""
    logcat_lines = _require_int(logcat_lines, "logcat_lines")
    target = _serial(serial)
    if not package_name.strip() and not apk_path.strip():
        raise ToolError("package_name or apk_path is required")

    installed_package = _validate_package_name(package_name) if package_name.strip() else ""
    install_result: dict[str, Any] | None = None
    if apk_path.strip():
        before_packages: set[str] | None = None
        if not installed_package:
            before_packages = set(_list_third_party_packages(target))
        install_result = android_install_apk(apk_path, target, reinstall=reinstall, grant_permissions=grant_permissions)
        if not installed_package:
            after_packages = _list_third_party_packages(target)
            new_packages = [pkg for pkg in after_packages if before_packages is None or pkg not in before_packages]
            if len(new_packages) == 1:
                installed_package = new_packages[0]
            elif len(new_packages) > 1:
                raise ToolError(
                    f"apk installed but multiple new packages were detected ({', '.join(new_packages)}); "
                    "please provide package_name explicitly"
                )
            else:
                raise ToolError(
                    "apk installed but package_name could not be inferred from package diff; "
                    "please provide package_name explicitly"
                )

    if clear_logcat_first:
        android_clear_logcat(target)

    start_result: dict[str, Any] | None = None
    if launch and installed_package:
        start_result = android_start_package(installed_package, "", target)
        time.sleep(2)

    current_activity = android_current_activity(target)
    package_paths = android_package_paths(installed_package, target) if installed_package else {"paths": [], "paths_returned": 0}
    package_info = (
        android_package_info(
            installed_package,
            target,
            str(_app_output_path(installed_package, "package-info", f"package-info-{slug(installed_package)}", ".txt")),
        )
        if installed_package
        else {"output_path": ""}
    )
    logcat_result = android_logcat_dump(
        target,
        str(_app_output_path(installed_package or "android", "logs", "mumu-logcat", ".txt")),
        clear_before=False,
        max_lines=logcat_lines,
    )
    frida_processes: dict[str, Any]
    if installed_package:
        try:
            frida_processes = android_frida_processes(target, installed_package, 20)
        except Exception as exc:
            frida_processes = {
                "query": installed_package,
                "processes": [],
                "processes_returned": 0,
                "error": str(exc),
            }
    else:
        frida_processes = {"processes": [], "processes_returned": 0}

    summary = {
        "serial": target,
        "package_name": installed_package,
        "apk_path": apk_path.strip(),
        "install_result": install_result,
        "start_result": start_result,
        "current_activity": current_activity,
        "package_paths": package_paths,
        "package_info": package_info,
        "logcat_dump": logcat_result,
        "frida_processes": frida_processes,
    }
    destination = _app_output_path(
        installed_package or Path(apk_path).stem or "android",
        "artifacts",
        f"app-baseline-{slug(installed_package or Path(apk_path).stem)}",
        ".json",
        output_path,
    )
    destination.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_app_baseline",
            "status": "ok",
            "serial": target,
            "package_name": installed_package,
            "apk_path": apk_path.strip(),
            "output_path": str(destination),
            "launched": bool(start_result),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": installed_package,
        "apk_path": apk_path.strip(),
        "output_path": str(destination),
        "summary": summary,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={**READS_DEVICE_TO_ARTIFACT, 'writes_to_device': True}, profiles=ANDROID_CORE)
def android_pull_artifact_recipe(
    package_name: str,
    serial: str = "",
    include_apk: bool = True,
    include_screenshot: bool = True,
    include_package_info: bool = True,
    include_logcat: bool = True,
    max_logcat_lines: int = 400,
    output_path: str = "",
) -> dict[str, Any]:
    """按包名回拉 APK、截图、包信息、logcat，并写出一份 artifact manifest。"""
    max_logcat_lines = _require_int(max_logcat_lines, "max_logcat_lines")
    clean_pkg = _validate_package_name(package_name)
    target = _serial(serial)
    artifacts: dict[str, Any] = {"serial": target, "package_name": clean_pkg}
    if include_screenshot:
        try:
            artifacts["screenshot"] = android_capture_screenshot(
                target,
                str(_app_output_path(package_name.strip(), "screenshots", "mumu-screenshot", ".png")),
            )
        except Exception as exc:
            artifacts["screenshot"] = {"error": str(exc)}
    if include_package_info:
        try:
            artifacts["package_info"] = android_package_info(
                package_name.strip(),
                target,
                str(_app_output_path(package_name.strip(), "package-info", f"package-info-{slug(package_name)}", ".txt")),
            )
        except Exception as exc:
            artifacts["package_info"] = {"error": str(exc)}
    if include_apk:
        try:
            artifacts["apk_pull"] = android_pull_package_apk(package_name.strip(), target)
        except Exception as exc:
            artifacts["apk_pull"] = {"error": str(exc)}
    if include_logcat:
        try:
            artifacts["logcat"] = android_logcat_dump(
                target,
                str(_app_output_path(package_name.strip(), "logs", "mumu-logcat", ".txt")),
                clear_before=False,
                max_lines=max_logcat_lines,
            )
        except Exception as exc:
            artifacts["logcat"] = {"error": str(exc)}
    destination = _app_output_path(package_name.strip(), "artifacts", f"artifact-recipe-{slug(package_name)}", ".json", output_path)
    destination.write_text(json.dumps(artifacts, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_pull_artifact_recipe",
            "status": "ok",
            "serial": target,
            "package_name": package_name.strip(),
            "output_path": str(destination),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": package_name.strip(),
        "output_path": str(destination),
        "artifacts": artifacts,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects={**READS_DEVICE_TO_ARTIFACT, 'writes_to_device': True}, profiles=ANDROID_CORE)
def android_package_fs_recipe(
    package_name: str,
    serial: str = "",
    include_archives: bool = True,
    subdirs_csv: str = "shared_prefs,databases,files",
    max_depth: int = 2,
    max_entries: int = 200,
    output_path: str = "",
) -> dict[str, Any]:
    """按包名取证私有目录，列结构并按需回拉 shared_prefs/databases/files 归档。"""
    max_depth = _require_int(max_depth, "max_depth")
    max_entries = _require_int(max_entries, "max_entries")
    _validate_package_name(package_name)
    target = _serial(serial)
    package_root = _package_output_dir(package_name.strip()) / f"fs-recipe-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}"
    package_root.mkdir(parents=True, exist_ok=True)
    subdirs = _validate_subdirs([item.strip() for item in subdirs_csv.split(",") if item.strip()])
    private_dirs = _package_private_dirs(package_name.strip(), target)
    results: dict[str, Any] = {
        "serial": target,
        "package_name": package_name.strip(),
        "private_dirs": private_dirs,
        "subdirs_requested": subdirs,
        "roots": [],
        "archives": [],
    }

    for root_dir in private_dirs:
        root_item: dict[str, Any] = {
            "path": root_dir,
            "exists": _remote_dir_exists(root_dir, serial=target, as_root=True),
            "top_listing": [],
            "selected_subdirs": [],
        }
        if root_item["exists"]:
            root_item["top_listing"] = _list_remote_tree(root_dir, serial=target, max_depth=max_depth, max_entries=max_entries)
            for subdir_name in subdirs:
                candidate = f"{root_dir.rstrip('/')}/{subdir_name}"
                selected = {
                    "path": candidate,
                    "exists": _remote_dir_exists(candidate, serial=target, as_root=True),
                    "listing": [],
                }
                if selected["exists"]:
                    selected["listing"] = _list_remote_tree(candidate, serial=target, max_depth=max_depth, max_entries=max_entries)
                    if include_archives:
                        archive_label = slug(root_dir.replace("/", "_").strip("_"))
                        archive_path = package_root / f"{archive_label}-{slug(subdir_name)}.tgz"
                        try:
                            archive_result = _archive_remote_dir(candidate, archive_path, serial=target, timeout=600)
                            results["archives"].append(archive_result)
                        except Exception as exc:
                            results["archives"].append({"remote_dir": candidate, "error": str(exc)})
                root_item["selected_subdirs"].append(selected)
        results["roots"].append(root_item)

    manifest_path = package_root / "manifest.json"
    manifest_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    final_output = _app_output_path(package_name.strip(), "artifacts", f"package-fs-{slug(package_name)}", ".json", output_path)
    final_output.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_package_fs_recipe",
            "status": "ok",
            "serial": target,
            "package_name": package_name.strip(),
            "output_path": str(final_output),
            "archives_count": len(results["archives"]),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": package_name.strip(),
        "output_path": str(final_output),
        "package_output_dir": str(package_root),
        "manifest_path": str(manifest_path),
        "results": results,
        "audit_log": str(audit_log_path()),
    }


@_tool(
    effects={'writes_to_device': True, 'launches_process': True, 'writes_filesystem': True, 'idempotent': False},
    profiles=ANDROID_CORE,
)
def android_runtime_file_watch_recipe(
    package_name: str,
    serial: str = "",
    launch: bool = True,
    observe_seconds: int = 3,
    subdirs_csv: str = "shared_prefs,databases,files",
    max_depth: int = 2,
    max_entries: int = 200,
    output_path: str = "",
) -> dict[str, Any]:
    """对包目录做运行前后快照，输出 shared_prefs/databases/files 的差异清单。"""
    observe_seconds = _require_int(observe_seconds, "observe_seconds")
    max_depth = _require_int(max_depth, "max_depth")
    max_entries = _require_int(max_entries, "max_entries")
    _validate_package_name(package_name)
    target = _serial(serial)
    subdirs = _validate_subdirs([item.strip() for item in subdirs_csv.split(",") if item.strip()])
    before_snapshot = _snapshot_package_subdirs(package_name.strip(), target, subdirs, max_depth, max_entries)
    start_result: dict[str, Any] | None = None
    if launch:
        start_result = android_start_package(package_name.strip(), "", target)
    wait_seconds = max(0, min(observe_seconds, 60))
    if wait_seconds:
        time.sleep(wait_seconds)
    after_snapshot = _snapshot_package_subdirs(package_name.strip(), target, subdirs, max_depth, max_entries)
    diffs = _build_runtime_diff(before_snapshot, after_snapshot)
    summary = {
        "serial": target,
        "package_name": package_name.strip(),
        "launch": launch,
        "observe_seconds": wait_seconds,
        "start_result": start_result,
        "current_activity": android_current_activity(target),
        "before_snapshot": before_snapshot,
        "after_snapshot": after_snapshot,
        "diffs": diffs,
    }
    destination = _app_output_path(package_name.strip(), "artifacts", f"runtime-file-watch-{slug(package_name)}", ".json", output_path)
    destination.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_runtime_file_watch_recipe",
            "status": "ok",
            "serial": target,
            "package_name": package_name.strip(),
            "launch": launch,
            "observe_seconds": wait_seconds,
            "output_path": str(destination),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": package_name.strip(),
        "output_path": str(destination),
        "summary": summary,
        "audit_log": str(audit_log_path()),
    }


@_tool(
    effects={**EXECUTES_FOREIGN, 'writes_to_device': True, 'destroys_device_state': True, 'accesses_network': True, 'writes_filesystem': True},
    profiles=ANDROID_CORE,
)
def android_http_observation_recipe(
    package_name: str,
    serial: str = "",
    target_process: str = "",
    launch: bool = False,
    observe_seconds: int = 8,
    clear_logcat_first: bool = False,
    logcat_lines: int = 800,
    template_ids_csv: str = "webview_navigation,webview_js_bridge,okhttp_newcall,okhttp_response",
    output_path: str = "",
) -> dict[str, Any]:
    """对已登录/已安装 Android 包做 HTTP/WebView/OkHttp 运行时观察，输出 Frida + logcat 证据汇总。"""
    observe_seconds = _require_int(observe_seconds, "observe_seconds")
    logcat_lines = _require_int(logcat_lines, "logcat_lines")
    clean_package = _validate_package_name(package_name)
    target = _serial(serial)
    normalized_templates = [item.strip() for item in template_ids_csv.split(",") if item.strip()]
    if not normalized_templates:
        raise ToolError("template_ids_csv must contain at least one template id")

    if clear_logcat_first:
        android_clear_logcat(target)

    start_result: dict[str, Any] | None = None
    if launch:
        start_result = android_start_package(package_name.strip(), "", target)
        time.sleep(2)

    current_activity_before = android_current_activity(target)
    frida_status_before = android_frida_status(target)
    frida_ensure: dict[str, Any] | None = None
    frida_status_after = frida_status_before
    if not (frida_status_before.get("frida_server_running") and frida_status_before.get("matched_device")):
        try:
            frida_ensure = android_frida_ensure_server(target)
            frida_status_after = android_frida_status(target)
        except Exception as exc:
            frida_status_after = {**frida_status_before, "ensure_error": str(exc)}

    frida_processes: dict[str, Any]
    try:
        frida_processes = android_frida_processes(target, package_name.strip(), 50)
    except Exception as exc:
        frida_processes = {
            "serial": target,
            "query": package_name.strip(),
            "processes": [],
            "processes_returned": 0,
            "error": str(exc),
        }
    activity_candidates = _activity_pid_candidates(current_activity_before.get("lines", []), package_name.strip())
    selection = _select_frida_target_process(
        package_name.strip(),
        frida_processes.get("processes", []),
        target_process,
        activity_candidates,
    )

    rendered_templates = []
    combined_scripts: list[str] = []
    prelude_header = _frida_bridge_prelude() + _frida_export_helper_js()
    for template_id in normalized_templates:
        rendered = android_frida_render_template(template_id, "")
        rendered_templates.append(
            {
                "template_id": template_id,
                "title": rendered.get("title", ""),
                "description": rendered.get("description", ""),
            }
        )
        body = rendered["script_source"]
        if body.startswith(prelude_header):
            body = body[len(prelude_header):].lstrip("\n")
        combined_scripts.append(f"// template: {template_id}\n(function () {{\n{body}\n}})();")
    merged_script = prelude_header + "\n" + "\n\n".join(combined_scripts)

    effective_observe = max(1, min(observe_seconds, 60))
    frida_run: dict[str, Any]
    can_run_frida = bool(frida_status_after.get("frida_server_running") and frida_status_after.get("matched_device") and selection.get("selected"))
    frida_output_path = _app_output_path(package_name.strip(), "frida", f"http-observation-{slug(package_name)}", ".json")
    if can_run_frida:
        try:
            frida_run = android_frida_run_script(
                str(selection["selected"]),
                merged_script,
                target,
                "attach",
                effective_observe,
                str(frida_output_path),
            )
        except Exception as exc:
            frida_run = {
                "target": selection.get("selected", ""),
                "output_path": str(frida_output_path),
                "error": str(exc),
            }
    else:
        time.sleep(effective_observe)
        install_pending = isinstance(frida_ensure, dict) and str(frida_ensure.get("status") or "").lower() in {
            "running",
            "queued",
            "pending",
        }
        frida_run = {
            "skipped": True,
            "pending_frida_install": install_pending,
            "reason": (
                "frida-server install still running asynchronously (poll android_frida_install_status)"
                if install_pending
                else "Frida bridge, frida-server, or target process unavailable"
            ),
            "target": selection.get("selected", ""),
            "output_path": str(frida_output_path),
        }

    current_activity_after = android_current_activity(target)
    logcat_output_path = _app_output_path(clean_package, "logs", f"http-observation-logcat-{slug(clean_package)}", ".txt")
    logcat_result = android_logcat_dump(target, str(logcat_output_path), clear_before=False, max_lines=logcat_lines)
    logcat_focus = _focused_logcat_lines(Path(logcat_result["output_path"]), clean_package, 200)
    frida_result = frida_run.get("result", {}) if isinstance(frida_run, dict) else {}
    frida_message_summary = _frida_message_event_summary(frida_result.get("messages", [])) if isinstance(frida_result, dict) else {"event_counts": {}, "errors": [], "preview_messages": []}

    audit_status = "pending_frida_install" if frida_run.get("pending_frida_install") else (
        "partial" if (frida_run.get("skipped") or frida_run.get("error")) else "ok"
    )
    summary = {
        "export_schema": FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        "serial": target,
        "package_name": clean_package,
        "target_process": target_process.strip(),
        "launch": launch,
        "observe_seconds": effective_observe,
        "status": audit_status,
        "templates_requested": normalized_templates,
        "templates_rendered": rendered_templates,
        "current_activity_before": current_activity_before,
        "current_activity_after": current_activity_after,
        "start_result": start_result,
        "frida_status_before": frida_status_before,
        "frida_ensure": frida_ensure,
        "frida_status_after": frida_status_after,
        "frida_processes": frida_processes,
        "activity_pid_candidates": activity_candidates,
        "selected_target": selection,
        "frida_run": frida_run,
        "frida_message_summary": frida_message_summary,
        "logcat_dump": logcat_result,
        "logcat_focus": logcat_focus,
    }
    destination = _app_output_path(clean_package, "artifacts", f"http-observation-{slug(clean_package)}", ".json", output_path)
    destination.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_http_observation_recipe",
            "status": audit_status,
            "serial": target,
            "package_name": clean_package,
            "target_process": selection.get("selected", ""),
            "launch": launch,
            "observe_seconds": effective_observe,
            "output_path": str(destination),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": package_name.strip(),
        "selected_target": selection.get("selected", ""),
        "output_path": str(destination),
        "summary": summary,
        "audit_log": str(audit_log_path()),
    }


ANDROID_CRYPTO_UNPACK_TEMPLATES = (
    "crypto_cipher,"
    "crypto_key_iv,"
    "crypto_digest_mac,"
    "java_classloader_dex,"
    "java_system_loadlibrary,"
    "java_system_loadlibrary_verbose,"
    "native_dlopen,"
    "native_memory_map,"
    "native_register_natives"
)


@_tool(
    audit=True,
    effects={**EXECUTES_FOREIGN, 'writes_to_device': True, 'destroys_device_state': True, 'accesses_network': True, 'writes_filesystem': True},
    profiles=ANDROID_CORE,
)
def android_crypto_unpack_recipe(
    package_name: str,
    serial: str = "",
    target_process: str = "",
    launch: bool = False,
    observe_seconds: int = 10,
    clear_logcat_first: bool = False,
    logcat_lines: int = 1000,
    template_ids_csv: str = ANDROID_CRYPTO_UNPACK_TEMPLATES,
    output_path: str = "",
) -> dict[str, Any]:
    """Android 解密/去壳 runtime recipe：Frida 抓 Cipher/key/iv/hash/dex loader/dlopen/mmap/RegisterNatives。"""
    result = android_http_observation_recipe(
        package_name=package_name,
        serial=serial,
        target_process=target_process,
        launch=launch,
        observe_seconds=observe_seconds,
        clear_logcat_first=clear_logcat_first,
        logcat_lines=logcat_lines,
        template_ids_csv=template_ids_csv,
        output_path=output_path,
    )
    result["recipe"] = "android_crypto_unpack_recipe"
    result["focus"] = [
        "Cipher.doFinal plus SecretKeySpec/IvParameterSpec reconstruct Java crypto parameters.",
        "MessageDigest/Mac probes identify hash/HMAC gates and signature checks.",
        "DexClassLoader/InMemoryDexClassLoader locate dynamically loaded dex/apk/jar payloads.",
        "dlopen/mmap/mprotect/RegisterNatives locate native unpacking and JNI algorithm entry points.",
    ]
    return result
