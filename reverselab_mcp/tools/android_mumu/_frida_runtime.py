"""frida-server 部署作业、宿主 frida 桥、脚本执行与目标进程选择。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import glob
import json
import re
import time  # noqa: F401 - shared module attribute for tests monkeypatching _frida_runtime.time
from pathlib import Path
from typing import Any

from ...artifact_edges import FRIDA_CRYPTO_RESULT_SCHEMA_V1
from ...audit import append_audit, audit_log_path  # noqa: F401
from ... import config as _config
from ...config import IS_WINDOWS, REVERSE_ROOT  # noqa: F401
from ...errors import ToolError
from ...paths import check_tool, ensure_child_path  # noqa: F401
from ...registry import _tool
from ...effects import EXECUTES_FOREIGN, READS_WITH_PROCESS
from ...profiles import ANDROID_CORE
from ...runner import run  # noqa: F401
from ...utils import slug
from ._exec import _adb, _sh_quote, _shell  # noqa: F401
from ._frida_install import (  # noqa: F401
    DEFAULT_FRIDA_VERSION,
    MAX_FRIDA_ARCHIVE_BYTES,
    MAX_FRIDA_BINARY_BYTES,
    _INSTALL_JOBS,
    _INSTALL_JOBS_LOCK,
    _INSTALL_JOB_HISTORY,
    _android_frida_ensure_server_adb,
    _android_frida_ensure_server_blocking,
    _decompress_xz_bounded,
    _frida_binary,
    _job_snapshot,
    _validate_adb_serial,
    _validate_frida_install_params,
    android_frida_ensure_server,
    android_frida_install_status,
)
from ._frida_templates import _FRIDA_PRELUDE_MARKER, _frida_bridge_prelude, _frida_export_helper_js
from ._paths import _android_output_path, _clip_output  # noqa: F401
from ._serial import _serial  # noqa: F401

ADB_EXE: Path | None = None
HOST_PYTHON_EXE: Path | None = None


def _adb_exe() -> Path:
    return ADB_EXE if ADB_EXE is not None else _config.get_adb_exe()


def _host_python_exe() -> Path:
    return HOST_PYTHON_EXE if HOST_PYTHON_EXE is not None else _config.get_host_python_exe()


def _activity_pid_candidates(activity_lines: list[str], package_name: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    pattern = re.compile(r"([A-Za-z0-9._$]+)/([A-Za-z0-9._$/]+).*?pid=(\d+)")
    for line in activity_lines:
        match = pattern.search(line)
        if not match:
            continue
        if match.group(1) != package_name:
            continue
        results.append(
            {
                "package_name": match.group(1),
                "activity_name": match.group(2),
                "pid": int(match.group(3)),
                "source": "activity_top",
                "line": line,
            }
        )
    return results


def _select_frida_target_process(
    package_name: str,
    processes: list[dict[str, Any]],
    explicit_target: str = "",
    activity_pid_candidates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    requested = explicit_target.strip()
    if requested:
        for item in processes:
            if item.get("name") == requested or str(item.get("pid")) == requested:
                return {
                    "selected": requested,
                    "reason": "explicit_target_matched",
                    "selected_process": item,
                }
        return {
            "selected": requested,
            "reason": "explicit_target_passthrough",
            "selected_process": None,
        }

    for item in activity_pid_candidates or []:
        if item.get("pid"):
            return {
                "selected": str(item["pid"]),
                "reason": "activity_pid",
                "selected_process": item,
            }

    main_process = next((item for item in processes if item.get("name") == package_name), None)
    if main_process:
        return {
            "selected": main_process["name"],
            "reason": "exact_package_process",
            "selected_process": main_process,
        }

    service_process = next((item for item in processes if str(item.get("name", "")).startswith(package_name + ":")), None)
    if service_process:
        return {
            "selected": service_process["name"],
            "reason": "package_service_process",
            "selected_process": service_process,
        }

    first = processes[0] if processes else None
    return {
        "selected": first.get("name", "") if first else "",
        "reason": "first_candidate" if first else "no_process_candidates",
        "selected_process": first,
    }


def _frida_message_event_summary(messages: list[dict[str, Any]]) -> dict[str, Any]:
    event_counts: dict[str, int] = {}
    errors: list[dict[str, Any]] = []
    previews: list[dict[str, Any]] = []
    for message in messages:
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, dict):
                event_name = str(payload.get("event") or payload.get("type") or "send")
                event_counts[event_name] = event_counts.get(event_name, 0) + 1
                if "error" in payload:
                    errors.append(payload)
                if len(previews) < 20:
                    previews.append(payload)
            else:
                event_counts["send"] = event_counts.get("send", 0) + 1
                if len(previews) < 20:
                    previews.append({"payload": payload})
        else:
            event_counts[message.get("type", "unknown")] = event_counts.get(message.get("type", "unknown"), 0) + 1
            if len(previews) < 20:
                previews.append(message)
    return {
        "event_counts": event_counts,
        "errors": errors[:20],
        "preview_messages": previews,
    }


MAX_FRIDA_SIDECAR_BYTES = 64 * 1024 * 1024   # 64 MiB total sidecar .bin budget per script run
MAX_FRIDA_PREVIEW_TOTAL_BYTES = 1024 * 1024  # 1 MiB raw (= 2 MiB hex) total preview budget per script run


def _host_frida_json(source: str) -> dict[str, Any]:
    host_py = _host_python_exe()
    if not host_py.exists():
        raise ToolError(f"host python not found: {host_py}")
    # Pass the helper script over stdin (`python -`) rather than `-c <argv>` so
    # large Frida scripts never hit Windows' 32 KiB CreateProcess argv limit
    # and no temporary script files are written to disk.
    code, stdout, stderr = run([str(host_py), "-"], timeout=180, input_text=source)
    if code != 0:
        raise ToolError(f"host frida helper failed: returncode={code}; stderr={stderr or stdout}")
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ToolError(f"host frida helper returned non-JSON output: {stdout}") from exc
    if not isinstance(value, dict):
        raise ToolError(f"host frida helper returned unexpected payload: {type(value).__name__}")
    return value


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
def android_frida_status(serial: str = "") -> dict[str, Any]:
    """检查 frida-server 进程和桌面端 Frida 是否能枚举该设备。"""
    target = _serial(serial)
    ps_result = _shell("ps -A | grep '[f]rida-server'", serial=target, as_root=True, timeout=20, check=False)
    script = f"""
import frida, json
serial = {json.dumps(target, ensure_ascii=False)}
mgr = frida.get_device_manager()
devices = [{{"id": d.id, "name": d.name, "type": d.type}} for d in mgr.enumerate_devices()]
matched = next((item for item in devices if item["id"] == serial), None)
print(json.dumps({{"devices": devices, "matched_device": matched}}, ensure_ascii=False))
"""
    try:
        host = _host_frida_json(script)
    except Exception as exc:
        host = {"devices": [], "matched_device": None, "host_error": str(exc)}
    return {
        "serial": target,
        "server_process": ps_result.get("stdout", "").strip(),
        "frida_server_running": bool(ps_result.get("stdout", "").strip()),
        **host,
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
def android_frida_processes(serial: str = "", query: str = "", limit: int = 50) -> dict[str, Any]:
    """通过桌面端 Frida 枚举 Android 设备进程。"""
    target = _serial(serial)
    if isinstance(limit, bool):
        raise ToolError("limit must be an integer")
    try:
        safe_limit = max(0, int(limit))
    except (TypeError, ValueError) as exc:
        raise ToolError(f"invalid limit: {limit!r}") from exc
    script = f"""
import frida, json
serial = {json.dumps(target, ensure_ascii=False)}
query = {json.dumps(query, ensure_ascii=False)}.lower()
limit = {safe_limit}
mgr = frida.get_device_manager()
dev = next((d for d in mgr.enumerate_devices() if d.id == serial), None)
if dev is None:
    print(json.dumps({{"error": f"device not found: {{serial}}"}}))
    raise SystemExit(0)
items = []
for proc in dev.enumerate_processes():
    if query and query not in proc.name.lower():
        continue
    items.append({{"pid": proc.pid, "name": proc.name}})
    if len(items) >= max(0, limit):
        break
print(json.dumps({{"device": {{"id": dev.id, "name": dev.name, "type": dev.type}}, "processes": items, "processes_returned": len(items)}}, ensure_ascii=False))
"""
    result = _host_frida_json(script)
    if "error" in result:
        raise ToolError(str(result["error"]))
    result["serial"] = target
    result["query"] = query
    return result


@_tool(
    effects={**EXECUTES_FOREIGN, 'writes_to_device': True, 'writes_filesystem': True},
    profiles=ANDROID_CORE,
)
def android_frida_run_script(
    target: str,
    script_source: str,
    serial: str = "",
    mode: str = "attach",
    duration_seconds: int = 10,
    output_path: str = "",
) -> dict[str, Any]:
    """对指定进程/包运行一次性 Frida JS 脚本，收集 send() 消息并导出 JSON。

**执行调用方提供的 JavaScript** —— 脚本在目标进程内以该进程的权限运行，能读写其内存、
调用其函数、发起网络请求。脚本内容不做沙箱限制，不做静态审查。mode="attach" 附着到
已运行进程，mode="spawn" 先启动再附着（后者需要目标包可启动）。
duration_seconds 上限 120；到时自动 detach 并写结果 JSON 到 exports/android。
需要设备侧 frida-server 已就绪（见 android_frida_ensure_server）。"""
    clean_target = target.strip()
    if not clean_target:
        raise ToolError("target is required")
    if not script_source.strip():
        raise ToolError("script_source is required")
    normalized_mode = mode.strip().lower() or "attach"
    if normalized_mode not in {"attach", "spawn"}:
        raise ToolError("mode must be one of: attach, spawn")
    if isinstance(duration_seconds, bool):
        raise ToolError("duration_seconds must be an integer")
    target_serial = _serial(serial)
    duration = max(1, min(int(duration_seconds), 120))
    destination = _android_output_path(output_path, f"frida-run-{slug(clean_target)}", ".json")
    # render_template already returns a self-contained script; only prepend when
    # the caller supplied a bare script.
    prelude = "" if _FRIDA_PRELUDE_MARKER in script_source else (_frida_bridge_prelude() + _frida_export_helper_js())
    combined_source = prelude + "\n" + script_source
    script = f"""
import frida, json, os, threading, time, uuid
from pathlib import Path
serial = {json.dumps(target_serial, ensure_ascii=False)}
target = {json.dumps(clean_target, ensure_ascii=False)}
source = {json.dumps(combined_source, ensure_ascii=False)}
mode = {json.dumps(normalized_mode, ensure_ascii=False)}
duration = {duration}
destination = Path({json.dumps(str(destination), ensure_ascii=False)})
try:
    import frida_tools
    _BRIDGE_DIR = Path(frida_tools.__file__).parent / "bridges"
except Exception:
    _BRIDGE_DIR = Path({json.dumps(str(REVERSE_ROOT / 'tools' / 'android' / 'mobile' / 'frida' / 'bridges'))})
mgr = frida.get_device_manager()
dev = next((d for d in mgr.enumerate_devices() if d.id == serial), None)
if dev is None:
    print(json.dumps({{"error": f"device not found: {{serial}}"}}))
    raise SystemExit(0)
spawned_pid = None
resolved_pid = None
session = None
resumed = False
if mode == "spawn":
    spawned_pid = dev.spawn([target])
    try:
        session = dev.attach(spawned_pid)
    except BaseException:
        try:
            dev.kill(spawned_pid)
        except Exception:
            pass
        raise
    resolved_pid = spawned_pid
else:
    try:
        resolved_pid = int(target)
        session = dev.attach(resolved_pid)
    except ValueError:
        proc = next((p for p in dev.enumerate_processes() if p.name == target), None)
        if proc is None:
            proc = next((p for p in dev.enumerate_processes() if target.lower() in p.name.lower()), None)
        if proc is None:
            print(json.dumps({{"error": f"process not found: {{target}}"}}))
            raise SystemExit(0)
        resolved_pid = proc.pid
        session = dev.attach(resolved_pid)
messages = []
dropped = 0
sidecar_bytes = 0
sidecar_dropped = 0
sidecar_truncated = False
preview_bytes_total = 0
preview_truncated = False
written_sidecars = []
msg_lock = threading.Lock()
# A 120s window can accumulate unbounded send() traffic, and clip_response only
# truncates the response — the JSON file on disk was written at full size, while
# piping the full JSON over stdout also hits runner.py's 8 MiB stdout ceiling.
#
# 不能简单截断 data_hex：extract_frida_buffers 就是从这个 JSON 读 data_file 去
# carve PE/DEX 的，截断会让它切出一个半截 payload 还报成功 —— 比不限制更糟。
# 所以二进制流写进同目录的 .bin 侧文件，JSON 里只留路径 + 摘要 + 受总预算约束的
# 预览，并在子进程内原子落盘主结果 JSON，stdout 仅回传紧凑元信息，彻底避免撞破
# runner 8 MiB 截断上限。
MAX_MESSAGES = 2000
MAX_SIDECAR_BYTES = {MAX_FRIDA_SIDECAR_BYTES}
PREVIEW_BYTES = 4096
MAX_PREVIEW_TOTAL_BYTES = {MAX_FRIDA_PREVIEW_TOTAL_BYTES}
def on_message(message, data):
    global dropped, sidecar_bytes, sidecar_dropped, sidecar_truncated, preview_bytes_total, preview_truncated
    # Frida 17 unbundled the runtime bridges; the agent requests them at runtime
    # and the host is expected to answer with the bridge source.
    if message.get("type") == "send":
        payload = message.get("payload")
        if isinstance(payload, dict) and payload.get("type") == "frida:load-bridge":
            name = str(payload.get("name", "")).strip().lower()
            allowed_bridges = {{"java", "objc", "swift"}}
            if name not in allowed_bridges:
                with msg_lock:
                    messages.append({{"type": "error", "description": f"bridge rejected: {{name}}"}})
                script_obj.post({{"type": "frida:bridge-loaded", "filename": "", "source": "", "error": f"bridge rejected: {{name}}"}})
                return
            bridge_root = _BRIDGE_DIR.resolve()
            path = (bridge_root / f"{{name}}.js").resolve()
            if path.parent == bridge_root and path.is_file():
                script_obj.post({{"type": "frida:bridge-loaded", "filename": path.name, "source": path.read_text(encoding="utf-8")}})
            else:
                with msg_lock:
                    messages.append({{"type": "error", "description": f"bridge not found: {{name}}"}})
                script_obj.post({{"type": "frida:bridge-loaded", "filename": "", "source": "", "error": f"bridge not found: {{name}}"}})
            return
    with msg_lock:
        if len(messages) >= MAX_MESSAGES:
            dropped += 1
            return
        item = dict(message)
        if data is not None:
            import hashlib
            data_len = len(data)
            item["data_size"] = data_len
            item["data_sha256"] = hashlib.sha256(data).hexdigest()
            preview_budget = max(0, MAX_PREVIEW_TOTAL_BYTES - preview_bytes_total)
            preview_len = min(data_len, PREVIEW_BYTES, preview_budget)
            if preview_len > 0:
                item["data_hex_preview"] = data[:preview_len].hex()
                item["data_preview_bytes"] = preview_len
                preview_bytes_total += preview_len
            else:
                item["data_hex_preview"] = ""
                item["data_preview_bytes"] = 0
                if data_len > 0:
                    preview_truncated = True
                    item["data_preview_omitted"] = True
            if sidecar_bytes + data_len <= MAX_SIDECAR_BYTES:
                index = len(messages)
                blob_name = f"{{destination.stem}}.buf{{index:04d}}.bin"
                blob_path = destination.parent / blob_name
                blob_path.write_bytes(data)
                written_sidecars.append(blob_path)
                sidecar_bytes += data_len
                item["data_file"] = blob_name
            else:
                sidecar_dropped += 1
                sidecar_truncated = True
                item["data_file_dropped"] = True
                item["data_file_drop_reason"] = f"sidecar budget exceeded ({{MAX_SIDECAR_BYTES}} bytes)"
        messages.append(item)
tmp_dest = None
try:
    script_obj = session.create_script(source)
    script_obj.on("message", on_message)
    script_obj.load()
    if spawned_pid is not None:
        dev.resume(spawned_pid)
        resumed = True
    time.sleep(duration)
    try:
        script_obj.unload()
    except Exception:
        pass
    try:
        session.detach()
        session = None
    except Exception:
        pass
    with msg_lock:
        output_payload = {{
            "export_schema": {json.dumps(FRIDA_CRYPTO_RESULT_SCHEMA_V1)},
            "device": {{"id": dev.id, "name": dev.name, "type": dev.type}},
            "target": target,
            "mode": mode,
            "resolved_pid": resolved_pid,
            "spawned_pid": spawned_pid,
            "messages": list(messages),
            "message_count": len(messages),
            "messages_dropped": dropped,
            "max_messages": MAX_MESSAGES,
            "sidecar_bytes": sidecar_bytes,
            "sidecar_max_bytes": MAX_SIDECAR_BYTES,
            "sidecar_dropped": sidecar_dropped,
            "sidecar_truncated": sidecar_truncated,
            "preview_bytes_total": preview_bytes_total,
            "preview_max_bytes": MAX_PREVIEW_TOTAL_BYTES,
            "preview_truncated": preview_truncated,
        }}
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_dest = destination.with_name(f".{{destination.name}}.tmp.{{os.getpid()}}.{{uuid.uuid4().hex[:8]}}")
    tmp_dest.write_text(json.dumps(output_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_dest, destination)
    tmp_dest = None
    compact_meta = {{
        "written_by_helper": True,
        "output_path": str(destination),
        "device": output_payload["device"],
        "target": target,
        "mode": mode,
        "resolved_pid": resolved_pid,
        "spawned_pid": spawned_pid,
        "message_count": output_payload["message_count"],
        "messages_dropped": output_payload["messages_dropped"],
        "max_messages": MAX_MESSAGES,
        "sidecar_bytes": sidecar_bytes,
        "sidecar_max_bytes": MAX_SIDECAR_BYTES,
        "sidecar_dropped": sidecar_dropped,
        "sidecar_truncated": sidecar_truncated,
        "preview_bytes_total": preview_bytes_total,
        "preview_max_bytes": MAX_PREVIEW_TOTAL_BYTES,
        "preview_truncated": preview_truncated,
    }}
    print(json.dumps(compact_meta, ensure_ascii=False))
except BaseException:
    if session is not None:
        try:
            session.detach()
        except Exception:
            pass
    if spawned_pid is not None and not resumed:
        try:
            dev.kill(spawned_pid)
        except Exception:
            pass
    if tmp_dest is not None:
        try:
            tmp_dest.unlink(missing_ok=True)
        except OSError:
            pass
    for orphan in written_sidecars:
        try:
            orphan.unlink(missing_ok=True)
        except OSError:
            pass
    raise
"""
    sidecar_glob = f"{glob.escape(destination.stem)}.buf*.bin"
    preexisting_sidecars = {p.name for p in destination.parent.glob(sidecar_glob)} if destination.parent.exists() else set()
    tmp_glob = f".{glob.escape(destination.name)}.tmp.*"
    preexisting_tmps = {p.name for p in destination.parent.glob(tmp_glob)} if destination.parent.exists() else set()

    def _cleanup_new_orphans() -> None:
        if not destination.parent.exists():
            return
        for pattern, pre in ((sidecar_glob, preexisting_sidecars), (tmp_glob, preexisting_tmps)):
            for candidate in destination.parent.glob(pattern):
                if candidate.name not in pre:
                    try:
                        candidate.unlink(missing_ok=True)
                    except OSError:
                        pass

    try:
        helper_result = _host_frida_json(script)
    except BaseException:
        _cleanup_new_orphans()
        raise
    if "error" in helper_result:
        _cleanup_new_orphans()
        raise ToolError(str(helper_result["error"]))

    if helper_result.get("written_by_helper"):
        try:
            result = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _cleanup_new_orphans()
            raise ToolError(f"failed to load Frida output written to {destination}: {exc}") from exc
    else:
        result = dict(helper_result)
        result.setdefault("export_schema", FRIDA_CRYPTO_RESULT_SCHEMA_V1)
        destination.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_frida_run_script",
            "status": "ok",
            "serial": target_serial,
            "target": clean_target,
            "mode": normalized_mode,
            "duration_seconds": duration,
            "output_path": str(destination),
            "message_count": result.get("message_count", 0),
            "messages_dropped": result.get("messages_dropped", 0),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target_serial,
        "target": clean_target,
        "mode": normalized_mode,
        "duration_seconds": duration,
        "output_path": str(destination),
        "message_count": result.get("message_count", 0),
        "messages_dropped": result.get("messages_dropped", 0),
        "result": result,
        "audit_log": str(audit_log_path()),
    }
