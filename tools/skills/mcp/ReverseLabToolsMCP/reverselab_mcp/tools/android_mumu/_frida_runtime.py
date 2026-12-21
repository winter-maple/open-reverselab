"""frida-server 部署作业、宿主 frida 桥、脚本执行与目标进程选择。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import glob
import json
import lzma
import re
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.http_safety import SafeRedirectHandler

from ...audit import append_audit, audit_log_path
from ... import config as _config
from ...config import IS_WINDOWS, REVERSE_ROOT
from ...errors import ToolError
from ...paths import check_tool, ensure_child_path
from ...registry import _tool
from ...runner import run
from ...utils import slug
from ._exec import _adb, _sh_quote, _shell
from ._frida_templates import _FRIDA_PRELUDE_MARKER, _frida_bridge_prelude, _frida_export_helper_js
from ._paths import _android_output_path, _clip_output
from ._serial import _serial

ADB_EXE: Path | None = None
HOST_PYTHON_EXE: Path | None = None


def _adb_exe() -> Path:
    return ADB_EXE if ADB_EXE is not None else _config.get_adb_exe()


def _host_python_exe() -> Path:
    return HOST_PYTHON_EXE if HOST_PYTHON_EXE is not None else _config.get_host_python_exe()


# frida 的 host client 与 device server 必须 major.minor 相同，否则握手失败。
# 这个版本号只能有一处定义：MCP 工具包装层（reverse_lab_tools_mcp.py）也引用它，
# 否则两处各写一份就会漂移——曾出现包装层停留在 17.9.8 而实现已升到 17.17.0，
# 导致 agent 不显式传版本时部署旧版并握手失败。
DEFAULT_FRIDA_VERSION = "17.32.1"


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


def _validate_frida_install_params(version: str, arch: str, remote_path: str = "/data/local/tmp/frida-server") -> tuple[str, str, str]:
    clean_version = version.strip()
    clean_arch = arch.strip()
    clean_remote = remote_path.strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", clean_version):
        raise ToolError(f"invalid frida version: {version!r}")
    # 真实 arch 形如 android-x86_64 / linux-arm64-musl，含连字符。
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", clean_arch):
        raise ToolError(f"invalid frida arch: {arch!r}")
    if (
        not clean_remote.startswith("/")
        or clean_remote.endswith("/")
        or ".." in clean_remote.split("/")
        or not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", clean_remote)
    ):
        raise ToolError(f"invalid frida remote_path: {remote_path!r}")
    return clean_version, clean_arch, clean_remote


def _validate_adb_serial(serial: str) -> str:
    cleaned = serial.strip()
    if not cleaned or cleaned.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:\[\]@-]+", cleaned):
        raise ToolError(f"invalid adb serial: {serial!r}")
    return cleaned


MAX_FRIDA_ARCHIVE_BYTES = 64 * 1024 * 1024   # 64 MiB compressed .xz ceiling
MAX_FRIDA_BINARY_BYTES = 200 * 1024 * 1024   # 200 MiB decompressed ELF ceiling
MAX_FRIDA_SIDECAR_BYTES = 64 * 1024 * 1024   # 64 MiB total sidecar .bin budget per script run
MAX_FRIDA_PREVIEW_TOTAL_BYTES = 1024 * 1024  # 1 MiB raw (= 2 MiB hex) total preview budget per script run


def _decompress_xz_bounded(archive: Path, max_bytes: int = MAX_FRIDA_BINARY_BYTES) -> bytes:
    """Stream-decompress an .xz archive while enforcing a hard output byte cap."""
    decompressor = lzma.LZMADecompressor()
    out = bytearray()
    with archive.open("rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            while chunk or decompressor.needs_input is False:
                remaining = max_bytes - len(out)
                piece = decompressor.decompress(chunk, max_length=remaining + 1)
                chunk = b""
                if piece:
                    out.extend(piece)
                    if len(out) > max_bytes:
                        raise ToolError(
                            f"frida-server archive exceeds maximum decompressed size ({max_bytes} bytes): {archive}"
                        )
                if decompressor.eof or decompressor.needs_input:
                    break
            if decompressor.eof:
                break
    if not decompressor.eof:
        raise ToolError(
            f"frida-server archive is truncated or incomplete (EOF not reached): {archive}"
        )
    return bytes(out)


def _frida_binary(version: str, arch: str) -> Path:
    # version/arch reach the cache filename and the release URL unvalidated; a
    # `..\..` version would write outside the cache dir.
    version, arch, _ = _validate_frida_install_params(version, arch)
    cache_dir = REVERSE_ROOT / "tools" / "android" / "mobile" / "frida"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = ensure_child_path(cache_dir, f"frida-server-{version}-{arch}.xz", label="frida archive")
    binary = ensure_child_path(cache_dir, f"frida-server-{version}-{arch}", label="frida binary")
    if binary.exists():
        return binary
    if not archive.exists():
        url = f"https://github.com/frida/frida/releases/download/{version}/{archive.name}"
        tmp_archive = ensure_child_path(cache_dir, f"{archive.name}.tmp.{uuid.uuid4().hex[:8]}", label="frida archive temp")
        try:
            opener = urllib.request.build_opener(SafeRedirectHandler())
            req = urllib.request.Request(url, headers={"User-Agent": "ReverseLab-FridaInstaller/1.0"})
            total = 0
            with opener.open(req, timeout=120) as resp:
                with tmp_archive.open("wb") as fh:
                    while True:
                        chunk = resp.read(256 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_FRIDA_ARCHIVE_BYTES:
                            raise ToolError(
                                f"frida-server download exceeded {MAX_FRIDA_ARCHIVE_BYTES} bytes: {url}"
                            )
                        fh.write(chunk)
            tmp_archive.replace(archive)
        except BaseException:
            tmp_archive.unlink(missing_ok=True)
            raise
    payload = _decompress_xz_bounded(archive, max_bytes=MAX_FRIDA_BINARY_BYTES)
    # Frida publishes no checksum file, so integrity is asserted by shape: the
    # decompressed payload must be an ELF/PE/Mach-O with a plausible size. That
    # catches a truncated download or an HTML error page served as .xz, which is
    # the realistic failure mode here (the archive itself is decompressed, so a
    # corrupt one raises before this point).
    if len(payload) < 1024 * 1024:
        raise ToolError(f"frida-server payload looks truncated: {len(payload)} bytes from {archive}")
    if payload[:4] != b"\x7fELF":
        raise ToolError(f"frida-server payload is not an ELF binary: {archive}")
    tmp_bin = ensure_child_path(cache_dir, f"{binary.name}.tmp.{uuid.uuid4().hex[:8]}", label="frida binary temp")
    try:
        tmp_bin.write_bytes(payload)
        tmp_bin.chmod(0o755)
        tmp_bin.replace(binary)
    except BaseException:
        tmp_bin.unlink(missing_ok=True)
        raise
    return binary


def _android_frida_ensure_server_adb(serial: str, version: str, arch: str, remote_path: str) -> dict[str, str | int]:
    binary = _frida_binary(version, arch)
    adb = _adb_exe()
    check_tool(adb, "adb")
    if ":" in serial:
        run([str(adb), "connect", serial], timeout=30)
    _shell("pkill frida-server >/dev/null 2>&1 || true", serial=serial, as_root=True, timeout=30)
    push_code, push_stdout, push_stderr = _adb(["push", str(binary), remote_path], serial=serial, timeout=300, check=True)
    chmod_result = _shell(f"chmod 755 {_sh_quote(remote_path)}", serial=serial, as_root=True, timeout=30)
    start_result = _shell(f"nohup {_sh_quote(remote_path)} </dev/null >/dev/null 2>&1 &", serial=serial, as_root=True, timeout=30)
    time.sleep(3)
    ps_result = _shell("ps -A | grep frida-server", serial=serial, as_root=True, timeout=30, check=False)
    return {
        "binary_path": str(binary),
        "remote_path": remote_path,
        "push_returncode": push_code,
        "chmod_returncode": chmod_result["returncode"],
        "start_returncode": start_result["returncode"],
        "ps_returncode": ps_result["returncode"],
        "stdout": "\n".join([push_stdout, chmod_result["stdout"], start_result["stdout"], ps_result["stdout"]]).strip(),
        "stderr": "\n".join([push_stderr, chmod_result["stderr"], start_result["stderr"], ps_result["stderr"]]).strip(),
    }


def _android_frida_ensure_server_blocking(
    serial: str = "",
    version: str = DEFAULT_FRIDA_VERSION,
    arch: str = "android-x86_64",
    remote_path: str = "/data/local/tmp/frida-server",
    force: bool = False,
) -> dict[str, Any]:
    version, arch, remote_path = _validate_frida_install_params(version, arch, remote_path)
    target = _validate_adb_serial(_serial(serial))
    script = (REVERSE_ROOT / "scripts" / "android" / "install_frida_server.ps1").resolve()
    if IS_WINDOWS and script.exists():
        args = [
            "powershell",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-AdbPath",
            str(_adb_exe()),
            "-Serial",
            target,
            "-Version",
            version,
            "-Arch",
            arch,
            "-RemotePath",
            remote_path,
        ]
        if force:
            args.append("-Force")
        code, stdout, stderr = run(args, timeout=900)
        # 先截断再进响应体：客户端 30s 超时后就不再读 stdio，未截断的大段输出会把
        # 服务端阻塞在管道 write 上，导致后续所有 MCP 调用一起超时。
        stdout = _clip_output(stdout)
        stderr = _clip_output(stderr)
        install_meta: dict[str, Any] = {"method": "powershell", "returncode": code, "stdout": stdout, "stderr": stderr}
        if code != 0:
            raise ToolError(f"frida-server install failed: returncode={code}; stderr={stderr or stdout}")
    else:
        install_meta = {"method": "python-adb", **_android_frida_ensure_server_adb(target, version, arch, remote_path)}
        for key in ("stdout", "stderr"):
            if isinstance(install_meta.get(key), str):
                install_meta[key] = _clip_output(install_meta[key])
    audit_record = append_audit(
        {
            "action": "android_frida_ensure_server",
            "status": "ok",
            "serial": target,
            "version": version,
            "arch": arch,
            "method": install_meta["method"],
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "version": version,
        "arch": arch,
        **install_meta,
        "audit_log": str(audit_log_path()),
    }


# ── 异步部署作业 ──
# 部署要跑 10-40s（冷设备还要推 105 MB），而 MCP 客户端默认 30s 超时。旧实现是
# 阻塞式调用：客户端超时后不再读 stdio，服务端写不出那份响应就永久卡在管道 write
# 上，之后连 toolbox_list 都超时，只能杀进程恢复。
# 改为「后台线程 + 作业句柄」：调用方在 wait_seconds 内拿到结果，否则拿 job_id 轮询，
# 永远不会被客户端超时截断，服务端也不会被一个大响应堵死。
_INSTALL_JOBS: dict[str, dict[str, Any]] = {}


_INSTALL_JOBS_LOCK = threading.Lock()


_INSTALL_JOB_HISTORY = 8


def _job_snapshot(job: dict[str, Any]) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "job_id": job["job_id"],
        "status": job["status"],
        "serial": job["serial"],
        "version": job["version"],
        "arch": job["arch"],
        "elapsed_seconds": round(time.time() - job["started"], 1),
    }
    if job["status"] == "finished":
        snapshot.update(job["result"] or {})
    elif job["status"] == "failed":
        snapshot["error"] = job["error"]
    else:
        snapshot["next"] = "poll android_frida_install_status with this job_id"
    return snapshot


@_tool(audit=True)
def android_frida_ensure_server(
    serial: str = "",
    version: str = "",
    arch: str = "android-x86_64",
    wait_seconds: int = 25,
    force: bool = False,
) -> dict[str, Any]:
    """在 MuMu/Android root 设备上部署并启动 frida-server。

    version 留空 = 用实现里的默认值（必须与 host frida client 的 major.minor 一致）。
    这里刻意不再复制一份版本号：曾出现包装层停留在 17.9.8 而实现已升到 17.17.0，
    不显式传版本时会部署旧版并握手失败。

    部署在后台线程里跑：wait_seconds 内完成就直接返回结果，否则返回 job_id，
    用 android_frida_install_status 轮询。这样不会撞上 MCP 客户端 30s 超时。
    force=True 强制整份重推 frida-server（默认按设备端 sha256 一致则跳过）。
    """
    # 广告默认值保持 ""（docstring 解释语义），真实默认值只此一处定义。
    version, arch, _ = _validate_frida_install_params(version or DEFAULT_FRIDA_VERSION, arch)
    target = _serial(serial)
    job_id = uuid.uuid4().hex[:12]
    job: dict[str, Any] = {
        "job_id": job_id,
        "status": "running",
        "serial": target,
        "version": version,
        "arch": arch,
        "started": time.time(),
        "result": None,
        "error": "",
    }
    with _INSTALL_JOBS_LOCK:
        _INSTALL_JOBS[job_id] = job
        # 只保留最近若干个已结束的作业，避免长时间运行的服务器无限堆积
        finished = sorted(
            (item for item in _INSTALL_JOBS.values() if item["status"] != "running"),
            key=lambda item: item["started"],
        )
        for stale in finished[:-_INSTALL_JOB_HISTORY]:
            _INSTALL_JOBS.pop(stale["job_id"], None)

    def worker() -> None:
        try:
            res = _android_frida_ensure_server_blocking(target, version, arch, force=force)
            with _INSTALL_JOBS_LOCK:
                job["result"] = res
                job["status"] = "finished"
        except Exception as exc:  # noqa: BLE001 - 失败原因要回传给轮询方
            with _INSTALL_JOBS_LOCK:
                job["error"] = str(exc)
                job["status"] = "failed"
    threading.Thread(target=worker, name=f"frida-install-{job_id}", daemon=True).start()

    deadline = time.time() + max(0, wait_seconds)
    while time.time() < deadline:
        with _INSTALL_JOBS_LOCK:
            if job["status"] != "running":
                return _job_snapshot(job)
        time.sleep(0.2)
    with _INSTALL_JOBS_LOCK:
        return _job_snapshot(job)


@_tool()
def android_frida_install_status(job_id: str = "") -> dict[str, Any]:
    """查询 frida-server 部署作业状态；不传 job_id 时列出最近的作业。"""
    with _INSTALL_JOBS_LOCK:
        if job_id:
            job = _INSTALL_JOBS.get(job_id)
            if job is None:
                raise ToolError(f"unknown job_id: {job_id}")
            return _job_snapshot(job)
        jobs = sorted(_INSTALL_JOBS.values(), key=lambda item: item["started"], reverse=True)
        return {"job_count": len(jobs), "jobs": [_job_snapshot(item) for item in jobs]}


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


@_tool()
def android_frida_status(serial: str = "") -> dict[str, Any]:
    """检查 frida-server 进程和桌面端 Frida 是否能枚举该设备。"""
    target = _serial(serial)
    ps_result = _shell("ps -A | grep frida-server", serial=target, as_root=True, timeout=20, check=False)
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


@_tool()
def android_frida_processes(serial: str = "", query: str = "", limit: int = 50) -> dict[str, Any]:
    """通过桌面端 Frida 枚举 Android 设备进程。"""
    target = _serial(serial)
    script = f"""
import frida, json
serial = {json.dumps(target, ensure_ascii=False)}
query = {json.dumps(query, ensure_ascii=False)}.lower()
limit = {limit}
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


@_tool()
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
    if not target.strip():
        raise ToolError("target is required")
    if not script_source.strip():
        raise ToolError("script_source is required")
    normalized_mode = mode.strip().lower() or "attach"
    if normalized_mode not in {"attach", "spawn"}:
        raise ToolError("mode must be one of: attach, spawn")
    target_serial = _serial(serial)
    duration = max(1, min(duration_seconds, 120))
    destination = _android_output_path(output_path, f"frida-run-{slug(target)}", ".json")
    # render_template already returns a self-contained script; only prepend when
    # the caller supplied a bare script.
    prelude = "" if _FRIDA_PRELUDE_MARKER in script_source else (_frida_bridge_prelude() + _frida_export_helper_js())
    combined_source = prelude + "\n" + script_source
    script = f"""
import frida, json, os, threading, time, uuid
from pathlib import Path
serial = {json.dumps(target_serial, ensure_ascii=False)}
target = {json.dumps(target, ensure_ascii=False)}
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
if mode == "spawn":
    spawned_pid = dev.spawn([target])
    session = dev.attach(spawned_pid)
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
    time.sleep(duration)
    try:
        script_obj.unload()
    except Exception:
        pass
    try:
        session.detach()
    except Exception:
        pass
    with msg_lock:
        output_payload = {{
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
        result = helper_result
        destination.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    audit_record = append_audit(
        {
            "action": "android_frida_run_script",
            "status": "ok",
            "serial": target_serial,
            "target": target,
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
        "target": target,
        "mode": normalized_mode,
        "duration_seconds": duration,
        "output_path": str(destination),
        "message_count": result.get("message_count", 0),
        "messages_dropped": result.get("messages_dropped", 0),
        "result": result,
        "audit_log": str(audit_log_path()),
    }
