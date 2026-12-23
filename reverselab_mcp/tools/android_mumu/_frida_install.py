"""frida-server download, validation, bounded decompression, and async install jobs."""

from __future__ import annotations

import lzma
import re
import sys
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from reverselab_core.http_safety import SafeRedirectHandler

from ...audit import append_audit, audit_log_path
from ...errors import ToolError
from ...paths import ensure_child_path
from ...registry import _tool
from ...effects import READS_WITH_PROCESS
from ...profiles import ANDROID_CORE
from ._exec import _sh_quote
from ._paths import _clip_output

DEFAULT_FRIDA_VERSION = "17.32.1"

MAX_FRIDA_ARCHIVE_BYTES = 64 * 1024 * 1024   # 64 MiB compressed .xz ceiling
MAX_FRIDA_BINARY_BYTES = 200 * 1024 * 1024   # 200 MiB decompressed ELF ceiling

_INSTALL_JOBS: dict[str, dict[str, Any]] = {}
_INSTALL_JOBS_LOCK = threading.Lock()
_INSTALL_JOB_HISTORY = 8


def _rt() -> Any:
    """Resolve sibling `_frida_runtime` module dynamically so monkeypatches hit live state."""
    return sys.modules[f"{__package__}._frida_runtime"]


def _validate_frida_install_params(
    version: str,
    arch: str,
    remote_path: str = "/data/local/tmp/frida-server",
) -> tuple[str, str, str]:
    clean_version = version.strip()
    clean_arch = arch.strip()
    clean_remote = remote_path.strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", clean_version):
        raise ToolError(f"invalid frida version: {version!r}")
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


def _decompress_xz_bounded(archive: Path, max_bytes: int | None = None) -> bytes:
    """Stream-decompress an .xz archive while enforcing a hard output byte cap."""
    limit = _rt().MAX_FRIDA_BINARY_BYTES if max_bytes is None else max_bytes
    decompressor = lzma.LZMADecompressor()
    out = bytearray()
    with archive.open("rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            while chunk or decompressor.needs_input is False:
                remaining = limit - len(out)
                piece = decompressor.decompress(chunk, max_length=remaining + 1)
                chunk = b""
                if piece:
                    out.extend(piece)
                    if len(out) > limit:
                        raise ToolError(
                            f"frida-server archive exceeds maximum decompressed size ({limit} bytes): {archive}"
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
    rt = _rt()
    version, arch, _ = _validate_frida_install_params(version, arch)
    cache_dir = rt.REVERSE_ROOT / "tools" / "android" / "mobile" / "frida"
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
                        if total > rt.MAX_FRIDA_ARCHIVE_BYTES:
                            raise ToolError(
                                f"frida-server download exceeded {rt.MAX_FRIDA_ARCHIVE_BYTES} bytes: {url}"
                            )
                        fh.write(chunk)
            tmp_archive.replace(archive)
        except BaseException:
            tmp_archive.unlink(missing_ok=True)
            raise
    payload = _decompress_xz_bounded(archive, max_bytes=rt.MAX_FRIDA_BINARY_BYTES)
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
    rt = _rt()
    binary = rt._frida_binary(version, arch)
    adb = rt._adb_exe()
    rt.check_tool(adb, "adb")
    if ":" in serial:
        rt.run([str(adb), "connect", serial], timeout=30)
    rt._shell("pkill frida-server >/dev/null 2>&1 || true", serial=serial, as_root=True, timeout=30)
    push_code, push_stdout, push_stderr = rt._adb(["push", str(binary), remote_path], serial=serial, timeout=300, check=True)
    chmod_result = rt._shell(f"chmod 755 {_sh_quote(remote_path)}", serial=serial, as_root=True, timeout=30)
    start_result = rt._shell(f"nohup {_sh_quote(remote_path)} </dev/null >/dev/null 2>&1 &", serial=serial, as_root=True, timeout=30)
    time.sleep(3)
    ps_result = rt._shell("ps -A | grep frida-server", serial=serial, as_root=True, timeout=30, check=False)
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
    rt = _rt()
    version, arch, remote_path = _validate_frida_install_params(version, arch, remote_path)
    target = _validate_adb_serial(rt._serial(serial))
    script = (rt.REVERSE_ROOT / "scripts" / "android" / "install_frida_server.ps1").resolve()
    if rt.IS_WINDOWS and script.exists():
        args = [
            "powershell",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-AdbPath",
            str(rt._adb_exe()),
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
        code, stdout, stderr = rt.run(args, timeout=900)
        stdout = _clip_output(stdout)
        stderr = _clip_output(stderr)
        install_meta: dict[str, Any] = {"method": "powershell", "returncode": code, "stdout": stdout, "stderr": stderr}
        if code != 0:
            raise ToolError(f"frida-server install failed: returncode={code}; stderr={stderr or stdout}")
    else:
        install_meta = {"method": "python-adb", **rt._android_frida_ensure_server_adb(target, version, arch, remote_path)}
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


@_tool(
    audit=True,
    effects={'writes_to_device': True, 'destroys_device_state': True, 'launches_process': True, 'writes_filesystem': True, 'accesses_network': True, 'idempotent': False},
    profiles=ANDROID_CORE,
)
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
    rt = _rt()
    version, arch, _ = _validate_frida_install_params(version or DEFAULT_FRIDA_VERSION, arch)
    target = rt._serial(serial)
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
        finished = sorted(
            (item for item in _INSTALL_JOBS.values() if item["status"] != "running"),
            key=lambda item: item["started"],
        )
        for stale in finished[:-_INSTALL_JOB_HISTORY]:
            _INSTALL_JOBS.pop(stale["job_id"], None)

    def worker() -> None:
        try:
            res = rt._android_frida_ensure_server_blocking(target, version, arch, force=force)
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


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_CORE)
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
