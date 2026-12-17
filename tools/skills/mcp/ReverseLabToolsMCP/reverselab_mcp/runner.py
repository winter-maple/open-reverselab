from __future__ import annotations

import os
import signal
import subprocess
import threading
from pathlib import Path
from typing import Any, BinaryIO

from reverselab_core.shell_safety import (
    CMD_METACHARS as CMD_METACHARS,
    reject_cmd_metachars as reject_cmd_metachars,
    windows_cmd_unsafe_reason as _windows_cmd_unsafe_reason,
)

from .config import REVERSE_ROOT
from .errors import ToolError

DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024  # 8 MiB per stdout/stderr stream


def _terminate_proc(proc: subprocess.Popen[Any] | None, job: Any) -> None:
    if proc is None:
        return
    if os.name == "nt":
        if job:
            _k32.TerminateJobObject(wintypes.HANDLE(job), 1)
        if proc.poll() is None:
            proc.kill()
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            if proc.poll() is None:
                proc.kill()
    try:
        proc.communicate(timeout=3)
    except Exception:
        pass

# Windows Job Object support for killing entire process trees on timeout or exit
if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    JobObjectExtendedLimitInformation = 9

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOp", ctypes.c_uint64),
            ("WriteOp", ctypes.c_uint64),
            ("OtherOp", ctypes.c_uint64),
            ("ReadTrans", ctypes.c_uint64),
            ("WriteTrans", ctypes.c_uint64),
            ("OtherTrans", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcTime", ctypes.c_int64),
            ("PerJobTime", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinWS", ctypes.c_size_t),
            ("MaxWS", ctypes.c_size_t),
            ("ActiveProcLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimit", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcMemLimit", ctypes.c_size_t),
            ("JobMemLimit", ctypes.c_size_t),
            ("PeakProcMemLimit", ctypes.c_size_t),
            ("PeakJobMemLimit", ctypes.c_size_t),
        ]

    def _create_kill_on_close_job():
        job = _k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimit.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _k32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _k32.CloseHandle(job)
            return None
        return job

    def _assign_to_job(job, proc):
        if job and hasattr(proc, "_handle"):
            _k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle)))

    def _close_job(job):
        if job:
            _k32.CloseHandle(wintypes.HANDLE(job))
else:
    def _create_kill_on_close_job():
        return None

    def _assign_to_job(job, proc):
        pass

    def _close_job(job):
        pass


def _decode_pipe(raw: bytes | str | None) -> str:
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw.strip()
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        if os.name == "nt":
            import locale

            enc = locale.getpreferredencoding(False) or "mbcs"
            try:
                return raw.decode(enc).strip()
            except UnicodeDecodeError:
                pass
        return raw.decode("utf-8", errors="replace").strip()


def _read_bounded_stream(stream: BinaryIO | None, max_bytes: int, sink: list[bytes], truncated: list[bool]) -> None:
    if stream is None:
        return
    buf = bytearray()
    was_truncated = False
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            if max_bytes <= 0:
                was_truncated = True
                continue
            remaining = max_bytes - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    was_truncated = True
            else:
                was_truncated = True
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
    sink.append(bytes(buf))
    truncated.append(was_truncated)


def _extract_path_env(env: dict[str, str] | None, cwd: Path | None = None) -> str | None:
    base_path: str | None = None
    if env is not None:
        for key, value in env.items():
            if key.upper() == "PATH":
                base_path = value
                break
    if cwd is not None:
        effective = base_path if base_path is not None else os.environ.get("PATH", "")
        return f"{cwd}{os.pathsep}{effective}" if effective else str(cwd)
    return base_path


def _check_windows_cmd_safety(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    verb: str = "run",
) -> None:
    unsafe = _windows_cmd_unsafe_reason(args, search_path=_extract_path_env(env, cwd))
    if unsafe is not None:
        kind, rejection = unsafe
        label = "Windows cmd.exe command" if kind == "cmd.exe" else "Windows batch script"
        raise ToolError(f"refusing to {verb} {label} {args[0]!r}: {rejection}")


def run(
    args: list[str],
    timeout: int = 60,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    if args:
        _check_windows_cmd_safety(args, env=env, verb="run")

    startupinfo = None
    creationflags = 0
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW

    job = _create_kill_on_close_job()
    popen_kwargs: dict[str, Any] = {
        "cwd": str(REVERSE_ROOT),
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "startupinfo": startupinfo,
        "creationflags": creationflags,
    }
    if env is not None:
        popen_kwargs["env"] = env
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    out_sink: list[bytes] = []
    err_sink: list[bytes] = []
    out_trunc: list[bool] = []
    err_trunc: list[bool] = []
    out_thread: threading.Thread | None = None
    err_thread: threading.Thread | None = None
    in_thread: threading.Thread | None = None

    def _write_stdin(stream: BinaryIO | None, payload: bytes) -> None:
        if stream is None:
            return
        try:
            stream.write(payload)
            stream.flush()
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    try:
        proc = subprocess.Popen(args, **popen_kwargs)
        _assign_to_job(job, proc)
        out_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stdout, max_output_bytes, out_sink, out_trunc),
            daemon=True,
        )
        err_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stderr, max_output_bytes, err_sink, err_trunc),
            daemon=True,
        )
        out_thread.start()
        err_thread.start()
        if input_text is not None:
            payload_bytes = input_text.encode("utf-8")
            in_thread = threading.Thread(
                target=_write_stdin,
                args=(proc.stdin, payload_bytes),
                daemon=True,
            )
            in_thread.start()
        proc.wait(timeout=timeout)
        out_thread.join(timeout=5)
        err_thread.join(timeout=5)
        if in_thread is not None:
            in_thread.join(timeout=2)
        stdout_text = _decode_pipe(out_sink[0] if out_sink else b"")
        stderr_text = _decode_pipe(err_sink[0] if err_sink else b"")
        if out_trunc and out_trunc[0]:
            stdout_text = f"{stdout_text}\n[truncated by runner: stdout exceeded {max_output_bytes} bytes]".strip()
        if err_trunc and err_trunc[0]:
            stderr_text = f"{stderr_text}\n[truncated by runner: stderr exceeded {max_output_bytes} bytes]".strip()
        return proc.returncode, stdout_text, stderr_text
    except subprocess.TimeoutExpired:
        _terminate_proc(proc, job)
        raise
    except BaseException:
        _terminate_proc(proc, job)
        raise
    finally:
        _close_job(job)


def run_component(args: list[str], timeout: int = 120) -> tuple[str, dict[str, Any]]:
    """Run one optional external analyzer step, returning `(stdout, failure_dict)`."""
    try:
        code, out, err = run(args, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "", {"kind": "timeout", "error": f"exceeded {timeout}s"}
    except (OSError, ValueError, ToolError) as exc:
        return "", {"kind": "internal", "error": str(exc)}
    if code:
        return "", {"kind": "unsupported", "exit": code, "error": (err or out).strip()[:500] or f"exit {code}"}
    return out, {}


def spawn(
    args: list[str],
    visible: bool = False,
    cwd: Path | None = None,
    close_fds: bool = True,
) -> subprocess.Popen[bytes]:
    if args:
        _check_windows_cmd_safety(args, cwd=cwd, verb="launch")

    startupinfo = None
    creationflags = 0
    if os.name == "nt" and not visible:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW

    return subprocess.Popen(
        args,
        cwd=str(cwd or REVERSE_ROOT),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        startupinfo=startupinfo,
        creationflags=creationflags,
        close_fds=close_fds,
    )


def launch(args: list[str], visible: bool = True, cwd: Path | None = None) -> int:
    return spawn(args, visible=visible, cwd=cwd).pid
