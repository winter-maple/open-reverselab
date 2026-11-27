from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path
from typing import Any

from .config import REVERSE_ROOT
from .errors import ToolError

# cmd.exe metacharacters that MSVCRT argv quoting does not neutralize when
# Windows launches a .bat/.cmd script via implicit `cmd.exe /c`.
CMD_METACHARS = frozenset("&|^<>()%!\n\r\x00")


def reject_cmd_metachars(arg_list: list[str]) -> str | None:
    """Return an error description if any arg contains cmd.exe metacharacters."""
    for arg in arg_list:
        bad = sorted({ch for ch in arg if ch in CMD_METACHARS})
        if bad:
            rendered = " ".join(repr(ch) for ch in bad)
            return f"argument {arg!r} contains cmd.exe metacharacter(s) {rendered}"
    return None


def _is_windows_batch(executable: str) -> bool:
    return os.name == "nt" and executable.strip().lower().endswith((".bat", ".cmd"))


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


def run(
    args: list[str],
    timeout: int = 60,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> tuple[int, str, str]:
    if args and _is_windows_batch(args[0]):
        rejection = reject_cmd_metachars(args[1:])
        if rejection:
            raise ToolError(f"refusing to run Windows batch script {args[0]!r}: {rejection}")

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
    try:
        proc = subprocess.Popen(args, **popen_kwargs)
        _assign_to_job(job, proc)
        payload_bytes = input_text.encode("utf-8") if input_text is not None else None
        stdout_b, stderr_b = proc.communicate(input=payload_bytes, timeout=timeout)
        return proc.returncode, _decode_pipe(stdout_b), _decode_pipe(stderr_b)
    except subprocess.TimeoutExpired:
        _terminate_proc(proc, job)
        raise
    except BaseException:
        _terminate_proc(proc, job)
        raise
    finally:
        _close_job(job)


def launch(args: list[str], visible: bool = True, cwd: Path | None = None) -> int:
    if args and _is_windows_batch(args[0]):
        rejection = reject_cmd_metachars(args[1:])
        if rejection:
            raise ToolError(f"refusing to launch Windows batch script {args[0]!r}: {rejection}")

    startupinfo = None
    creationflags = 0
    if os.name == "nt" and not visible:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW

    proc = subprocess.Popen(
        args,
        cwd=str(cwd or REVERSE_ROOT),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        startupinfo=startupinfo,
        creationflags=creationflags,
    )
    return proc.pid
