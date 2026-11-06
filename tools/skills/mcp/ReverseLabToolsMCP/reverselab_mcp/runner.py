from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path

from .config import REVERSE_ROOT

# Windows Job Object support for killing entire process trees on timeout or exit
if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.windll.kernel32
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
            _k32.AssignProcessToJobObject(job, int(proc._handle))

    def _close_job(job):
        if job:
            _k32.CloseHandle(job)
else:
    def _create_kill_on_close_job():
        return None

    def _assign_to_job(job, proc):
        pass

    def _close_job(job):
        pass


def run(args: list[str], timeout: int = 60) -> tuple[int, str, str]:
    startupinfo = None
    creationflags = 0
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW

    job = _create_kill_on_close_job()
    popen_kwargs: dict = {
        "cwd": str(REVERSE_ROOT),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "startupinfo": startupinfo,
        "creationflags": creationflags,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = None
    try:
        proc = subprocess.Popen(args, **popen_kwargs)
        _assign_to_job(job, proc)
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, (stdout or "").strip(), (stderr or "").strip()
    except subprocess.TimeoutExpired:
        if proc is not None:
            if os.name == "nt":
                if job:
                    _k32.TerminateJobObject(job, 1)
                proc.kill()
            else:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    proc.kill()
            try:
                proc.communicate(timeout=3)
            except Exception:
                pass
        raise
    finally:
        _close_job(job)


def launch(args: list[str], visible: bool = True, cwd: Path | None = None) -> int:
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
