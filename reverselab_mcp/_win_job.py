"""Windows Job Object ctypes bindings for killing entire process trees on timeout or exit."""

from __future__ import annotations

import os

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

    def _terminate_job(job):
        if job:
            _k32.TerminateJobObject(wintypes.HANDLE(job), 1)

    def _close_job(job):
        if job:
            _k32.CloseHandle(wintypes.HANDLE(job))
else:
    def _create_kill_on_close_job():
        return None

    def _assign_to_job(job, proc):
        pass

    def _terminate_job(job):
        pass

    def _close_job(job):
        pass
