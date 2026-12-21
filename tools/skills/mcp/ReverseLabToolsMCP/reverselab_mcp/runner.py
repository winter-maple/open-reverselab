from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, IO

from reverselab_core.shell_safety import (
    CMD_METACHARS as CMD_METACHARS,
    reject_cmd_metachars as reject_cmd_metachars,
    windows_cmd_unsafe_reason as _windows_cmd_unsafe_reason,
)

from .config import REVERSE_ROOT
from .errors import ToolError

DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024  # 8 MiB per stdout/stderr stream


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


def _terminate_proc(proc: subprocess.Popen[Any] | None, job: Any) -> None:
    if proc is None:
        return
    if os.name == "nt":
        _terminate_job(job)
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    except Exception:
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


def _safe_close_stream(stream: IO[bytes] | None, owner: threading.Thread | None) -> None:
    if stream is None:
        return
    if owner is not None and owner.is_alive():
        return
    try:
        if not stream.closed:
            stream.close()
    except (OSError, ValueError):
        pass


class _StreamAccumulator:
    """Thread-safe bounded byte collector that exposes partial output even before EOF."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.buf = bytearray()
        self.truncated = False
        self.total_bytes = 0

    def append(self, chunk: bytes) -> None:
        with self.lock:
            self.total_bytes += len(chunk)
            if self.max_bytes <= 0:
                self.truncated = True
                return
            remaining = self.max_bytes - len(self.buf)
            if remaining > 0:
                self.buf.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    self.truncated = True
            else:
                self.truncated = True

    def snapshot(self) -> tuple[bytes, bool, int]:
        with self.lock:
            return bytes(self.buf), self.truncated, self.total_bytes


def _read_bounded_stream(stream: IO[bytes] | None, acc: _StreamAccumulator) -> None:
    if stream is None:
        return
    # Prefer `read1()` (single underlying read syscall) over `BufferedReader.read(n)`:
    # `BufferedReader.read(65536)` blocks until 65536 bytes arrive OR EOF, which stalls
    # when a grandchild inherits the pipe handle on Windows.
    reader = getattr(stream, "read1", stream.read)
    try:
        while True:
            chunk = reader(65536)
            if not chunk:
                break
            acc.append(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


def _wait_streams_until_eof_or_idle(
    threads: tuple[threading.Thread | None, ...],
    accumulators: tuple[_StreamAccumulator, ...],
    *,
    idle_grace: float = 0.3,
    max_wait: float = 5.0,
) -> None:
    """Wait for reader threads to reach EOF, returning early once output stays idle."""
    poll_step = 0.05
    start = time.monotonic()
    last_activity = start
    last_totals = tuple(acc.snapshot()[2] for acc in accumulators)
    while True:
        alive = [t for t in threads if t is not None and t.is_alive()]
        if not alive:
            return
        now = time.monotonic()
        if now - start >= max_wait or now - last_activity >= idle_grace:
            return
        step = min(
            poll_step,
            max(0.0, idle_grace - (now - last_activity)),
            max(0.0, max_wait - (now - start)),
        )
        alive[0].join(timeout=step)
        cur_totals = tuple(acc.snapshot()[2] for acc in accumulators)
        if cur_totals != last_totals:
            last_totals = cur_totals
            last_activity = time.monotonic()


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
        _check_windows_cmd_safety(args, env=env, cwd=REVERSE_ROOT, verb="run")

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
    out_acc = _StreamAccumulator(max_output_bytes)
    err_acc = _StreamAccumulator(max_output_bytes)
    out_thread: threading.Thread | None = None
    err_thread: threading.Thread | None = None
    in_thread: threading.Thread | None = None

    def _write_stdin(stream: IO[bytes] | None, payload: bytes) -> None:
        if stream is None:
            return
        try:
            stream.write(payload)
            stream.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    try:
        proc = subprocess.Popen(args, **popen_kwargs)
        _assign_to_job(job, proc)
        out_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stdout, out_acc),
            daemon=True,
        )
        err_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stderr, err_acc),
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
        if job is not None:
            # Give normal child pipes a brief grace window to drain naturally; if a
            # lingering grandchild inside the Job Object (e.g. Frida/adb helper) keeps
            # inherited pipe handles open after `proc` exits, closing the Job Object
            # here terminates the grandchild so EOF flushes cleanly before reading output.
            _wait_streams_until_eof_or_idle(
                (out_thread, err_thread),
                (out_acc, err_acc),
                idle_grace=0.3,
                max_wait=5.0,
            )
            if out_thread.is_alive() or err_thread.is_alive():
                _close_job(job)
                job = None
        out_thread.join(timeout=5)
        err_thread.join(timeout=5)
        if in_thread is not None:
            in_thread.join(timeout=2)
        out_bytes, out_truncated, _ = out_acc.snapshot()
        err_bytes, err_truncated, _ = err_acc.snapshot()
        stdout_text = _decode_pipe(out_bytes)
        stderr_text = _decode_pipe(err_bytes)
        if out_truncated:
            stdout_text = f"{stdout_text}\n[truncated by runner: stdout exceeded {max_output_bytes} bytes]".strip()
        if err_truncated:
            stderr_text = f"{stderr_text}\n[truncated by runner: stderr exceeded {max_output_bytes} bytes]".strip()
        return proc.returncode, stdout_text, stderr_text
    except subprocess.TimeoutExpired:
        _terminate_proc(proc, job)
        raise
    except BaseException:
        _terminate_proc(proc, job)
        raise
    finally:
        if job is not None:
            _close_job(job)
            job = None
        for thread, wait_s in ((out_thread, 5.0), (err_thread, 5.0), (in_thread, 2.0)):
            if thread is not None and thread.is_alive():
                thread.join(timeout=wait_s)
        if proc is not None:
            _safe_close_stream(proc.stdin, in_thread)
            _safe_close_stream(proc.stdout, out_thread)
            _safe_close_stream(proc.stderr, err_thread)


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


_LAUNCHED_LOCK = threading.Lock()
_LAUNCHED_PROCS: list[subprocess.Popen[bytes]] = []
_REAPER_WAKE = threading.Event()
_REAPER_THREAD: threading.Thread | None = None
_REAPER_POLL_INTERVAL = 0.2


def _reap_launched_once() -> int:
    """Poll tracked fire-and-forget Popen handles and reap any that have exited."""
    with _LAUNCHED_LOCK:
        pending = list(_LAUNCHED_PROCS)
    still_running: list[subprocess.Popen[bytes]] = []
    for proc in pending:
        try:
            rc = proc.poll()
        except Exception:
            continue
        if rc is None:
            still_running.append(proc)
        else:
            try:
                proc.wait(timeout=0)
            except Exception:
                pass
    with _LAUNCHED_LOCK:
        pending_ids = {id(p) for p in pending}
        newly_added = [p for p in _LAUNCHED_PROCS if id(p) not in pending_ids]
        _LAUNCHED_PROCS[:] = still_running + newly_added
        return len(_LAUNCHED_PROCS)


def _reaper_loop() -> None:
    while True:
        _REAPER_WAKE.clear()
        remaining = _reap_launched_once()
        if remaining == 0:
            _REAPER_WAKE.wait()
        else:
            _REAPER_WAKE.wait(timeout=_REAPER_POLL_INTERVAL)


def _track_launched_proc(proc: subprocess.Popen[bytes]) -> None:
    global _REAPER_THREAD
    with _LAUNCHED_LOCK:
        _LAUNCHED_PROCS.append(proc)
        if _REAPER_THREAD is None or not _REAPER_THREAD.is_alive():
            _REAPER_THREAD = threading.Thread(
                target=_reaper_loop,
                name="reverselab-launch-reaper",
                daemon=True,
            )
            _REAPER_THREAD.start()
    _REAPER_WAKE.set()


def spawn(
    args: list[str],
    visible: bool = False,
    cwd: Path | None = None,
    close_fds: bool = True,
    start_new_session: bool = False,
) -> subprocess.Popen[bytes]:
    effective_cwd = cwd or REVERSE_ROOT
    if args:
        _check_windows_cmd_safety(args, cwd=effective_cwd, verb="launch")

    startupinfo = None
    creationflags = 0
    if os.name == "nt" and not visible:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW

    popen_kwargs: dict[str, Any] = {
        "cwd": str(effective_cwd),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "startupinfo": startupinfo,
        "creationflags": creationflags,
        "close_fds": close_fds,
    }
    if start_new_session and os.name != "nt":
        popen_kwargs["start_new_session"] = True
    return subprocess.Popen(args, **popen_kwargs)


def launch(args: list[str], visible: bool = True, cwd: Path | None = None) -> int:
    proc = spawn(
        args,
        visible=visible,
        cwd=cwd,
        start_new_session=(os.name != "nt"),
    )
    _track_launched_proc(proc)
    return proc.pid
