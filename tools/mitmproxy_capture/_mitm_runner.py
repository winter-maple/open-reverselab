"""mitmdump subprocess lifecycle helpers for ReverseLab MITM Proxy Capture."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path


def _stop_proc(proc: subprocess.Popen[str]) -> tuple[str, str]:
    try:
        if os.name == "nt":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            proc.send_signal(signal.SIGINT)
    except Exception:
        proc.terminate()
    try:
        return proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.communicate()


def _run_mitmdump(
    script_path: str,
    port: int,
    timeout: float | None = None,
    listen_host: str = "127.0.0.1",
    *,
    cwd: Path,
) -> int:
    """Run mitmdump with a Python addon script. Returns exit code."""
    cmd = [
        "mitmdump",
        "--listen-host", listen_host,
        "--listen-port", str(port),
        "--scripts", script_path,
        "--quiet",
    ]
    if listen_host not in {"127.0.0.1", "localhost", "::1"}:
        cmd.extend(["--set", "block_global=false"])
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    popen_kwargs: dict[str, object] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        **popen_kwargs,  # type: ignore[arg-type]
    )

    try:
        if timeout:
            stdout, stderr = proc.communicate(timeout=timeout)
        else:
            stdout, stderr = proc.communicate()
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        stdout, stderr = _stop_proc(proc)

    if stdout:
        for line in stdout.splitlines():
            line = line.strip()
            if line:
                print(f"[mitmdump] {line}", file=sys.stderr)
    if stderr:
        for line in stderr.splitlines():
            line = line.strip()
            if line and not line.startswith("["):
                print(f"[mitmdump] {line}", file=sys.stderr)

    return proc.returncode if proc.returncode is not None else 0
