"""Process Monitor (Procmon) capture and CSV export MCP tools."""

from __future__ import annotations

import csv
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import is_reparse_point

from ...config import IS_WINDOWS
from ...errors import ToolError
from ...paths import anchor_path, ensure_under, is_junction_path, resolve_existing_under, resolve_file
from ...registry import _tool
from ...profiles import PE_FULL_ONLY
from ...runner import _decode_pipe, launch, run
from ...utils import slug
from ._specs import _check_supported


def _pkg() -> Any:
    return sys.modules[__package__ or ""]


def _procmon_output_path(pml_path: str) -> Path:
    _pkg().PROCMON_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if pml_path:
        raw_anchored = anchor_path(pml_path)
        if is_junction_path(raw_anchored) or is_reparse_point(raw_anchored):
            raise ToolError(f"refusing to write Procmon backing file through junction/symlink: {raw_anchored}")
        path = raw_anchored.resolve()
        ensure_under(path, [_pkg().PROCMON_EXPORTS_DIR], "procmon backing file")
        if path.exists() and path.is_dir():
            raise ToolError(f"output must be a file path: {path}")
        if path.suffix.lower() != ".pml":
            raise ToolError(f"Procmon backing file must use .pml suffix: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return _pkg().PROCMON_EXPORTS_DIR / f"procmon-{stamp}.pml"


def _resolve_procmon_log(path: str) -> Path:
    if not path:
        raise ToolError("procmon log path is required")
    resolved = resolve_existing_under(path, [_pkg().PROCMON_EXPORTS_DIR], "procmon log path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".pml":
        raise ToolError(f"procmon log must use .pml suffix: {resolved}")
    return resolved


def _resolve_procmon_config(path: str) -> Path:
    if not path:
        raise ToolError("procmon config path is required")
    resolved = resolve_file(path)
    if resolved.suffix.lower() not in {".pmc", ".pmf"}:
        raise ToolError(f"procmon config must use .pmc or .pmf suffix: {resolved}")
    return resolved


def _default_procmon_csv_output(source_log: Path) -> Path:
    _pkg().PROCMON_EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return _pkg().PROCMON_EXPORTS_DIR / f"{slug(source_log.stem)}-export-{stamp}.csv"


def _resolve_procmon_csv_output(output_path: str, source_log: Path) -> Path:
    if not output_path:
        return _default_procmon_csv_output(source_log)
    raw_anchored = anchor_path(output_path)
    if is_junction_path(raw_anchored) or is_reparse_point(raw_anchored):
        raise ToolError(f"refusing to write Procmon csv output through junction/symlink: {raw_anchored}")
    resolved = raw_anchored.resolve()
    ensure_under(resolved, [_pkg().PROCMON_EXPORTS_DIR], "procmon csv output")
    if resolved.exists() and resolved.is_dir():
        raise ToolError(f"output must be a file path: {resolved}")
    if resolved.suffix.lower() != ".csv":
        raise ToolError(f"procmon csv output must use .csv suffix: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def _procmon_processes() -> list[dict[str, str]]:
    if not IS_WINDOWS:
        return []
    code, stdout, _stderr = run(["tasklist", "/FO", "CSV", "/NH", "/FI", "IMAGENAME eq Procmon64.exe"], timeout=15)
    if code != 0 or not stdout.strip():
        return []
    rows: list[dict[str, str]] = []
    for row in csv.reader(stdout.splitlines()):
        if len(row) < 2:
            continue
        image_name = row[0].strip().strip('"')
        if image_name.lower() != "procmon64.exe":
            continue
        rows.append(
            {
                "image_name": image_name,
                "pid": row[1].strip().strip('"'),
            }
        )
    return rows


@_tool(
    audit=True,
    effects={'launches_process': True, 'writes_filesystem': True, 'idempotent': False},
    profiles=PE_FULL_ONLY,
)
def procmon_start_capture(pml_path: str = "", quiet: bool = True) -> dict[str, Any]:
    """启动 Procmon64 capture，backing file 默认写入 exports\\procmon。"""
    spec = _pkg()._spec("procmon64")
    _check_supported(spec)
    _pkg().check_tool(spec.path, spec.tool_id)
    output = _procmon_output_path(pml_path)
    args = [str(spec.path), "/AcceptEula", "/BackingFile", str(output)]
    if quiet:
        args.insert(2, "/Quiet")
    pid = launch(args, visible=not quiet, cwd=spec.path.parent)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "backing_file": str(output),
        "args": args,
        "pid": pid,
        "quiet": quiet,
        "note": "Procmon capture 已启动；停止时调用 procmon_stop_capture。若权限不足，Procmon 可能弹出 UAC 或启动失败。",
    }


@_tool(effects={'launches_process': True, 'idempotent': False}, profiles=PE_FULL_ONLY)
def procmon_stop_capture(timeout: int = 30) -> dict[str, Any]:
    """停止 Procmon capture。"""
    if isinstance(timeout, bool) or timeout <= 0:
        raise ToolError("timeout must be a positive integer")
    spec = _pkg()._spec("procmon64")
    _check_supported(spec)
    _pkg().check_tool(spec.path, spec.tool_id)
    args = [str(spec.path), "/Terminate"]
    timed_out = False
    try:
        code, stdout, stderr = run(args, timeout=max(1, timeout))
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        code = None
        stdout = _decode_pipe(exc.stdout)
        stderr = _decode_pipe(exc.stderr)
    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "args": args,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
    }


def _terminate_export_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
            return
        except subprocess.TimeoutExpired:
            pass
        proc.kill()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'may_discard_data': True, 'idempotent': False},
    profiles=PE_FULL_ONLY,
)
def procmon_export_csv(
    pml_path: str,
    output_path: str = "",
    load_config_path: str = "",
    apply_filter: bool = False,
    terminate_when_done: bool = True,
    wait_timeout: int = 60,
) -> dict[str, Any]:
    """将 exports\\procmon 下的 PML 导出为 CSV，可选加载 Procmon 配置并应用当前过滤器。"""
    if isinstance(wait_timeout, bool) or wait_timeout <= 0:
        raise ToolError("wait_timeout must be a positive integer")
    spec = _pkg()._spec("procmon64")
    _check_supported(spec)
    _pkg().check_tool(spec.path, spec.tool_id)

    source_log = _resolve_procmon_log(pml_path)
    output = _resolve_procmon_csv_output(output_path, source_log)
    config = str(_resolve_procmon_config(load_config_path)) if load_config_path else ""

    existing_before = _pkg()._procmon_processes()
    args = [
        str(spec.path),
        "/AcceptEula",
        "/Quiet",
        "/Minimized",
        "/NoConnect",
        "/OpenLog",
        str(source_log),
    ]
    if config:
        args.extend(["/LoadConfig", config])
    args.extend(["/SaveAs", str(output)])
    if apply_filter:
        args.append("/SaveApplyFilter")

    if output.exists():
        output.unlink()

    timed_out = False
    code: int | None = None
    stdout = ""
    stderr = ""
    export_proc = _pkg().spawn(args, visible=False, cwd=spec.path.parent)
    try:
        deadline = time.time() + max(1, wait_timeout)
        exported = False
        observed_size = 0
        last_size = -1
        stable_ticks = 0
        while time.time() < deadline:
            proc_rc = export_proc.poll()
            if output.exists():
                current_size = output.stat().st_size
                if proc_rc is not None and current_size > 0:
                    code = proc_rc
                    observed_size = current_size
                    exported = True
                    break
                if current_size > 0 and current_size == last_size:
                    stable_ticks += 1
                    if stable_ticks >= 3:
                        observed_size = current_size
                        exported = True
                        break
                else:
                    stable_ticks = 0
                last_size = current_size
                time.sleep(0.5)
                continue
            if proc_rc is not None:
                code = proc_rc
                break
            time.sleep(0.5)
        if code is None:
            code = export_proc.poll()
        if not exported:
            timed_out = True

        auto_terminated = False
        terminate_result: Any = None
        force_kill_result: dict[str, Any] | None = None
        existing_after = _pkg()._procmon_processes()
        if terminate_when_done and not existing_before and (export_proc.poll() is None or existing_after):
            time.sleep(0.5)
            terminate_result = procmon_stop_capture(timeout=30)
            auto_terminated = bool(terminate_result and terminate_result.get("returncode") == 0)
            if export_proc.poll() is None:
                try:
                    export_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    _terminate_export_proc(export_proc)
            existing_after = _pkg()._procmon_processes()
            if existing_after:
                kill_code, kill_stdout, kill_stderr = run(["taskkill", "/IM", "Procmon64.exe", "/F"], timeout=30)
                force_kill_result = {
                    "returncode": kill_code,
                    "stdout": kill_stdout,
                    "stderr": kill_stderr,
                }
                time.sleep(0.5)
                existing_after = _pkg()._procmon_processes()
        if timed_out:
            _terminate_export_proc(export_proc)
            if code is None:
                code = export_proc.poll()
    except BaseException:
        _terminate_export_proc(export_proc)
        raise

    note = (
        "Procmon CSV export completed."
        if exported
        else "Procmon export command was dispatched, but CSV was not observed before timeout."
    )
    if timed_out:
        note = "Procmon export command timed out before CLI returned."
        if not exported:
            note += " No CSV was observed during the wait window."
    if not exported and not existing_before:
        note += " Procmon may still have required UI interaction or the source log may be invalid."

    return {
        "tool_id": spec.tool_id,
        "path": str(spec.path),
        "pml_path": str(source_log),
        "output_path": str(output),
        "load_config_path": config,
        "apply_filter": apply_filter,
        "args": args,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "exported": exported,
        "output_exists": output.exists(),
        "output_size": output.stat().st_size if output.exists() else observed_size,
        "procmon_instances_before": existing_before,
        "procmon_instances_after": existing_after,
        "auto_terminated": auto_terminated,
        "terminate_when_done": terminate_when_done,
        "terminate_result": terminate_result,
        "force_kill_result": force_kill_result,
        "note": note,
    }
