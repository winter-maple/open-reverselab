"""Native packet-capture (PCAP/PCAPNG) inspection tools via tshark/capinfos.

Returns a structured `missing_engine` envelope when Wireshark CLI tools are absent.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import safe_is_file

from ..contracts.envelope import Coverage, component_failure, fail, ok
from ..errors import ToolError, envelope_kind_for_error
from ..paths import resolve_file
from ..registry import _tool
from ..runner import run, run_component


def _resolve_executable(raw: str) -> str | None:
    candidate = raw.strip()
    if not candidate:
        return None
    expanded = Path(candidate).expanduser()
    if expanded.is_absolute() or "/" in candidate or "\\" in candidate:
        if safe_is_file(expanded):
            return str(expanded)
        found = shutil.which(str(expanded))
        return found if found and safe_is_file(Path(found)) else None
    found = shutil.which(candidate)
    return found if found and safe_is_file(Path(found)) else None


def _find_tool(env_name: str, names: list[str]) -> str | None:
    explicit = os.environ.get(env_name, "").strip()
    if explicit:
        return _resolve_executable(explicit)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _tshark() -> str | None:
    return _find_tool("TSHARK_COMMAND", ["tshark", "tshark.exe"])


def _capinfos() -> str | None:
    return _find_tool("CAPINFOS_COMMAND", ["capinfos", "capinfos.exe"])


@_tool()
def pcap_summary(path: str, display_filter: str = "", max_packets: int = 0) -> dict[str, Any]:
    """调用 tshark 与 capinfos 汇总 PCAP/PCAPNG 流量包的协议层次、过滤统计与元数据。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("pcap_summary", kind=envelope_kind_for_error(exc), message=str(exc))
    tshark = _tshark()
    if not tshark:
        return fail(
            "pcap_summary",
            kind="missing_engine",
            message="tshark was not found.",
            remedy="Install Wireshark 4.x, or set TSHARK_COMMAND to an absolute tshark path.",
            retryable=False,
        )
    capinfos = _capinfos()
    if not capinfos and os.environ.get("CAPINFOS_COMMAND", "").strip():
        return fail(
            "pcap_summary",
            kind="missing_engine",
            message=f"capinfos configured via CAPINFOS_COMMAND was not found: {os.environ['CAPINFOS_COMMAND'].strip()}",
            remedy="Set CAPINFOS_COMMAND to an existing capinfos executable, or unset it to use PATH.",
            retryable=False,
            target={"path": str(target), "format": "pcap"},
        )

    stats = "io,phs" if not display_filter else f"io,phs,{display_filter}"
    command = [tshark, "-r", str(target), "-q", "-z", stats]
    if max_packets > 0:
        command += ["-c", str(max_packets)]

    try:
        code, out, err = run(command, timeout=180)
    except subprocess.TimeoutExpired as exc:
        return fail(
            "pcap_summary",
            kind="timeout",
            message=f"tshark exceeded its 180 second deadline: {exc}",
            remedy="Use a smaller capture or retry with a focused display filter.",
            retryable=True,
            target={"path": str(target), "format": "pcap"},
        )
    except (OSError, RuntimeError, ValueError, ToolError) as exc:
        return fail(
            "pcap_summary",
            kind="internal",
            message=f"tshark failed to start: {exc}",
            remedy="Check the tshark path and permissions.",
            retryable=True,
        )
    if code != 0:
        return fail(
            "pcap_summary",
            kind="unsupported",
            message=f"tshark exited {code}: {(err or out).strip()[:500]}",
            remedy="Verify the capture is valid and tshark supports it.",
        )

    findings: dict[str, Any] = {
        "path": str(target),
        "display_filter": display_filter,
        "protocol_hierarchy": out,
    }
    if capinfos:
        retryable = False
        try:
            info_code, info_out, info_err = run([capinfos, "-c", "-M", str(target)], timeout=120)
            if info_code == 0:
                findings["capture"] = info_out
            else:
                detail = (info_err or info_out).strip()[:300]
                findings["capture_error"] = f"capinfos exited {info_code}: {detail}".rstrip(": ")
        except subprocess.TimeoutExpired as exc:
            findings["capture_error"] = f"capinfos timed out: {exc}"
            retryable = True
        except (OSError, RuntimeError, ValueError, ToolError) as exc:
            findings["capture_error"] = f"capinfos failed: {exc}"
            retryable = True
        if "capture_error" in findings:
            return fail(
                "pcap_summary",
                kind="partial",
                message=findings["capture_error"],
                findings=findings,
                target={"path": str(target), "format": "pcap"},
                coverage=Coverage(scope="protocol hierarchy", complete=False, reason="capture metadata failed"),
                retryable=retryable,
            )
    else:
        findings["capture_error"] = "capinfos not found; packet count omitted"

    complete = not display_filter and max_packets <= 0 and "capture" in findings
    reasons: list[str] = []
    if display_filter:
        reasons.append("display filter applied")
    if max_packets > 0:
        reasons.append(f"limited to {max_packets} packets")
    if "capture" not in findings:
        reasons.append("capinfos metadata unavailable")
    return ok(
        "pcap_summary",
        target={"path": str(target), "format": "pcap"},
        findings=findings,
        coverage=Coverage(scope="capture", complete=complete, reason="; ".join(reasons)),
    )


@_tool()
def pcap_extract_http(
    path: str,
    kind: str = "request",
    max_rows: int = 500,
) -> dict[str, Any]:
    """调用 tshark 从 PCAP 流量包中提取结构化 HTTP 请求/响应行（request/response/both）。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("pcap_extract_http", kind=envelope_kind_for_error(exc), message=str(exc))
    tshark = _tshark()
    if not tshark:
        return fail(
            "pcap_extract_http",
            kind="missing_engine",
            message="tshark was not found.",
            remedy="Install Wireshark 4.x, or set TSHARK_COMMAND to an absolute tshark path.",
            retryable=False,
        )

    normalized = (kind or "request").strip().lower()
    if normalized not in {"request", "response", "both"}:
        return fail(
            "pcap_extract_http",
            kind="invalid_argument",
            message="kind must be request, response, or both",
        )

    findings: dict[str, Any] = {"path": str(target), "kind": normalized}
    filters: dict[str, tuple[str, list[str]]] = {
        "request": (
            "http.request",
            [
                "frame.number",
                "ip.src",
                "ip.dst",
                "tcp.stream",
                "http.host",
                "http.request.method",
                "http.request.uri",
                "http.user_agent",
            ],
        ),
        "response": (
            "http.response",
            [
                "frame.number",
                "ip.src",
                "ip.dst",
                "tcp.stream",
                "http.response.code",
                "http.content_type",
                "http.content_length",
            ],
        ),
    }
    selected = list(filters) if normalized == "both" else [normalized]
    limit = max(1, max_rows)
    truncated = False
    for item in selected:
        display_filter, fields = filters[item]
        command = [tshark, "-r", str(target), "-Y", display_filter, "-T", "fields"]
        for field in fields:
            command += ["-e", field]
        command += ["-E", "separator=/t", "-E", "occurrence=f"]
        out, failure = run_component(command, timeout=180)
        if failure:
            findings[item] = failure
            continue
        rows: list[dict[str, str]] = []
        for line in out.splitlines():
            if line.startswith("[truncated by runner:"):
                truncated = True
                break
            if len(rows) == limit:
                truncated = True
                break
            values = line.split("\t")
            values += [""] * (len(fields) - len(values))
            rows.append(dict(zip(fields, values, strict=False)))
        findings[item] = {"count": len(rows), "rows": rows}

    descriptor = {"path": str(target), "format": "pcap"}
    failure = component_failure("pcap_extract_http", descriptor, findings, selected)
    if failure:
        return failure
    return ok(
        "pcap_extract_http",
        target=descriptor,
        findings=findings,
        coverage=Coverage(
            scope="http rows",
            complete=not truncated,
            reason=f"capped at {limit} rows per kind" if truncated else "",
        ),
    )
