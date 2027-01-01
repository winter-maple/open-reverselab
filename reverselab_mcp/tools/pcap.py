"""Native packet-capture (PCAP/PCAPNG) inspection tools via tshark/capinfos.

Automatically falls back to zero-dependency `reverselab_core.adapters.pcap` when
Wireshark CLI tools are absent on PATH (while still failing closed with
`missing_engine` for invalid explicit `TSHARK_COMMAND` / `CAPINFOS_COMMAND` overrides).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any

from reverselab_core.adapters.pcap import inspect_pcap

from ..contracts.envelope import Coverage, component_failure, fail, ok
from ..errors import ToolError, envelope_kind_for_error
from ..paths import resolve_executable, resolve_file
from ..registry import _tool
from ..effects import READS_WITH_IDEMPOTENT_PROCESS
from ..profiles import CTF_AND_GENERAL
from ..runner import run, run_component


def _find_tool(env_name: str, names: list[str]) -> str | None:
    explicit = os.environ.get(env_name, "").strip()
    if explicit:
        return resolve_executable(explicit)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _tshark() -> str | None:
    return _find_tool("TSHARK_COMMAND", ["tshark", "tshark.exe"])


def _capinfos() -> str | None:
    return _find_tool("CAPINFOS_COMMAND", ["capinfos", "capinfos.exe"])


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=CTF_AND_GENERAL)
def pcap_summary(path: str, display_filter: str = "", max_packets: int = 0) -> dict[str, Any]:
    """调用 tshark 与 capinfos 汇总 PCAP/PCAPNG 流量包的协议层次、过滤统计与元数据；缺 tshark 时自动回落至零依赖流量解析器。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("pcap_summary", kind=envelope_kind_for_error(exc), message=str(exc))
    if isinstance(max_packets, bool) or max_packets < 0:
        return fail("pcap_summary", kind="invalid_argument", message="max_packets must be a non-negative integer")
    if any(ch in display_filter for ch in ("\r", "\n", "\x00")):
        return fail("pcap_summary", kind="invalid_argument", message="display_filter must not contain control characters")
    tshark = _tshark()
    if not tshark and os.environ.get("TSHARK_COMMAND", "").strip():
        return fail(
            "pcap_summary",
            kind="missing_engine",
            message=f"tshark configured via TSHARK_COMMAND was not found: {os.environ['TSHARK_COMMAND'].strip()}",
            remedy="Install Wireshark 4.x, or set TSHARK_COMMAND to an absolute tshark path.",
            retryable=False,
            target={"path": str(target), "format": "pcap"},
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
    if not tshark:
        try:
            parsed = inspect_pcap(target, max_packets=max_packets)
        except (OSError, ValueError) as exc:
            return fail(
                "pcap_summary",
                kind="unsupported",
                message=f"Zero-dependency PCAP fallback failed: {exc}",
                target={"path": str(target), "format": "pcap"},
            )
        if not parsed.get("is_pcap"):
            return fail(
                "pcap_summary",
                kind="unsupported",
                message="Not a valid PCAP or PCAPNG capture.",
                target={"path": str(target), "format": "pcap"},
            )
        reasons = ["tshark/capinfos not found; used zero-dependency PCAP parser"]
        if display_filter:
            reasons.append("display filter not evaluated in fallback mode")
        if max_packets > 0:
            reasons.append(f"limited to {max_packets} packets")
        return ok(
            "pcap_summary",
            target={"path": str(target), "format": "pcap"},
            findings={
                "path": str(target),
                "display_filter": display_filter,
                "protocol_hierarchy": parsed["protocol_hierarchy_text"],
                "fallback_used": True,
                "missing_external_tools": ["tshark", "capinfos"],
                "pcap_inspect": parsed,
            },
            coverage=Coverage(
                scope="capture (zero-dep fallback)",
                complete=False,
                reason="; ".join(reasons),
            ),
            metadata={
                "fallback": "reverselab_core.adapters.pcap",
                "missing_external_tools": ["tshark", "capinfos"],
            },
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
    except ToolError as exc:
        return fail(
            "pcap_summary",
            kind=envelope_kind_for_error(exc),
            message=str(exc),
            retryable=False,
            target={"path": str(target), "format": "pcap"},
        )
    except (OSError, RuntimeError, ValueError) as exc:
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
        except ToolError as exc:
            findings["capture_error"] = f"capinfos rejected: {exc}"
            retryable = False
        except (OSError, RuntimeError, ValueError) as exc:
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
    reasons = []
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


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=CTF_AND_GENERAL)
def pcap_extract_http(
    path: str,
    kind: str = "request",
    max_rows: int = 500,
) -> dict[str, Any]:
    """调用 tshark 从 PCAP 流量包中提取结构化 HTTP 请求/响应行（request/response/both）；缺 tshark 时自动回落至零依赖解析器。"""
    try:
        target = resolve_file(path)
    except (ToolError, OSError) as exc:
        return fail("pcap_extract_http", kind=envelope_kind_for_error(exc), message=str(exc))

    normalized = (kind or "request").strip().lower()
    if normalized not in {"request", "response", "both"}:
        return fail(
            "pcap_extract_http",
            kind="invalid_argument",
            message="kind must be request, response, or both",
        )
    if isinstance(max_rows, bool) or max_rows <= 0:
        return fail("pcap_extract_http", kind="invalid_argument", message="max_rows must be a positive integer")

    tshark = _tshark()
    if not tshark and os.environ.get("TSHARK_COMMAND", "").strip():
        return fail(
            "pcap_extract_http",
            kind="missing_engine",
            message=f"tshark configured via TSHARK_COMMAND was not found: {os.environ['TSHARK_COMMAND'].strip()}",
            remedy="Install Wireshark 4.x, or set TSHARK_COMMAND to an absolute tshark path.",
            retryable=False,
            target={"path": str(target), "format": "pcap"},
        )
    limit = max(1, max_rows)
    if not tshark:
        try:
            parsed = inspect_pcap(target, max_http_rows=limit)
        except (OSError, ValueError) as exc:
            return fail(
                "pcap_extract_http",
                kind="unsupported",
                message=f"Zero-dependency PCAP fallback failed: {exc}",
                target={"path": str(target), "format": "pcap"},
            )
        if not parsed.get("is_pcap"):
            return fail(
                "pcap_extract_http",
                kind="unsupported",
                message="Not a valid PCAP or PCAPNG capture.",
                target={"path": str(target), "format": "pcap"},
            )
        fallback_findings: dict[str, Any] = {
            "path": str(target),
            "kind": normalized,
            "fallback_used": True,
            "missing_external_tools": ["tshark"],
            "dns_queries": parsed["dns_queries"],
            "tls_sni": parsed["tls_sni"],
        }
        if normalized in {"request", "both"}:
            req_rows = parsed["http_requests"][:limit]
            fallback_findings["request"] = {"count": len(req_rows), "rows": req_rows}
        if normalized in {"response", "both"}:
            resp_rows = parsed["http_responses"][:limit]
            fallback_findings["response"] = {"count": len(resp_rows), "rows": resp_rows}
        return ok(
            "pcap_extract_http",
            target={"path": str(target), "format": "pcap"},
            findings=fallback_findings,
            coverage=Coverage(
                scope="http rows (zero-dep fallback)",
                complete=False,
                reason="tshark not found; parsed single-segment cleartext HTTP via reverselab_core.adapters.pcap",
            ),
            metadata={
                "fallback": "reverselab_core.adapters.pcap",
                "missing_external_tools": ["tshark"],
            },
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
