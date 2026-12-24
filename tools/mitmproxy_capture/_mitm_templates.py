"""Auto-generated mitmproxy addon templates for ReverseLab MITM Proxy Capture."""

from __future__ import annotations

ADDON_TEMPLATE = r'''
"""Auto-generated capture addon — do not hand-edit."""
from mitmproxy import http, ctx
import atexit, json, time, os

SAVE_PATH = {save_path!r}
FILTER_HOST = {filter_host!r}
COLLECT_BODY = {collect_body!r}
MAX_BODY = {max_body}
FLUSH_INTERVAL = 2.0
FLUSH_EVERY = 25

flows: list[dict] = []
_dirty = False
_since_flush = 0
_last_flush = time.monotonic()

def _trim(body: bytes) -> str:
    try:
        s = body.decode("utf-8", errors="replace")
    except Exception:
        s = repr(body)
    max_n = max(0, int(MAX_BODY))
    return s[:max_n] if len(s) > max_n else s

def _header_pairs(headers) -> list[list[str]]:
    try:
        return [[str(k), str(v)] for k, v in headers.items(multi=True)]
    except TypeError:
        return [[str(k), str(v)] for k, v in headers.items()]

def _flush() -> None:
    global _dirty, _since_flush, _last_flush
    os.makedirs(os.path.dirname(SAVE_PATH) or ".", exist_ok=True)
    tmp_path = f"{{SAVE_PATH}}.{{os.getpid()}}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(flows, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, SAVE_PATH)
    except BaseException:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    _dirty = False
    _since_flush = 0
    _last_flush = time.monotonic()

def _should_flush(now: float | None = None) -> bool:
    if not _dirty:
        return False
    if _since_flush >= FLUSH_EVERY:
        return True
    current = time.monotonic() if now is None else now
    return (current - _last_flush) >= FLUSH_INTERVAL

def _flush_if_dirty() -> None:
    if _dirty:
        try:
            _flush()
        except OSError:
            pass

atexit.register(_flush_if_dirty)

def response(flow: http.HTTPFlow) -> None:
    global _dirty, _since_flush
    if FILTER_HOST and FILTER_HOST not in flow.request.pretty_host:
        return
    entry = dict(
        id=flow.id,
        timestamp=flow.request.timestamp_start,
        method=flow.request.method,
        url=flow.request.pretty_url,
        host=flow.request.pretty_host,
        port=flow.request.port,
        path=flow.request.path,
        request_headers=dict(flow.request.headers),
        request_headers_all=_header_pairs(flow.request.headers),
        response_headers=dict(flow.response.headers) if flow.response else None,
        response_headers_all=_header_pairs(flow.response.headers) if flow.response else None,
        status_code=flow.response.status_code if flow.response else None,
        request_body=_trim(flow.request.content or b"") if COLLECT_BODY else "",
        response_body=_trim(flow.response.content or b"") if (COLLECT_BODY and flow.response) else "",
        duration_ms=(flow.response.timestamp_end - flow.request.timestamp_start) * 1000 if flow.response and flow.response.timestamp_end else None,
    )
    flows.append(entry)
    _dirty = True
    _since_flush += 1
    if _should_flush():
        try:
            _flush()
        except OSError as exc:
            ctx.log.warn(f"[capture] incremental flush failed: {{exc}}")

def done() -> None:
    if _dirty or not os.path.exists(SAVE_PATH):
        _flush()
    ctx.log.info(f"[capture] saved {{len(flows)}} flow(s) -> {{SAVE_PATH}}")
'''

REPLAY_ADDON = r'''
"""Auto-generated replay addon — do not hand-edit."""
from mitmproxy import http, ctx
import json
import urllib.parse

FLOWS = json.loads({flows_json!r})
TARGET = {target!r}
idx = [-1]

def _resolve_target(target_override: str, src: dict) -> tuple[str, str, int]:
    if target_override:
        parsed = urllib.parse.urlsplit(target_override if "://" in target_override else f"https://{{target_override}}")
        scheme = parsed.scheme or "https"
        host = parsed.hostname or target_override
        port = parsed.port or (443 if scheme == "https" else 80)
        return scheme, host, port
    orig_url = src.get("url", "")
    parsed = urllib.parse.urlsplit(orig_url) if "://" in orig_url else None
    scheme = (parsed.scheme if parsed and parsed.scheme else ("https" if src.get("port") == 443 else "http"))
    host = src.get("host") or (parsed.hostname if parsed else "")
    port = int(src.get("port") or (parsed.port if parsed and parsed.port else (443 if scheme == "https" else 80)))
    return scheme, host, port

def _iter_request_headers(src: dict) -> list[tuple[str, str]]:
    raw_all = src.get("request_headers_all")
    if isinstance(raw_all, list) and raw_all:
        pairs: list[tuple[str, str]] = []
        for item in raw_all:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                pairs.append((str(item[0]), str(item[1])))
        if pairs:
            return pairs
    return [(str(k), str(v)) for k, v in (src.get("request_headers") or {{}}).items()]

def request(flow: http.HTTPFlow) -> None:
    idx[0] += 1
    if idx[0] >= len(FLOWS):
        ctx.log.info("[replay] all flows done, stopping")
        ctx.master.shutdown()
        return

    src = FLOWS[idx[0]]
    scheme, host, port = _resolve_target(TARGET, src)
    flow.request.headers.clear()
    flow.request.method = src.get("method", "GET")
    flow.request.scheme = scheme
    flow.request.host = host
    flow.request.port = port
    flow.request.path = src.get("path", "/")
    if host:
        host_part = f"[{{host}}]" if ":" in host and not host.startswith("[") else host
        default_port = 443 if scheme == "https" else 80
        flow.request.headers["Host"] = host_part if port == default_port else f"{{host_part}}:{{port}}"
    for k, v in _iter_request_headers(src):
        if k.lower() not in ("host", "content-length", "transfer-encoding"):
            if hasattr(flow.request.headers, "add"):
                flow.request.headers.add(k, v)
            else:
                flow.request.headers[k] = v
    if src.get("request_body"):
        flow.request.content = src["request_body"].encode("utf-8", errors="replace")
    else:
        flow.request.content = b""
    ctx.log.info(f"[replay] {{idx[0]+1}}/{{len(FLOWS)}}: {{flow.request.method}} {{flow.request.pretty_url}}")

def response(flow: http.HTTPFlow) -> None:
    ctx.log.info(f"[replay] <- {{flow.response.status_code if flow.response else 'ERR'}} {{flow.request.pretty_url}}")
'''

MODIFY_BASE_ADDON = r'''
"""基础改包 addon — 用户可通过 --rule 覆盖或扩展。"""

def request(flow):
    """在请求发出前调用。修改 flow.request 实现改包。"""
    # 示例: 修改 User-Agent
    # flow.request.headers["User-Agent"] = "CustomAgent/1.0"
    pass

def response(flow):
    """在收到响应后、返回客户端前调用。修改 flow.response 实现改包。"""
    # 示例: 替换响应体中的敏感词
    # if flow.response and flow.response.content:
    #     flow.response.content = flow.response.content.replace(b"original", b"modified")
    pass
'''
