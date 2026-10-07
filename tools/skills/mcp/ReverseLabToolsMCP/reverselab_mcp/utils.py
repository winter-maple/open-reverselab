from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def json_or_text(text: str) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def limited_list(value: Any, key: str, limit: int) -> Any:
    if isinstance(value, dict) and isinstance(value.get(key), list):
        copied = dict(value)
        copied[key] = copied[key][: max(0, limit)]
        copied[f"{key}_total"] = len(value[key])
        return copied
    if isinstance(value, list):
        return {key: value[: max(0, limit)], f"{key}_total": len(value)}
    return value


def sanitize_line(text: str) -> str:
    return "".join(ch if ch == "\t" or ch == "\n" or ord(ch) >= 32 else "\\x%02x" % ord(ch) for ch in text)


def slug(text: str) -> str:
    cleaned = []
    for ch in text:
        if ch.isalnum() or ch in ("-", "_", "."):
            cleaned.append(ch)
        else:
            cleaned.append("_")
    value = "".join(cleaned).strip("._")
    return value[:80] or "sample"


def read_text(path: Path, max_chars: int = 12000) -> str:
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace")
    if len(text) <= max_chars:
        return text
    return "... truncated ...\n" + text[-max_chars:]


def contains(value: Any, query: str) -> bool:
    if not query:
        return True
    return query.lower() in str(value or "").lower()


def match_any(item: dict[str, Any], query: str, fields: list[str]) -> bool:
    if not query:
        return True
    return any(contains(item.get(field), query) for field in fields)


# MCP 客户端（omp / Claude Code）默认 30s 超时，超时后就不再读 stdio；服务端此时
# 若还在写一份几百 KB 的响应，会阻塞在管道 write 上，之后**所有** MCP 调用一起超时，
# 只能杀进程恢复。所有工具响应都从 _safe_call 一个口出去，所以上限放在这里。
MAX_RESPONSE_CHARS = 60000


def _clip_strings(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        if len(value) <= limit:
            return value
        return f"{value[:limit]}...[truncated {len(value) - limit} chars]"
    if isinstance(value, dict):
        return {key: _clip_strings(item, limit) for key, item in value.items()}
    if isinstance(value, list):
        return [_clip_strings(item, limit) for item in value]
    return value


def _encoded_size(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        return -1


def _count_strings(value: Any) -> int:
    if isinstance(value, str):
        return 1
    if isinstance(value, dict):
        return sum(_count_strings(item) for item in value.values())
    if isinstance(value, list):
        return sum(_count_strings(item) for item in value)
    return 0


def clip_response(value: Any, limit: int = MAX_RESPONSE_CHARS) -> Any:
    """把过大的工具响应压到 stdio 管道能承受的尺寸。

    小响应原样返回（绝大多数调用）。超限时按「字符串数量」分摊预算逐串截断并保留
    结构（每个字符串拿一半预算，另一半留给 JSON 结构开销）；若仍超限（例如几万个
    短字符串的列表），退化成信封并明确告知调用方内容被截断。
    """
    size = _encoded_size(value)
    if size < 0 or size <= limit:
        return value
    strings = _count_strings(value)
    per_string = max(256, (limit // max(1, strings)) // 2)
    clipped = _clip_strings(value, per_string)
    clipped_size = _encoded_size(clipped)
    if 0 <= clipped_size <= limit:
        return clipped
    return {
        "truncated": True,
        "original_chars": size,
        "reason": f"response exceeded {limit} chars; collapsed to keep the MCP stdio pipe responsive",
        "preview": json.dumps(clipped, ensure_ascii=False, default=str)[: limit // 2],
    }
