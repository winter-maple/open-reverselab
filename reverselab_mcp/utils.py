from __future__ import annotations

import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from . import config as _cfg

_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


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
    return "".join(ch if ch == "\t" or ch == "\n" or ord(ch) >= 32 else f"\\x{ord(ch):02x}" for ch in text)


def slug(text: str) -> str:
    cleaned = []
    for ch in text:
        if ch.isalnum() or ch in ("-", "_", "."):
            cleaned.append(ch)
        else:
            cleaned.append("_")
    value = "".join(cleaned).strip("._")[:80] or "sample"
    stem = value.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_DEVICE_NAMES:
        value = f"safe_{value}"[:80]
    return value


def read_text(path: Path, max_chars: int = 12000) -> str:
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace")
    if max_chars <= 0:
        return "... truncated ...\n" if text else ""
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


# 溢出落盘的保留上限。超出后按 mtime 淘汰最旧的（见 _spill_oversized）。
SPILL_KEEP = 50
# 测试隔离钩子：conftest.py 将未覆盖 config.REVERSE_ROOT 的测试溢出重定向到 tmp_path，
# 避免单测往真实 exports/misc/spill/ 写垃圾文件。
# 必须在模块导入期绑定默认 REVERSE_ROOT，避免首个触发 _spill_oversized 的单测在
# monkeypatch config.REVERSE_ROOT 后把临时路径固化成 _DEFAULT_REVERSE_ROOT。
_SPILL_ROOT_FALLBACK: Path | None = None
_DEFAULT_REVERSE_ROOT: Path = _cfg.REVERSE_ROOT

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

    三条路径都会在截断发生时把**完整响应**落到 exports/misc/spill/，并在结果里带
    `complete_response_path` —— 截断只影响 agent 上下文，不影响磁盘上的数据。
    agent 需要被截掉的细节时直接 workspace_read_text 读那个文件，或按 offset 分段读。
    """
    safe_limit = max(0, limit)
    size = _encoded_size(value)
    if size < 0 or size <= safe_limit:
        return value

    # 完整内容先落盘。截断是有损的，但损失只应发生在传输层，不该发生在磁盘上。
    spill_path = _spill_oversized(value)

    strings = _count_strings(value)
    per_string = max(256, (safe_limit // max(1, strings)) // 2)
    clipped = _clip_strings(value, per_string)
    clipped_size = _encoded_size(clipped)
    if 0 <= clipped_size <= safe_limit:
        if spill_path:
            if isinstance(clipped, dict):
                clipped["complete_response_path"] = spill_path
                clipped["truncation_note"] = (
                    f"字符串已截断到 {per_string} 字符/串；完整响应在 complete_response_path"
                )
            else:
                clipped = {
                    "items": clipped,
                    "complete_response_path": spill_path,
                    "truncation_note": (
                        "列表已截断；完整响应在 complete_response_path"
                    ),
                }
        return clipped

    envelope = {
        "truncated": True,
        "original_chars": size,
        "reason": f"response exceeded {safe_limit} chars; collapsed to keep the MCP stdio pipe responsive",
        "preview": json.dumps(clipped, ensure_ascii=False, default=str)[: safe_limit // 2],
    }
    if spill_path:
        envelope["complete_response_path"] = spill_path
        envelope["truncation_note"] = (
            "结构无法逐串压缩，已整体折叠；完整响应在 complete_response_path"
        )
    return envelope


def _spill_oversized(value: Any) -> str:
    """把完整响应写进 exports/misc/spill/，返回相对仓库根的路径。

    落盘失败不影响工具本身 —— 截断结果照常返回，只是没有完整副本。
    用 slug 前缀 + 时间戳命名，同一秒内的多次溢出用序号区分。
    """
    try:
        base_root = (
            _SPILL_ROOT_FALLBACK
            if _SPILL_ROOT_FALLBACK is not None and _cfg.REVERSE_ROOT == _DEFAULT_REVERSE_ROOT
            else _cfg.REVERSE_ROOT
        )
        spill_dir = base_root / "exports" / "misc" / "spill"
        spill_dir.mkdir(parents=True, exist_ok=True)
        # 容量上限：最多保留 SPILL_KEEP 个，按 mtime 淘汰最旧的。
        # 淘汰是**有损**的 —— 如果 agent 正拿着某个 complete_response_path 准备
        # 分段读，而中间又溢出了 50 次，那个文件会被删掉，再读就报 not found。
        # 这是刻意的取舍：无上限增长会吃满磁盘，而 spill 是恢复手段不是存档；
        # 需要长期保留的产物应显式复制到 notes/ 或 reports/。
        def _mtime(path: Path) -> float:
            # glob 与 stat 之间文件可能被并发清理（另一个 server 实例、
            # 或用户手动删）。stat 失败不能让整次落盘放弃 —— 返回 0 让它
            # 排在队首优先淘汰。
            try:
                return path.stat().st_mtime
            except OSError:
                return 0.0

        existing = sorted(spill_dir.glob("response-*.json"), key=_mtime)
        if len(existing) >= SPILL_KEEP:
            for old in existing[: len(existing) - (SPILL_KEEP - 1)]:
                try:
                    old.unlink()
                except OSError:
                    pass  # 删不掉就算了，不能因为清理失败阻断工具返回
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        payload = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        pid = os.getpid()
        for _ in range(16):
            token = uuid.uuid4().hex[:8]
            path = spill_dir / f"response-{stamp}-{pid}-{token}.json"
            try:
                with path.open("x", encoding="utf-8") as handle:
                    handle.write(payload)
            except FileExistsError:
                continue
            return str(path.relative_to(base_root)).replace("\\", "/")
        return ""
    except Exception:
        return ""
