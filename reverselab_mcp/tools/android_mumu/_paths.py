"""导出产物路径派生（app 维度目录、净化闸门）与长输出裁剪。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import uuid

from ...config import ANDROID_EXPORTS_DIR
from ...errors import ToolError
from ...paths import anchor_path, ensure_child_path, ensure_under, is_root_itself
from ...utils import slug


_OUTPUT_CLIP_CHARS = 4000


def _clip_output(text: str, limit: int = _OUTPUT_CLIP_CHARS) -> str:
    """长任务的返回体必须截断。

    客户端（omp/Claude Code）默认 30s 超时，超时后就不再读取 stdio；此时若服务端
    还在写一份几百 KB 的 stdout/stderr，响应会撑爆管道，服务端阻塞在 write 上，
    之后**所有** MCP 调用一起超时，只能杀进程恢复。
    """
    if not isinstance(text, str) or len(text) <= limit:
        return text
    return f"{text[:limit]}\n...[truncated {len(text) - limit} chars]"


def _unique_stamp() -> str:
    return f"{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}-{uuid.uuid4().hex[:6]}"


def _android_output_path(output_path: str, prefix: str, suffix: str) -> Path:
    if output_path.strip():
        destination = ensure_under(anchor_path(output_path), [ANDROID_EXPORTS_DIR], "android output path")
        if is_root_itself(destination, [ANDROID_EXPORTS_DIR]):
            raise ToolError(f"refusing to write android output to exports root itself: {destination}")
        if destination.exists() and destination.is_dir():
            raise ToolError(f"refusing to overwrite directory with android output file: {destination}")
    else:
        destination = ANDROID_EXPORTS_DIR / f"{prefix}-{_unique_stamp()}{suffix}"
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def _find_existing_app_output_dir(package_name: str) -> Path | None:
    normalized = package_name.strip()
    if not normalized or not ANDROID_EXPORTS_DIR.exists():
        return None
    slugged = slug(normalized)
    exact = ANDROID_EXPORTS_DIR / slugged
    if exact.is_dir():
        return exact
    for child in ANDROID_EXPORTS_DIR.iterdir():
        if not child.is_dir() or child.name == "packages":
            continue
        if (child / "packages" / slugged).exists():
            return child
    return None


def _app_output_dir(package_name: str) -> Path:
    normalized = package_name.strip()
    if not normalized:
        return ANDROID_EXPORTS_DIR
    destination = _find_existing_app_output_dir(normalized)
    if destination is None:
        # package_name comes straight from the caller; `..\..\evil` used to land
        # outside exports/android. Slug + containment check both, since a name
        # that slugs to "" would otherwise become the exports root itself.
        destination = ensure_child_path(ANDROID_EXPORTS_DIR, slug(normalized), label="android package output dir")
    destination.mkdir(parents=True, exist_ok=True)
    return destination


def _app_output_path(package_name: str, category: str, prefix: str, suffix: str, output_path: str = "") -> Path:
    if output_path.strip():
        destination = ensure_under(anchor_path(output_path), [ANDROID_EXPORTS_DIR], "android app output path")
        if is_root_itself(destination, [ANDROID_EXPORTS_DIR]):
            raise ToolError(f"refusing to write android app output to exports root itself: {destination}")
        if destination.exists() and destination.is_dir():
            raise ToolError(f"refusing to overwrite directory with android app output file: {destination}")
    else:
        destination = _app_output_dir(package_name) / category / f"{prefix}-{_unique_stamp()}{suffix}"
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def _package_output_dir(package_name: str) -> Path:
    # Re-uses the raw name for the leaf, so it needs the same containment guard
    # as _app_output_dir — slugging twice is harmless, escaping is not.
    base = _app_output_dir(package_name)
    destination = ensure_child_path(base, "packages", slug(package_name), label="android package dir")
    destination.mkdir(parents=True, exist_ok=True)
    return destination
