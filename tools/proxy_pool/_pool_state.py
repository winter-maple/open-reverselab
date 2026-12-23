"""Pool state persistence and eviction helpers for ReverseLab Proxy Pool."""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from _pool_models import Proxy


def load_pool(pool_path: Path) -> dict[str, Any]:
    if pool_path.exists():
        return json.loads(pool_path.read_text(encoding="utf-8"))
    return {"schema": "reverselab.proxy_pool_state.v1", "proxies": [], "cursor": 0, "updated": 0.0}


def save_pool(pool_path: Path, pool: dict[str, Any]) -> None:
    pool["updated"] = time.time()
    pool_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = pool_path.with_name(f"{pool_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(pool, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(pool_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _normalize_pool_entry_url(entry: dict[str, Any]) -> str:
    """Return canonical Proxy.url for a raw pool_state.json entry dict."""
    try:
        return Proxy.from_dict(entry).url
    except (TypeError, ValueError):
        return str(entry.get("url") or "").strip()


def _proxies_from_pool(pool: dict[str, Any]) -> list[Proxy]:
    """Deserialize stored proxy dicts, evicting dead entries (3+ consecutive failures)."""
    proxies = [Proxy.from_dict(d) for d in pool.get("proxies", [])]
    cleaned: list[Proxy] = []
    for p in proxies:
        if p.failures >= 3 and not p.alive:
            continue  # evict persistently dead proxy
        cleaned.append(p)
    pool["proxies"] = [asdict(p) for p in cleaned]
    return cleaned


def _default_pool_strategy(root: Path) -> str:
    example = root / "tools/proxy_pool/proxy_sources.example.json"
    if example.exists():
        try:
            data = json.loads(example.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return str((data.get("pool") or {}).get("strategy", "round_robin"))
        except (OSError, ValueError):
            pass
    return "round_robin"
