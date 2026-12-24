# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp>=1.2.0,<2",
#     "httpx>=0.27.0,<1",
# ]
# ///
"""exa-pool：Exa 多账号 key 轮换 MCP 代理。

对外暴露与 Exa 托管 MCP 同名同参的 web_search_exa / web_fetch_exa，
内部按「最久未用」轮询多个 x-api-key；命中 401/402/403/429 时把该 key
打入冷却并自动换下一个。

密钥与状态都放在 EXA_POOL_HOME（默认 ~/.config/exa-pool），不进仓库：
  keys.json    {"keys": ["<exa-api-key>", ...]}
  state.json   每 key 的 last_used / cooldown_until / 累计用量
  usage.jsonl  每次调用的流水（含 costDollars）

用法：
  uv run --project tools/skills/mcp/ExaPoolMCP python tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py
  ... --self-test   不打 MCP 协议，直接测一次 search + fetch
  ... --status      打印各 key 状态
  ... --check       只校验 keys.json 是否可读
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import sys
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from collections.abc import Iterator

import httpx
from mcp.server.fastmcp import FastMCP

EXA_API = "https://api.exa.ai"

# Exa /search 的档位；单价见 https://exa.ai/pricing
#   lite / instant          $4 /1k
#   auto / fast             $7 /1k（默认）
#   deep / deep-lite        $12/1k
#   deep-reasoning          $15/1k
SEARCH_TYPES = {
    "lite",
    "instant",
    "auto",
    "fast",
    "deep",
    "deep-lite",
    "deep-reasoning",
}

# httpx 默认的 INFO 日志会往 stderr 打每次请求，控制台里太吵
logging.getLogger("httpx").setLevel(logging.WARNING)

MAX_FETCH_URLS = 20
MAX_FETCH_CHARACTERS = 50000


def _env_float(name: str, default: float, *, allow_zero: bool = True) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if not math.isfinite(value) or (value < 0 if allow_zero else value <= 0):
        return default
    return value


DEFAULT_HOME = Path(
    (os.environ.get("EXA_POOL_HOME") or "").strip()
    or (Path.home() / ".config" / "exa-pool")
)
COOLDOWN_429 = _env_float("EXA_POOL_COOLDOWN_429", 60.0)
COOLDOWN_QUOTA = _env_float("EXA_POOL_COOLDOWN_QUOTA", 300.0)
COOLDOWN_NETWORK = _env_float("EXA_POOL_COOLDOWN_NETWORK", 15.0)
INVALID_401 = _env_float("EXA_POOL_INVALID_401", 3600.0)
HTTP_TIMEOUT = _env_float("EXA_POOL_TIMEOUT", 60.0, allow_zero=False)
LOCK_TIMEOUT = _env_float("EXA_POOL_LOCK_TIMEOUT", 10.0, allow_zero=False)


def _parse_cost_total(cost_obj: Any) -> float:
    if not isinstance(cost_obj, dict):
        return 0.0
    raw = cost_obj.get("total")
    if raw is None or isinstance(raw, bool):
        return 0.0
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 0.0
    return value if math.isfinite(value) else 0.0


class ExaError(RuntimeError):
    """配置或上游错误，直接以文本形式返回给调用方。"""


def _key_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _mask(key: str) -> str:
    return f"{key[:6]}...{key[-4:]}" if len(key) > 12 else "..."


def _slot() -> dict[str, Any]:
    return {
        "last_used": 0.0,
        "cooldown_until": 0.0,
        "invalid_until": 0.0,
        "requests": 0,
        "errors": 0,
        "cost_usd": 0.0,
        "last_error": "",
    }


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """跨进程文件锁：多个 agent 各自拉起一个 server 进程时共享同一份状态。"""
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"\0")
            fh.flush()
        deadline = time.time() + LOCK_TIMEOUT
        while True:
            try:
                fh.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if time.time() > deadline:
                    raise ExaError(f"等待状态文件锁超时：{lock_path}") from exc
                time.sleep(0.05)
        try:
            yield
        finally:
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


class KeyPool:
    def __init__(self, home: Path | None = None) -> None:
        self.home = Path(home or DEFAULT_HOME)
        self.keys_path = self.home / "keys.json"
        self.state_path = self.home / "state.json"
        self.usage_path = self.home / "usage.jsonl"
        # roundrobin：最久未用优先；priority：按 keys.json 里的顺序，用完一个再用下一个
        self.strategy = "roundrobin"
        self._lock = threading.RLock()
        self.home.mkdir(parents=True, exist_ok=True)

    def _load_config(self) -> tuple[list[str], str]:
        if not self.keys_path.exists():
            raise ExaError(
                f"缺少密钥文件 {self.keys_path}；"
                '格式：{"keys": ["<exa-api-key>", "..."]}'
            )
        try:
            raw = json.loads(self.keys_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ExaError(f"{self.keys_path} 不是合法 JSON：{exc}") from exc
        entries = raw.get("keys") if isinstance(raw, dict) else raw
        strategy = raw.get("strategy") if isinstance(raw, dict) else None
        strategy = str(strategy or "roundrobin").strip().lower()
        if strategy not in ("roundrobin", "priority"):
            raise ExaError(
                f'{self.keys_path} 的 strategy 只能是 "roundrobin" 或 "priority"'
            )
        if not isinstance(entries, list) or not entries:
            raise ExaError(f"{self.keys_path} 里没有可用的 key 列表")
        keys = list(dict.fromkeys(k.strip() for k in entries if isinstance(k, str) and k.strip()))
        if not keys:
            raise ExaError(f"{self.keys_path} 里的 key 全是空值")
        return keys, strategy

    def load(self) -> list[str]:
        with self._lock:
            keys, strategy = self._load_config()
            self.strategy = strategy
            return keys

    def _read_state(self) -> dict[str, Any]:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("state is not an object")
            data.setdefault("keys", {})
            return data
        except (OSError, ValueError):
            return {"keys": {}}

    def _write_state(self, state: dict[str, Any]) -> None:
        tmp = self.state_path.with_name(
            f"state.json.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        )
        try:
            tmp.write_text(
                json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            tmp.replace(self.state_path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def choose(self) -> tuple[str, str]:
        """返回 (key_id, key)。

        roundrobin（默认）挑最久未用的一个；priority 按 keys.json 里的顺序，
        第一个可用的用完之前不动后面的 key。
        """
        with self._lock:
            keys, strategy = self._load_config()
            self.strategy = strategy
            with _locked(self.state_path):
                now = time.time()
                state = self._read_state()
                slots = state["keys"]
                for key in keys:
                    slots.setdefault(_key_id(key), _slot())
                usable: list[tuple[int, float, str, str]] = []
                waits: list[float] = []
                for order, key in enumerate(keys):
                    kid = _key_id(key)
                    slot = slots[kid]
                    until = max(
                        float(slot.get("cooldown_until") or 0.0),
                        float(slot.get("invalid_until") or 0.0),
                    )
                    waits.append(until)
                    if until <= now:
                        usable.append(
                            (order, float(slot.get("last_used") or 0.0), kid, key)
                        )
                if not usable:
                    soonest = min(waits) if waits else now
                    msg = (
                        f"{len(keys)} 个 key 全部在冷却，最早约 "
                        f"{max(0, round(soonest - now))}s 后恢复"
                    )
                    last_err = str(state.get("last_error") or "").strip()
                    if not last_err:
                        recent = max(
                            (slots[_key_id(k)] for k in keys),
                            key=lambda s: float(s.get("last_used") or 0.0),
                            default={},
                        )
                        last_err = str(recent.get("last_error") or "").strip()
                    if last_err:
                        msg = f"{msg}（last_error: {last_err}）"
                    raise ExaError(msg)
                if strategy == "priority":
                    usable.sort(key=lambda item: item[0])
                else:
                    usable.sort(key=lambda item: (item[1], item[0]))
                _, _, kid, key = usable[0]
                slots[kid]["last_used"] = now
                self._write_state(state)
            return kid, key

    def report(
        self,
        key_id: str,
        *,
        ok: bool,
        status: int = 0,
        cost: float = 0.0,
        note: str = "",
    ) -> None:
        with self._lock:
            with _locked(self.state_path):
                now = time.time()
                state = self._read_state()
                slot = state["keys"].setdefault(key_id, _slot())
                slot["last_used"] = now
                if ok:
                    slot["requests"] = int(slot.get("requests") or 0) + 1
                    slot["cost_usd"] = round(float(slot.get("cost_usd") or 0.0) + cost, 6)
                    slot["cooldown_until"] = 0.0
                    slot["invalid_until"] = 0.0
                    slot["last_error"] = ""
                    state["last_error"] = ""
                else:
                    slot["errors"] = int(slot.get("errors") or 0) + 1
                    if status == 401:
                        slot["invalid_until"] = now + INVALID_401
                    elif status == 429:
                        slot["cooldown_until"] = now + COOLDOWN_429
                    elif status in (402, 403):
                        slot["cooldown_until"] = now + COOLDOWN_QUOTA
                    else:
                        slot["cooldown_until"] = now + COOLDOWN_NETWORK
                    short_note = note[:200].strip()
                    if status and short_note:
                        err_msg = f"HTTP {status}: {short_note}"
                    elif status:
                        err_msg = f"HTTP {status}"
                    else:
                        err_msg = short_note
                    slot["last_error"] = err_msg
                    state["last_error"] = (
                        f"key {key_id} {err_msg}".strip()
                        if err_msg
                        else f"key {key_id} status={status}"
                    )
                self._write_state(state)
                record = {
                    "ts": round(now, 3),
                    "key": key_id,
                    "ok": ok,
                    "status": status,
                    "cost_usd": round(cost, 6),
                    "note": note[:200],
                }
                with open(self.usage_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def status(self) -> dict[str, Any]:
        with self._lock:
            keys, strategy = self._load_config()
            self.strategy = strategy
            with _locked(self.state_path):
                now = time.time()
                state = self._read_state()
            rows = []
            for key in keys:
                kid = _key_id(key)
                slot = state["keys"].get(kid) or _slot()
                until = max(
                    float(slot.get("cooldown_until") or 0.0),
                    float(slot.get("invalid_until") or 0.0),
                )
                rows.append(
                    {
                        "id": kid,
                        "key": _mask(key),
                        "requests": int(slot.get("requests") or 0),
                        "errors": int(slot.get("errors") or 0),
                        "cost_usd": float(slot.get("cost_usd") or 0.0),
                        "available_in_s": max(0, round(until - now)),
                        "last_used": (
                            time.strftime(
                                "%Y-%m-%d %H:%M:%S",
                                time.localtime(float(slot.get("last_used") or 0.0)),
                            )
                            if float(slot.get("last_used") or 0.0) > 0
                            else ""
                        ),
                    }
                )
            return {"home": str(self.home), "strategy": strategy, "keys": rows}


POOL: KeyPool | None = None
_POOL_LOCK = threading.Lock()


def get_pool() -> KeyPool:
    """线程安全懒初始化默认 KeyPool（import 期不创建目录和对象）。"""
    global POOL
    pool = POOL
    if pool is not None:
        return pool
    with _POOL_LOCK:
        if POOL is None:
            POOL = KeyPool()
        return POOL


def _post(path: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str, float]:
    """带 key 轮换的 POST；返回 (响应 JSON, key_id, costDollars)。"""
    pool = get_pool()
    keys = pool.load()
    attempts = max(1, min(len(keys) * 2, max(len(keys), 6)))
    last_error = ""
    for _ in range(attempts):
        try:
            kid, key = pool.choose()
        except ExaError as exc:
            if last_error and last_error not in str(exc):
                raise ExaError(f"{exc}；last_error: {last_error}") from exc
            raise
        try:
            resp = httpx.post(
                f"{EXA_API}{path}",
                json=payload,
                headers={"x-api-key": key},
                timeout=HTTP_TIMEOUT,
            )
        except httpx.HTTPError as exc:
            pool.report(kid, ok=False, status=0, note=f"network: {exc}")
            last_error = f"key {kid} 网络错误：{exc}"
            print(f"[exa-pool] key {kid} network error: {exc}", file=sys.stderr)
            continue
        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                pool.report(kid, ok=False, status=0, note="response is not JSON")
                last_error = f"key {kid} 返回的不是 JSON"
                continue
            if not isinstance(data, dict):
                pool.report(kid, ok=False, status=0, note="response JSON is not an object")
                last_error = f"key {kid} 返回的 JSON 不是对象"
                continue
            cost = _parse_cost_total(data.get("costDollars"))
            pool.report(kid, ok=True, cost=cost)
            return data, kid, cost
        body = resp.text[:300]
        if resp.status_code in (400, 422):
            # 请求本身有问题，换 key 也没用，不把错误记到某个 key 头上
            raise ExaError(f"Exa 拒绝了请求（HTTP {resp.status_code}）：{body}")
        pool.report(kid, ok=False, status=resp.status_code, note=body)
        last_error = f"key {kid} 返回 HTTP {resp.status_code}：{body}"
        print(
            f"[exa-pool] key {kid} -> HTTP {resp.status_code}, switching",
            file=sys.stderr,
        )
    raise ExaError(f"所有 key 都试过了：{last_error or '没有可用 key'}")


def _format_search(data: dict[str, Any], kid: str, cost: float, tier: str) -> str:
    blocks = []
    results = [item for item in (data.get("results") or []) if isinstance(item, dict)]
    for item in results:
        lines = [
            f"Title: {item.get('title') or 'N/A'}",
            f"URL: {item.get('url') or 'N/A'}",
            f"Published: {item.get('publishedDate') or 'N/A'}",
            f"Author: {item.get('author') or 'N/A'}",
        ]
        highlights = item.get("highlights") or []
        text = "\n".join(str(h) for h in highlights) if highlights else (item.get("text") or "")
        lines.append("Highlights:" if highlights else "Text:")
        lines.append(text)
        blocks.append("\n".join(lines))
    if not blocks:
        blocks.append("(没有结果)")
    resolved = data.get("resolvedSearchType") or tier
    blocks.append(
        f"[exa-pool] key={kid} type={tier} resolved={resolved} "
        f"results={len(results)} cost=${cost:.4f}"
    )
    return "\n\n---\n\n".join(blocks)


def _format_contents(data: dict[str, Any], kid: str, cost: float) -> str:
    results = [item for item in (data.get("results") or []) if isinstance(item, dict)]
    statuses = [st for st in (data.get("statuses") or []) if isinstance(st, dict)]
    blocks = []
    for item in results:
        blocks.append(
            "\n".join(
                [
                    f"Title: {item.get('title') or 'N/A'}",
                    f"URL: {item.get('url') or 'N/A'}",
                    f"Published: {item.get('publishedDate') or 'N/A'}",
                    f"Author: {item.get('author') or 'N/A'}",
                    "Text:",
                    item.get("text") or "",
                ]
            )
        )
    for st in statuses:
        if st.get("status") != "success":
            blocks.append(f"FAILED: {st.get('id') or st.get('url') or '?'} -> {st.get('status')} {st.get('error') or ''}".strip())
    if not blocks:
        blocks.append("(没有内容)")
    blocks.append(f"[exa-pool] key={kid} pages={len(results)} cost=${cost:.4f}")
    return "\n\n---\n\n".join(blocks)


mcp = FastMCP("exa-pool")


@mcp.tool()
def web_search_exa(
    query: str,
    numResults: int = 10,
    objective: str = "",
    search_type: str = "auto",
) -> str:
    """Search the web through Exa and return clean result content.

    Args:
        query: Natural-language description of the ideal page, not just keywords.
        numResults: Number of results to return (1-100, default 10).
        objective: Optional goal for this search; folded into the query for ranking.
        search_type: Exa search tier. "auto" (default, $7/1k), "lite"/"instant"
            ($4/1k, cheaper, keyword-ish), "fast" ($7/1k), "deep"/"deep-lite"
            ($12/1k), "deep-reasoning" ($15/1k). Leave the default unless you
            specifically need a cheaper or deeper search.
    """
    try:
        if not isinstance(query, str) or not query.strip():
            return "ERROR: query 不能为空"
        tier = (search_type or "auto").strip().lower()
        if tier not in SEARCH_TYPES:
            return (
                f"ERROR: search_type 只能是 {', '.join(sorted(SEARCH_TYPES))}，"
                f"收到 {search_type!r}"
            )
        if isinstance(numResults, bool):
            return "ERROR: numResults 必须是整数"
        clean_obj = objective.strip() if isinstance(objective, str) else ""
        final_query = query if not clean_obj else f"{query}\n\nObjective: {clean_obj}"
        payload = {
            "query": final_query,
            "numResults": max(1, min(int(numResults), 100)),
            "type": tier,
            "contents": {"highlights": True},
        }
        data, kid, cost = _post("/search", payload)
        return _format_search(data, kid, cost, tier)
    except ExaError as exc:
        return f"ERROR: {exc}"
    except Exception as exc:  # noqa: BLE001 - 以文本形式回传，避免整轮工具失败
        return f"ERROR: {type(exc).__name__}: {exc}"


@mcp.tool()
def web_fetch_exa(urls: list[str] | str, maxCharacters: int = 10000) -> str:
    """Read pages by URL through Exa and return them as markdown-like text.

    Args:
        urls: One URL or a list of URLs to read.
        maxCharacters: Max characters of text per page (default 10000).
    """
    try:
        if isinstance(maxCharacters, bool):
            return "ERROR: maxCharacters 必须是整数"
        if isinstance(urls, str):
            targets = [urls]
        elif isinstance(urls, (list, tuple)):
            targets = list(urls)
        else:
            return "ERROR: urls 必须是字符串或 URL 列表"
        targets = [u.strip() for u in targets if isinstance(u, str) and u.strip()]
        if not targets:
            return "ERROR: 没有传入有效 URL"
        if len(targets) > MAX_FETCH_URLS:
            return f"ERROR: 单次最多抓取 {MAX_FETCH_URLS} 个 URL，收到 {len(targets)} 个"
        for target in targets:
            parsed = urllib.parse.urlsplit(target)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                return f"ERROR: 仅支持 http/https URL，收到 {target!r}"
        clamped_chars = max(200, min(int(maxCharacters), MAX_FETCH_CHARACTERS))
        payload = {
            "urls": targets,
            "text": {"maxCharacters": clamped_chars},
        }
        data, kid, cost = _post("/contents", payload)
        return _format_contents(data, kid, cost)
    except ExaError as exc:
        return f"ERROR: {exc}"
    except Exception as exc:  # noqa: BLE001
        return f"ERROR: {type(exc).__name__}: {exc}"


@mcp.tool()
def exa_pool_status() -> str:
    """Show each Exa key's request count, spend, cooldown and last use."""
    try:
        return json.dumps(get_pool().status(), ensure_ascii=False, indent=2)
    except ExaError as exc:
        return f"ERROR: {exc}"


def _self_test() -> int:
    pool = get_pool()
    print(f"home: {pool.home}", file=sys.stderr)
    keys = pool.load()
    print(f"keys: {len(keys)} ({', '.join(_mask(k) for k in keys)})", file=sys.stderr)

    print("== web_search_exa ==", file=sys.stderr)
    data, kid, cost = _post(
        "/search",
        {
            "query": "Exa AI search API pricing page",
            "numResults": 1,
            "contents": {"highlights": True},
        },
    )
    print(_format_search(data, kid, cost, "auto"))

    print("== web_fetch_exa ==", file=sys.stderr)
    data, kid, cost = _post(
        "/contents",
        {"urls": ["https://example.com"], "text": {"maxCharacters": 300}},
    )
    print(_format_contents(data, kid, cost))

    print("== status ==", file=sys.stderr)
    print(json.dumps(pool.status(), ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exa multi-key MCP proxy")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--self-test", action="store_true", help="直接测一次 search + fetch")
    group.add_argument("--status", action="store_true", help="打印各 key 状态")
    group.add_argument("--check", action="store_true", help="只校验 keys.json")
    args = parser.parse_args(argv)

    if args.check:
        pool = get_pool()
        keys = pool.load()
        print(json.dumps({"keys": len(keys), "home": str(pool.home)}, ensure_ascii=False))
        return 0
    if args.status:
        print(json.dumps(get_pool().status(), ensure_ascii=False, indent=2))
        return 0
    if args.self_test:
        return _self_test()

    mcp.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
