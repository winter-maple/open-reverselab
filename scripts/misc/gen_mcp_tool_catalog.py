#!/usr/bin/env python3
"""Dump each configured MCP server's `tools/list` into `mcps/<server>/tools/*.json`.

`mcps/` is a local, gitignored snapshot of every MCP server's advertised tool
schemas. It exists so an agent can read the full tool surface without paying for
a live `tools/list` round trip on every session.

The snapshot had no generator and drifted: `mcps/reverse_lab_tools/` was missing
`android_frida_install_status` and predated the effects/annotations work. This
script is that generator, with the same `--check` staleness gate the other
generated artifacts use (llms.txt, vitepress sidebar).

Servers come from `~/.claude.json` `mcpServers` plus the repo `.mcp.json`.
Servers that cannot start (missing binary, needs auth) are reported and skipped
rather than failing the whole run — a snapshot of what *is* reachable beats no
snapshot. `--check` treats a skipped server as stale only when its snapshot
directory already exists.

Usage:
    python scripts/misc/gen_mcp_tool_catalog.py
    python scripts/misc/gen_mcp_tool_catalog.py --check        # CI: fail if stale
    python scripts/misc/gen_mcp_tool_catalog.py --server github
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_ROOT = ROOT / "mcps"
CLAUDE_CONFIG = Path.home() / ".claude.json"

# stdio 握手超时：Ghidra 类 server 冷启动可能很慢，给足时间。
STARTUP_TIMEOUT_SECONDS = 120


def _load_server_configs() -> dict[str, dict]:
    """Merge ~/.claude.json and the repo .mcp.json. Repo config wins on conflict."""
    servers: dict[str, dict] = {}
    if CLAUDE_CONFIG.exists():
        try:
            data = json.loads(CLAUDE_CONFIG.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                raw_servers = data.get("mcpServers")
                if isinstance(raw_servers, dict):
                    servers.update(raw_servers)
        except (OSError, json.JSONDecodeError):
            print(f"[warn] cannot parse {CLAUDE_CONFIG}", file=sys.stderr)

    repo_config = ROOT / ".mcp.json"
    if repo_config.exists():
        try:
            data = json.loads(repo_config.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                raw_servers = data.get("mcpServers")
                if isinstance(raw_servers, dict):
                    servers.update(raw_servers)
        except (OSError, json.JSONDecodeError):
            print(f"[warn] cannot parse {repo_config}", file=sys.stderr)

    # 只保留 stdio 型（有 command）；http/sse 型没有本地进程可拉。
    return {
        name: cfg
        for name, cfg in servers.items()
        if isinstance(cfg, dict) and cfg.get("command")
    }


def _resolve_command(command: str) -> str:
    """把命令名解析成 subprocess 能直接启动的可执行文件路径。

    Windows 上 CreateProcess 不做 PATHEXT 解析 —— 传 "npx" 会直接
    FileNotFoundError，而 shutil.which 能找到 npx.CMD。所有 stdio server 配置
    里写的都是裸命令名，所以这里统一解析一次。
    """
    resolved = shutil.which(command)
    return resolved or command


def _request_tools(cfg: dict) -> tuple[list[dict] | None, str]:
    """Run one proper two-phase stdio handshake and return advertised tools, or an error string.

    Must wait for `initialize` (id=1) before sending `notifications/initialized` and
    `tools/list` (id=2), and must keep stdin open until the response arrives: blasting
    all three messages and closing stdin immediately races FastMCP's startup loop and
    intermittently drops the `tools/list` reply.
    """
    command = cfg["command"]
    raw_args = cfg.get("args")
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    raw_env = cfg.get("env")
    extra_env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
    env = {**os.environ, **extra_env, "REVERSELAB_MCP_PROFILE": "all"}

    try:
        proc = subprocess.Popen(
            [_resolve_command(command), *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=str(ROOT),
            env=env,
        )
    except FileNotFoundError:
        return None, f"command not found: {command}"

    responses: dict[int, dict] = {}
    stderr_lines: list[str] = []
    cond = threading.Condition()

    def _read_stdout() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if (
                isinstance(msg, dict)
                and isinstance(msg.get("id"), int)
                and not isinstance(msg.get("id"), bool)
            ):
                with cond:
                    responses[msg["id"]] = msg
                    cond.notify_all()

    def _read_stderr() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            s = line.strip()
            if s:
                stderr_lines.append(s)
                if len(stderr_lines) > 20:
                    del stderr_lines[:-20]

    out_thread = threading.Thread(target=_read_stdout, daemon=True)
    err_thread = threading.Thread(target=_read_stderr, daemon=True)
    out_thread.start()
    err_thread.start()

    def _send(message: dict) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    timed_out = False

    def _wait_for(msg_id: int) -> dict | None:
        nonlocal timed_out
        while True:
            with cond:
                if msg_id in responses:
                    return responses[msg_id]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    return None
                if proc.poll() is not None:
                    break
                cond.wait(timeout=min(0.2, remaining))
        # Drain stdout reader briefly after process exit in case response was just flushed.
        out_thread.join(timeout=1.0)
        with cond:
            return responses.get(msg_id)

    try:
        try:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "catalog-generator", "version": "1"},
                    },
                }
            )
            init_msg = _wait_for(1)
            if init_msg is not None and "error" not in init_msg:
                _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                list_msg = _wait_for(2)
            else:
                list_msg = None
        except OSError:
            list_msg = None
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        out_thread.join(timeout=2.0)
        err_thread.join(timeout=2.0)

    if isinstance(list_msg, dict) and isinstance(list_msg.get("result"), dict):
        tools = list_msg["result"].get("tools")
        if isinstance(tools, list):
            return tools, ""
        return None, "tools/list result has no tools array"

    if timed_out:
        return None, f"timed out after {STARTUP_TIMEOUT_SECONDS}s"

    stderr_tail = stderr_lines[-3:]
    return None, "no tools/list response" + (f" | stderr: {' / '.join(stderr_tail)}" if stderr_tail else "")


_SAFE_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _tool_filename(tool: dict) -> str:
    """One file per tool, named by the tool name. Reject path-traversal names."""
    name = str(tool.get("name") or "").strip()
    if not name or name in {".", ".."} or not _SAFE_TOOL_NAME_RE.fullmatch(name):
        raise ValueError(f"unsafe MCP tool name rejected: {name!r}")
    return f"{name}.json"


def _render_tool(tool: dict) -> str:
    """Byte-stable serialization: sorted keys, 2-space indent, trailing newline."""
    return json.dumps(tool, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _write_server(name: str, tools: list[dict], check: bool) -> tuple[bool, str]:
    """Write (or verify) one server's snapshot. Returns (changed_or_stale, detail)."""
    if not name or name in {".", ".."} or not _SAFE_TOOL_NAME_RE.fullmatch(name):
        raise ValueError(f"unsafe MCP server name rejected: {name!r}")
    server_dir = OUT_ROOT / name / "tools"
    expected = {_tool_filename(t): _render_tool(t) for t in tools}

    if check:
        if not server_dir.exists():
            return True, f"{name}: snapshot missing at {server_dir.relative_to(ROOT)}"
        actual_files = {p.name for p in server_dir.glob("*.json")}
        expected_files = set(expected)
        if actual_files != expected_files:
            missing = sorted(expected_files - actual_files)
            extra = sorted(actual_files - expected_files)
            parts = []
            if missing:
                parts.append(f"missing {missing}")
            if extra:
                parts.append(f"stale {extra}")
            return True, f"{name}: " + "; ".join(parts)
        drifted = [
            fname
            for fname, content in expected.items()
            if (server_dir / fname).read_text(encoding="utf-8") != content
        ]
        if drifted:
            return True, f"{name}: content drift in {drifted}"
        return False, f"{name}: OK ({len(expected)} tools)"

    # 写入：先清掉不再存在的工具文件，避免残留幽灵条目。
    server_dir.mkdir(parents=True, exist_ok=True)
    for stale in server_dir.glob("*.json"):
        if stale.name not in expected:
            stale.unlink()
    for fname, content in expected.items():
        path = server_dir / fname
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            tmp = path.with_name(f".{fname}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
            try:
                with tmp.open("w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
                os.replace(tmp, path)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
    return True, f"{name}: wrote {len(expected)} tools"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if any committed snapshot is stale")
    parser.add_argument("--server", default="", help="only process this server name")
    args = parser.parse_args(argv)

    configs = _load_server_configs()
    if args.server:
        if args.server not in configs:
            print(f"unknown server: {args.server}; available: {sorted(configs)}")
            return 2
        configs = {args.server: configs[args.server]}

    if not configs:
        print("no stdio MCP servers configured")
        return 1

    problems: list[str] = []
    skipped: list[str] = []

    for name in sorted(configs):
        tools, error = _request_tools(configs[name])
        if tools is None:
            # Transient handshake / spawn jitter retry
            time.sleep(0.5)
            tools, error = _request_tools(configs[name])
        if tools is None:
            exists = (OUT_ROOT / name / "tools").exists()
            if args.check and exists:
                problems.append(f"{name}: {error} (snapshot exists but cannot be verified)")
            else:
                skipped.append(f"{name}: {error}")
            continue

        if args.check:
            stale, detail = _write_server(name, tools, check=True)
            print(("STALE " if stale else "OK    ") + detail)
            if stale:
                problems.append(detail)
        else:
            _, detail = _write_server(name, tools, check=False)
            print(f"[OK] {detail}")

    for note in skipped:
        print(f"[skip] {note}")

    if problems:
        print(f"\n{len(problems)} problem(s); regenerate with: python scripts/misc/gen_mcp_tool_catalog.py")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
