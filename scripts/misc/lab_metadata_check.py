#!/usr/bin/env python3
"""验证 MCP 工具广告的元数据真的能到客户端 —— 不只是"声明了"。

**为什么需要这个**：元数据层的三类缺陷都不会让单元测试变红：

  1. 声明了但被裁剪 —— output schema 会让 Pydantic 按 schema 裁 structuredContent。
     2026-10-13 实测：给 15 个工具加 output schema 后，`error_detail` 在
     hash_file 这类工具上静默消失，只有没声明 schema 的工具才带。单元测试全绿。
  2. 声明了但没生效 —— 注解/接线图挂在注册对象上，但客户端拿到的是不是同一份？
     协议版本协商、序列化别名（`_meta` vs `meta`）都可能让它在传输中丢掉。
  3. 快照漂移 —— `mcps/` 目录是 tools/list 的快照，改了代码没重新生成就对不上。

这个脚本拉起真实 server，走完整 stdio 握手，检查上述三类。

**安全检查**：动态部分只调**只读工具**（effects 表里声明为空 dict 的），
且只传故意非法的参数。绝不碰会写文件/改设备的工具 —— 检查脚本不能有副作用。

Usage:
    python scripts/misc/lab_metadata_check.py
    python scripts/misc/lab_metadata_check.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MCP_ROOT = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.effects import EFFECTS  # noqa: E402
from reverselab_mcp.error_projection import CATEGORIES as ERROR_CATEGORIES  # noqa: E402

SERVER_TIMEOUT = 180

# 动态检查用：只读工具 + 一个必然非法的参数。
# 只挑 effects 表里为空 dict（纯只读）的工具 —— 检查脚本不能有副作用。
PROBE_CASES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("hash_file", {"path": "__reverselab_probe_missing__.exe"}),
    # 参数校验失败路径（发生在 FastMCP 的 Pydantic 层，走不到 _safe_call）
    ("hash_file", {"file_path": "__reverselab_probe_missing__.exe"}),
    ("hash_file", {"path": 123}),
    ("list_samples", {"limit": "not-an-int"}),
    ("die_scan", {"path": "__reverselab_probe_missing__.exe"}),
    ("rizin_bin_info", {"path": "__reverselab_probe_missing__.exe"}),
    ("ghidra_summary_overview", {"summary_path": "__reverselab_probe_missing__.json"}),
    ("ghidra_summary_functions", {"summary_path": "__reverselab_probe_missing__.json"}),
    ("search_pattern", {"path": "__reverselab_probe_missing__.exe", "pattern": "90"}),
    ("pe_address_to_offset", {"path": "__reverselab_probe_missing__.exe", "address": 1}),
    ("workspace_read_text", {"path": "/__probe_outside_root__/x.txt"}),
    ("workspace_read_text", {"path": "notes/__reverselab_probe_missing__.md"}),
    # schema-bearing 纯只读工具，未知 board 稳定触发 ToolError -> invalid_input 投影
    ("kb_router", {"query": "sqli", "board": "__reverselab_probe_invalid_board__"}),
    # reverselab.envelope.v1 只读格式适配器探针（缺文件在进入外部引擎前即返回）
    ("dotnet_metadata", {"path": "__reverselab_probe_missing__.exe"}),
    ("dotnet_list_types", {"path": "__reverselab_probe_missing__.exe"}),
    ("pcap_summary", {"path": "__reverselab_probe_missing__.pcap"}),
    ("wasm_info", {"path": "__reverselab_probe_missing__.wasm"}),
)


def _resolve_command(command: str) -> str:
    """Windows 上 CreateProcess 不做 PATHEXT 解析，裸命令名会 FileNotFoundError。"""
    return shutil.which(command) or command


def _load_server_config() -> dict[str, Any]:
    config = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    server = config.get("mcpServers", {}).get("reverse_lab_tools")
    if not isinstance(server, dict):
        raise SystemExit("reverse_lab_tools 不在 .mcp.json 里")
    return server


def _extract_jsonrpc_error(result: Any) -> Any:
    """识别裸 JSON-RPC error 响应（兼容 reader 包装形式与原始 error 对象）。"""
    if not isinstance(result, dict):
        return None
    if "_jsonrpc_error" in result:
        return result["_jsonrpc_error"]
    if "jsonrpc" in result and "error" in result and result["error"] is not None:
        return result["error"]
    if (
        "content" not in result
        and "structuredContent" not in result
        and isinstance(result.get("code"), int)
        and isinstance(result.get("message"), str)
    ):
        return result
    return None


# 必须边写边读，不能一次灌完再收。
# 实测：一次性写 10 个 tool call 再 close(stdin)，server 把响应写进 stdio
# 管道而我们没在读，缓冲写满后响应被丢 —— 只有前 5 个能出来。这不是工具
# 缺陷，是检查脚本的读法问题（clip_response 那段注释描述的是同一个管道）。
# 用 Popen + 读线程规避。
def _run_server(calls: list[tuple[str, dict[str, Any]]]) -> dict[int, Any]:
    cfg = _load_server_config()
    proc = subprocess.Popen(
        [_resolve_command(cfg["command"]), *[str(a) for a in cfg.get("args", [])]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        cwd=str(ROOT),
        env={**os.environ, **(cfg.get("env") or {}), "REVERSELAB_MCP_PROFILE": "all"},
    )
    responses: dict[int, Any] = {}
    lock = threading.Lock()

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(msg.get("id"), int):
                with lock:
                    if "error" in msg and msg["error"] is not None:
                        responses[msg["id"]] = {"_jsonrpc_error": msg["error"]}
                    elif "result" in msg:
                        responses[msg["id"]] = msg["result"]
                    else:
                        responses[msg["id"]] = msg

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    def send(message: dict[str, Any]) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "metadata-check", "version": "1"},
            },
        })
        # 等 initialize 响应再继续 —— server 未就绪时发 tool call 会被忽略
        init_ok = False
        for _ in range(100):
            with lock:
                if 1 in responses:
                    init_ok = _extract_jsonrpc_error(responses[1]) is None
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        if not init_ok:
            return responses
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        for index, (name, args) in enumerate(calls, start=100):
            if proc.poll() is not None:
                break
            send({
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            })
        # 等全部响应；每个探针最多给 20s
        deadline = time.time() + max(30, len(calls) * 20)
        while time.time() < deadline:
            with lock:
                if all(i in responses for i in range(100, 100 + len(calls))) and 2 in responses:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    return responses


# ── 检查项 ──────────────────────────────────────────────────────────


def check_tools_advertised(responses: dict[int, Any]) -> tuple[list[str], list[str]]:
    """每个注册的工具都要出现在 tools/list 里。"""
    failures: list[str] = []
    notes: list[str] = []
    listed = responses.get(2)
    rpc_err = _extract_jsonrpc_error(listed)
    if rpc_err is not None:
        return [f"tools/list 返回了 JSON-RPC error: {rpc_err}"], notes
    tools = listed.get("tools") if isinstance(listed, dict) else None
    if not isinstance(tools, list):
        return ["tools/list 没有返回 tools 数组"], notes

    advertised = {t["name"] for t in tools}
    expected = set(EFFECTS)
    missing = sorted(expected - advertised)
    extra = sorted(advertised - expected)
    if missing:
        failures.append(f"注册了但没广告出去: {missing}")
    if extra:
        failures.append(f"广告了但效应表里没有: {extra}")
    notes.append(f"tools/list 返回 {len(advertised)} 个工具")
    return failures, notes


def check_annotations(responses: dict[int, Any]) -> tuple[list[str], list[str]]:
    """每个工具都要带 MCP 注解，且注解必须等于从效应表派生的值。"""
    from reverselab_mcp.effects import annotation_flags

    failures: list[str] = []
    notes: list[str] = []
    tools = (responses.get(2) or {}).get("tools") or []
    missing = [t["name"] for t in tools if not t.get("annotations")]
    if missing:
        failures.append(f"{len(missing)} 个工具没有注解: {missing[:5]}")

    mismatched = []
    for tool in tools:
        ann = tool.get("annotations")
        if not ann:
            continue
        want = annotation_flags(tool["name"])
        got = {
            "readOnlyHint": ann.get("readOnlyHint"),
            "destructiveHint": ann.get("destructiveHint"),
            "idempotentHint": ann.get("idempotentHint"),
            "openWorldHint": ann.get("openWorldHint"),
        }
        if got != want:
            mismatched.append(f"{tool['name']}: 广告={got} 派生={want}")
    if mismatched:
        failures.append(f"{len(mismatched)} 个工具注解与效应表不一致: {mismatched[:3]}")
    notes.append(f"{len(tools) - len(missing)} 个工具带注解且与效应表一致")
    return failures, notes


def check_error_detail_survives_schema(responses: dict[int, Any]) -> tuple[list[str], list[str]]:
    """故意触发错误，验证 error_detail 能穿过 output schema 到达客户端。

    这是最容易被忽略的一类：schema 声明了 error_detail 但工具实际广告的
    schema 里没有（或反过来），都会让投影在传输中被裁掉。
    """
    failures: list[str] = []
    notes: list[str] = []

    for index, (name, _args) in enumerate(PROBE_CASES, start=100):
        result = responses.get(index)
        if not isinstance(result, dict):
            failures.append(f"{name}: 没有响应（server 可能崩了）")
            continue

        rpc_err = _extract_jsonrpc_error(result)
        if rpc_err is not None:
            failures.append(f"{name}: 返回了裸 JSON-RPC error，未经 error_detail 投影: {rpc_err}")
            continue

        structured = result.get("structuredContent")
        structured_dict = structured if isinstance(structured, dict) else {}
        text = ""
        for block in result.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "text":
                text = block.get("text", "")
                break

        if not text.strip():
            failures.append(f"{name}: 探针响应缺少文本内容（未触发 error_detail 投影）")
            continue

        try:
            projected = json.loads(text)
        except json.JSONDecodeError:
            failures.append(f"{name}: 错误响应的文本不是合法 JSON")
            continue

        if not isinstance(projected, dict):
            failures.append(f"{name}: 探针响应的 JSON 根不是对象")
            continue

        # 探针必须真实触发错误路径；返回成功结果属于探针失效，必须失败而非静默跳过
        if not projected.get("error") and not structured_dict.get("error"):
            failures.append(f"{name}: 探针未触发错误（返回了正常结果，禁止静默跳过）")
            continue

        # 错误路径：error_detail 至少要在**文本投影**里出现。
        # 结构化内容可能被 output schema 裁掉 —— 参数校验失败时，广告的
        # schema 描述的是成功路径的键，不含 error_detail。agent 读 text
        # 一样能拿到完整信息，所以文本投影是硬要求，structuredContent 不是。
        if "error_detail" not in projected:
            failures.append(f"{name}: 错误路径的文本投影里没有 error_detail")
            continue

        detail = projected.get("error_detail")
        if not isinstance(detail, dict) or "category" not in detail or "remediation" not in detail:
            failures.append(f"{name}: error_detail 结构不完整: {detail}")
            continue
        if detail["category"] not in ERROR_CATEGORIES or detail["category"] == "internal_error":
            failures.append(f"{name}: error_detail.category 异常: {detail['category']!r}")
            continue
        if not str(detail.get("remediation") or "").strip():
            failures.append(f"{name}: error_detail.remediation 为空")
            continue

        if "error_detail" not in structured_dict:
            notes.append(
                f"{name}: error_detail 在文本里，structuredContent 被 output schema 裁掉（可接受）"
            )

    if not failures:
        notes.append(f"{len(PROBE_CASES)} 个只读探针的错误投影均能到达客户端")
    return failures, notes


def check_meta_edges(responses: dict[int, Any]) -> tuple[list[str], list[str]]:
    """接线图必须出现在 `_meta` 里（不是 `meta` —— 序列化别名）。"""
    from reverselab_mcp.artifact_edges import ARTIFACT_EDGES

    failures: list[str] = []
    notes: list[str] = []
    tools = (responses.get(2) or {}).get("tools") or []

    with_edges = {e.from_tool for e in ARTIFACT_EDGES} | {e.to_tool for e in ARTIFACT_EDGES}
    advertised: set[str] = set()
    for tool in tools:
        meta = tool.get("_meta")
        if isinstance(meta, dict) and "x-artifact-edges" in meta:
            advertised.add(tool["name"])

    missing = sorted(with_edges - advertised)
    if missing:
        failures.append(f"接线图里声明了但客户端拿不到 _meta: {missing[:5]}")
    notes.append(f"{len(advertised)} 个工具的接线图随 _meta 到达客户端")
    return failures, notes


def check_catalog_freshness() -> tuple[list[str], list[str]]:
    """`mcps/` 快照必须与当前代码一致（复用生成器的 --check）。"""
    failures: list[str] = []
    notes: list[str] = []
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "misc" / "gen_mcp_tool_catalog.py"),
         "--check", "--server", "reverse_lab_tools"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT),
    )
    output = (result.stdout or "").strip()
    if result.returncode != 0:
        failures.append(f"catalog 快照过期: {output[-200:]}")
    else:
        notes.append(output.splitlines()[-1] if output else "catalog 快照最新")
    return failures, notes


def check_schema_declares_error_detail(responses: dict[int, Any]) -> tuple[list[str], list[str]]:
    """声明了 output schema 的工具，必须也声明 error_detail。"""
    failures: list[str] = []
    notes: list[str] = []
    tools = (responses.get(2) or {}).get("tools") or []
    offenders = []
    for tool in tools:
        props = (tool.get("outputSchema") or {}).get("properties") or {}
        if props and "error_detail" not in props:
            offenders.append(tool["name"])
    if offenders:
        failures.append(
            f"{len(offenders)} 个工具声明了 output schema 但缺 error_detail"
            f"（错误投影会被裁掉）: {offenders[:5]}"
        )
    else:
        notes.append("所有带 output schema 的工具都声明了 error_detail")
    return failures, notes


CHECKS = (
    ("tools 广告完整性", check_tools_advertised),
    ("注解派生一致", check_annotations),
    ("output schema 声明 error_detail", check_schema_declares_error_detail),
    ("error_detail 穿过 schema", check_error_detail_survives_schema),
    ("接线图到达客户端", check_meta_edges),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--skip-catalog", action="store_true", help="跳过 catalog 新鲜度检查（较慢）")
    args = parser.parse_args(argv)

    responses = _run_server(list(PROBE_CASES))

    results = []
    all_failures: list[str] = []
    for name, check in CHECKS:
        failures, notes = check(responses)
        results.append({"check": name, "failures": failures, "notes": notes})
        all_failures.extend(failures)

    if not args.skip_catalog:
        failures, notes = check_catalog_freshness()
        results.append({"check": "catalog 快照新鲜度", "failures": failures, "notes": notes})
        all_failures.extend(failures)

    if args.json:
        print(json.dumps({"ok": not all_failures, "results": results}, ensure_ascii=False, indent=2))
    else:
        for entry in results:
            mark = "FAIL" if entry["failures"] else "OK  "
            print(f"[{mark}] {entry['check']}")
            for note in entry["notes"]:
                print(f"        {note}")
            for failure in entry["failures"]:
                print(f"        ! {failure}")
        print()
        print("PASS" if not all_failures else f"FAIL — {len(all_failures)} 个问题")

    return 1 if all_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
