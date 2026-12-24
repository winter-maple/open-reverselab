#!/usr/bin/env python3
"""
MITM Proxy Capture — 自动化抓包/改包/发包工具。

基于 mitmproxy 12.x，提供:
  - capture:    启动透明代理，自动保存全量 HTTP/HTTPS flow
  - modify:     启动代理 + 自定义 Python addon 脚本实时改包
  - replay:     从保存的 flow 文件中重放请求
  - craft:      从 JSON 模板构造并发送自定义 HTTP 请求

Usage:
  python tools/mitmproxy_capture/mitmproxy_capture.py capture -p 8080 -o flows.json
  python tools/mitmproxy_capture/mitmproxy_capture.py modify -r rules.py -p 8080
  python tools/mitmproxy_capture/mitmproxy_capture.py replay -f flows.json --target https://target.com
  python tools/mitmproxy_capture/mitmproxy_capture.py craft -d @request.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_TOOL_DIR = Path(__file__).resolve().parent
ROOT = _TOOL_DIR.parents[1]
for _entry in (str(ROOT), str(_TOOL_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

import _mitm_runner  # noqa: E402
from _mitm_http import (  # noqa: E402, F401
    _build_replay_url,
    _collect_direct_replay_headers,
    _iter_replay_header_pairs,
    _replay_direct,
    execute_craft_requests,
)
from _mitm_runner import _stop_proc  # noqa: E402, F401
from _mitm_templates import (  # noqa: E402, F401
    ADDON_TEMPLATE,
    MODIFY_BASE_ADDON,
    REPLAY_ADDON,
)


def _run_mitmdump(
    script_path: str,
    port: int,
    timeout: float | None = None,
    listen_host: str = "127.0.0.1",
) -> int:
    """Run mitmdump with a Python addon script. Returns exit code."""
    return _mitm_runner._run_mitmdump(
        script_path,
        port,
        timeout=timeout,
        listen_host=listen_host,
        cwd=ROOT,
    )


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_capture(args: argparse.Namespace) -> int:
    """抓包: 启动代理并自动保存所有 flow 到 JSON 文件。"""
    out_path = Path(args.output)
    if out_path.parent != Path("."):
        out_path.parent.mkdir(parents=True, exist_ok=True)

    filter_host = args.host or ""
    addon_code = ADDON_TEMPLATE.format(
        save_path=str(out_path.resolve()),
        filter_host=filter_host,
        collect_body=not args.no_body,
        max_body=max(0, int(args.max_body)),
    )

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, encoding="utf-8", prefix="rcap_"
    ) as f:
        f.write(addon_code)
        addon_path = f.name

    listen_host = getattr(args, "listen_host", "127.0.0.1") or "127.0.0.1"
    print(f"[capture] proxy on {listen_host}:{args.port}", file=sys.stderr)
    print(f"[capture] filter host: {filter_host or '(all)'}", file=sys.stderr)
    print(f"[capture] output: {out_path.resolve()}", file=sys.stderr)
    print(f"[capture] duration: {args.timeout}s (Ctrl+C to stop earlier)", file=sys.stderr)
    print("[capture] CA cert: ~/.mitmproxy/", file=sys.stderr)
    print("", file=sys.stderr)
    print(f"[capture] 客户端代理设置: http://127.0.0.1:{args.port}", file=sys.stderr)

    try:
        ret = _run_mitmdump(
            addon_path,
            args.port,
            timeout=args.timeout if args.timeout > 0 else None,
            listen_host=listen_host,
        )
    finally:
        try:
            os.unlink(addon_path)
        except OSError:
            pass

    # Print summary
    if out_path.exists():
        try:
            flows = json.loads(out_path.read_text(encoding="utf-8"))
            dict_flows = [f for f in flows if isinstance(f, dict)] if isinstance(flows, list) else []
            print(json.dumps({
                "ok": True,
                "total_flows": len(dict_flows),
                "output": str(out_path.resolve()),
                "methods": list(set(f.get("method", "") for f in dict_flows)),
                "hosts": list(set(f.get("host", "") for f in dict_flows)),
            }, ensure_ascii=False, indent=2))
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
            return 1
    else:
        print(json.dumps({"ok": True, "total_flows": 0, "output": str(out_path.resolve())}, ensure_ascii=False, indent=2))

    return 0 if ret == 0 else ret


def cmd_modify(args: argparse.Namespace) -> int:
    """改包: 启动代理 + 用户提供的 Python addon 脚本实时修改请求/响应。"""
    if args.gen_rule:
        out = Path(args.gen_rule)
        if out.parent != Path("."):
            out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(MODIFY_BASE_ADDON, encoding="utf-8")
        print(f"[modify] generated rule template: {out.resolve()}", file=sys.stderr)
        return 0

    temp_rule = False
    if args.rule == "base":
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8", prefix="rmod_"
        ) as f:
            f.write(MODIFY_BASE_ADDON)
            rule_path = Path(f.name)
        temp_rule = True
        print("[modify] using base addon (no-op, pass --rule for custom logic)", file=sys.stderr)
    else:
        rule_path = Path(args.rule)
        if not rule_path.exists():
            print(f"[error] rule file not found: {rule_path}", file=sys.stderr)
            return 1

    listen_host = getattr(args, "listen_host", "127.0.0.1") or "127.0.0.1"
    print(f"[modify] proxy on {listen_host}:{args.port}", file=sys.stderr)
    print(f"[modify] rule: {rule_path}", file=sys.stderr)
    print(f"[modify] 客户端代理设置: http://127.0.0.1:{args.port}", file=sys.stderr)
    print("", file=sys.stderr)

    try:
        ret = _run_mitmdump(
            str(rule_path.resolve()),
            args.port,
            timeout=args.timeout if args.timeout > 0 else None,
            listen_host=listen_host,
        )
    finally:
        if temp_rule:
            try:
                os.unlink(str(rule_path))
            except OSError:
                pass

    return 0 if ret == 0 else ret


def cmd_replay(args: argparse.Namespace) -> int:
    """重放发包: 从保存的 flow 文件中读取请求并重新发送。"""
    flows_path = Path(args.flows)
    if not flows_path.exists():
        print(f"[error] flows file not found: {flows_path}", file=sys.stderr)
        return 1

    try:
        flows = json.loads(flows_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[error] failed to load flows: {exc}", file=sys.stderr)
        return 1

    if not isinstance(flows, list):
        print("[error] flows file must contain a JSON array", file=sys.stderr)
        return 1

    dict_flows = [f for f in flows if isinstance(f, dict)]
    if len(dict_flows) != len(flows):
        print(f"[warn] skipped {len(flows) - len(dict_flows)} non-object flow entry(s)", file=sys.stderr)
    flows = dict_flows

    if not flows:
        print("[warn] no flows to replay", file=sys.stderr)
        return 0

    if args.filter_host:
        flows = [f for f in flows if args.filter_host in f.get("host", "")]
        print(f"[replay] filtered to {len(flows)} flow(s) for host '{args.filter_host}'", file=sys.stderr)
    if args.filter_method:
        flows = [f for f in flows if f.get("method", "").upper() == args.filter_method.upper()]
        print(f"[replay] filtered to {len(flows)} flow(s) with method '{args.filter_method}'", file=sys.stderr)
    if args.limit > 0:
        flows = flows[: args.limit]
        print(f"[replay] limited to first {args.limit} flow(s)", file=sys.stderr)

    if not flows:
        print("[error] no flows after filtering", file=sys.stderr)
        return 1

    if args.direct:
        return _replay_direct(flows, args)

    addon_code = REPLAY_ADDON.format(
        flows_json=json.dumps(flows, ensure_ascii=False),
        target=args.target or "",
    )

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, encoding="utf-8", prefix="rply_"
    ) as f:
        f.write(addon_code)
        addon_path = f.name

    listen_host = getattr(args, "listen_host", "127.0.0.1") or "127.0.0.1"
    print(f"[replay] {len(flows)} flow(s) via proxy on {listen_host}:{args.port}", file=sys.stderr)
    print(f"[replay] target: {args.target or '(original hosts)'}", file=sys.stderr)

    try:
        ret = _run_mitmdump(
            addon_path,
            args.port,
            timeout=args.timeout if args.timeout > 0 else None,
            listen_host=listen_host,
        )
    finally:
        try:
            os.unlink(addon_path)
        except OSError:
            pass

    return 0 if ret == 0 else ret


def cmd_craft(args: argparse.Namespace) -> int:
    """构造发包: 从 JSON 模板构造 HTTP 请求并发送。"""
    if args.data:
        raw_data = args.data
        if raw_data.startswith("@") and len(raw_data) > 1:
            file_path = Path(raw_data[1:])
            if not file_path.exists():
                print(f"[error] file not found: {file_path}", file=sys.stderr)
                return 1
            raw_data = file_path.read_text(encoding="utf-8")
        try:
            req_def = json.loads(raw_data)
        except json.JSONDecodeError as exc:
            print(f"[error] invalid JSON: {exc}", file=sys.stderr)
            return 1
    elif args.file:
        file_path = Path(args.file)
        if not file_path.exists():
            print(f"[error] file not found: {file_path}", file=sys.stderr)
            return 1
        try:
            req_def = json.loads(file_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"[error] invalid JSON in {file_path}: {exc}", file=sys.stderr)
            return 1
    else:
        print("[error] need --data or --file", file=sys.stderr)
        return 1

    requests_list = req_def if isinstance(req_def, list) else [req_def]
    return execute_craft_requests(requests_list, args)


def cmd_status(args: argparse.Namespace) -> int:
    """检查 mitmproxy 状态。"""
    del args
    try:
        result = subprocess.run(
            ["mitmdump", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except FileNotFoundError:
        print(json.dumps({"ok": False, "mitmproxy_installed": False, "error": "mitmdump not found. Run: pip install mitmproxy"}, ensure_ascii=False, indent=2))
        return 1
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(json.dumps({"ok": False, "mitmproxy_installed": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 1

    if result.returncode != 0:
        err = (result.stderr or result.stdout or "").strip() or f"mitmdump exited with code {result.returncode}"
        print(json.dumps({
            "ok": False,
            "mitmproxy_installed": False,
            "returncode": result.returncode,
            "error": err,
        }, ensure_ascii=False, indent=2))
        return 1

    print(json.dumps({
        "ok": True,
        "mitmproxy_installed": True,
        "version": result.stdout.strip().split("\n")[0] if result.stdout else "unknown",
    }, ensure_ascii=False, indent=2))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="ReverseLab MITM Proxy Capture — 抓包/改包/发包",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 抓包 30 秒, 保存到 exports/mitmproxy/capture.json
  python tools/mitmproxy_capture/mitmproxy_capture.py capture -p 8080 -o exports/mitmproxy/capture.json -t 30

  # 改包: 用自定义规则启动代理
  python tools/mitmproxy_capture/mitmproxy_capture.py modify -r my_rules.py -p 8080

  # 重放已抓的包到另一个目标
  python tools/mitmproxy_capture/mitmproxy_capture.py replay -f capture.json --direct --target https://staging.example.com

  # 构造发包
  python tools/mitmproxy_capture/mitmproxy_capture.py craft -d '{"url":"https://httpbin.org/post","method":"POST","body":"test"}'
        """,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("capture", help="启动代理抓包，自动保存 flow 到 JSON")
    p.add_argument("--listen-host", default="127.0.0.1", help="代理监听地址 (默认: 127.0.0.1)")
    p.add_argument("-p", "--port", type=int, default=8080, help="代理监听端口 (默认: 8080)")
    p.add_argument("-o", "--output", default="exports/mitmproxy/capture.json", help="输出 JSON 文件路径")
    p.add_argument("-t", "--timeout", type=float, default=0, help="抓包时长(秒), 0=手动 Ctrl+C 停止")
    p.add_argument("--host", default="", help="只抓指定主机的流量 (可选)")
    p.add_argument("--no-body", action="store_true", help="不保存请求/响应体")
    p.add_argument("--max-body", type=int, default=102400, help="单个 body 最大保存长度 (默认: 100KB)")
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("modify", help="启动代理 + Python addon 脚本实时改包")
    p.add_argument("--listen-host", default="127.0.0.1", help="代理监听地址 (默认: 127.0.0.1)")
    p.add_argument("-r", "--rule", default="base", help="Python addon 脚本路径 ('base'=使用空模板)")
    p.add_argument("-p", "--port", type=int, default=8080, help="代理监听端口 (默认: 8080)")
    p.add_argument("-t", "--timeout", type=float, default=0, help="运行时长(秒), 0=手动 Ctrl+C 停止")
    p.add_argument("--gen-rule", default="", metavar="PATH", help="生成改包规则模板文件并退出")
    p.set_defaults(func=cmd_modify)

    p = sub.add_parser("replay", help="重放已保存的 flow → 目标服务器")
    p.add_argument("--listen-host", default="127.0.0.1", help="代理监听地址 (默认: 127.0.0.1)")
    p.add_argument("-f", "--flows", required=True, help="capture 保存的 JSON flow 文件")
    p.add_argument("--target", default="", help="重放到指定目标主机 (不指定则用原始 host)")
    p.add_argument("--direct", action="store_true", help="直接 HTTP 重放 (不需要 mitmproxy 代理)")
    p.add_argument("--filter-host", default="", help="只重放匹配主机的 flow")
    p.add_argument("--filter-method", default="", help="只重放指定方法的 flow (GET/POST/...)")
    p.add_argument("--limit", type=int, default=0, help="最多重放 N 个 flow (0=全部)")
    p.add_argument("-p", "--port", type=int, default=8080, help="代理端口 (非 --direct 模式)")
    p.add_argument("-t", "--timeout", type=float, default=15, help="请求超时(秒)")
    p.add_argument("--no-verify", action="store_true", help="跳过 SSL 证书验证 (--direct 模式)")
    p.add_argument("--max-body", type=int, default=102400, help="响应体最大读取长度 (默认: 100KB)")
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("craft", help="从 JSON 模板构造并发送 HTTP 请求")
    p.add_argument("-d", "--data", default="", help='JSON 请求定义, 如 \'{"url":"...","method":"POST"}\'')
    p.add_argument("-f", "--file", default="", help="从 JSON 文件读取请求定义")
    p.add_argument("-t", "--timeout", type=float, default=15, help="请求超时(秒)")
    p.add_argument("--no-verify", action="store_true", help="跳过 SSL 证书验证")
    p.add_argument("--max-body", type=int, default=102400, help="响应体最大读取长度 (默认: 100KB)")
    p.set_defaults(func=cmd_craft)

    p = sub.add_parser("status", help="检查 mitmproxy 安装状态")
    p.set_defaults(func=cmd_status)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
