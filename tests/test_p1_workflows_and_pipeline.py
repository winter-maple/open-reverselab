"""P1 regression tests for workflows, manifest/HTTP boundaries, proxy pipeline, and PS1 wrappers."""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import json
import select
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
from pathlib import Path

import pytest

from conftest import load_script_module
from reverselab_core.manifest import resolve_workspace_subdir

ROOT = Path(__file__).resolve().parents[1]
NODE_BIN = shutil.which("node")
PWSH_BIN = shutil.which("pwsh") or shutil.which("powershell")

pipeline_mod = load_script_module("tools/proxy-pipeline/pipeline.py", "pipeline_p1_test")
mitm_mod = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_p1_test")
proxy_pool_mod = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_p1_test")
ctf_intake_mod = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_p1_test")
cve_lookup_mod = load_script_module("scripts/ctf-website/cve_lookup.py", "cve_lookup_p1_test")
fp_pipeline_mod = load_script_module(
    "scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_p1_test"
)


# ---------------------------------------------------------------------------
# 1. reverselab_core.manifest.resolve_workspace_subdir
# ---------------------------------------------------------------------------


def test_resolve_workspace_subdir_accepts_subpaths_and_rejects_escapes(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sibling = tmp_path / "workspace_evil"
    sibling.mkdir()

    # Valid relative & absolute subdirectories
    rel = resolve_workspace_subdir("cases/demo", workspace)
    assert rel == (workspace / "cases" / "demo").resolve()

    abs_sub = resolve_workspace_subdir(workspace / "exports" / "run1", workspace)
    assert abs_sub == (workspace / "exports" / "run1").resolve()

    # Root itself: rejected by default, allowed when allow_root=True
    with pytest.raises(ValueError, match="subdirectory"):
        resolve_workspace_subdir(".", workspace)
    with pytest.raises(ValueError, match="subdirectory"):
        resolve_workspace_subdir(workspace, workspace)
    assert resolve_workspace_subdir(".", workspace, allow_root=True) == workspace.resolve()
    assert resolve_workspace_subdir(workspace, workspace, allow_root=True) == workspace.resolve()

    # Traversal, absolute escape, prefix collision, empty, NUL
    for bad in [
        "../outside",
        "cases/../../outside",
        str(tmp_path / "outside"),
        str(sibling / "secret"),
        "",
        "   ",
        "cases/a\x00b",
    ]:
        with pytest.raises(ValueError):
            resolve_workspace_subdir(bad, workspace)


# ---------------------------------------------------------------------------
# 2. HTTP SafeRedirectHandler across mitmproxy_capture & proxy_pool & CTF scripts
# ---------------------------------------------------------------------------


def test_mitmproxy_capture_and_proxy_pool_block_non_http_redirects(tmp_path: Path, capsys) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET_SHOULD_NOT_LEAK", encoding="utf-8")
    file_uri = secret.as_uri()
    ftp_uri = "ftp://127.0.0.1/secret.txt"

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            if self.path == "/ftp":
                self.send_header("Location", ftp_uri)
            else:
                self.send_header("Location", file_uri)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    ftp_redirect_url = f"http://127.0.0.1:{port}/ftp"
    file_redirect_url = f"http://127.0.0.1:{port}/file"
    try:
        # SafeRedirectHandler blocks ftp:// redirects that stdlib urllib.request.urlopen allows
        for fn in (ctf_intake_mod.fetch, cve_lookup_mod.fetch_json, fp_pipeline_mod.fetch_json):
            with pytest.raises(urllib.error.URLError, match="unsupported scheme"):
                fn(ftp_redirect_url, timeout=5.0)

        # file:// redirect must never leak local file contents
        intake_file_res = ctf_intake_mod.fetch(file_redirect_url, timeout=5.0)
        assert "SECRET_SHOULD_NOT_LEAK" not in intake_file_res.get("body_text", "")
        assert "not allowed" in intake_file_res.get("http_error", "").lower()
        for fn in (cve_lookup_mod.fetch_json, fp_pipeline_mod.fetch_json):
            with pytest.raises(urllib.error.URLError):
                fn(file_redirect_url, timeout=5.0)

        # mitmproxy_capture cmd_craft blocks ftp:// and file:// redirects
        craft_args = argparse.Namespace(
            data=json.dumps([{"url": ftp_redirect_url, "method": "GET"}, {"url": file_redirect_url, "method": "GET"}]),
            file="",
            timeout=5.0,
            no_verify=True,
            max_body=4096,
        )
        assert mitm_mod.cmd_craft(craft_args) == 0
        craft_out = json.loads(capsys.readouterr().out)
        assert craft_out["failed"] == 2
        assert "unsupported scheme" in craft_out["results"][0]["error"]
        assert "SECRET_SHOULD_NOT_LEAK" not in json.dumps(craft_out)

        # mitmproxy_capture _replay_direct blocks ftp:// and file:// redirects
        replay_args = argparse.Namespace(target="", timeout=5.0, max_body=4096)
        flows = [
            {"method": "GET", "url": ftp_redirect_url, "path": "/ftp"},
            {"method": "GET", "url": file_redirect_url, "path": "/file"},
        ]
        assert mitm_mod._replay_direct(flows, replay_args) == 0
        replay_out = json.loads(capsys.readouterr().out)
        assert replay_out["failed"] == 2
        assert "unsupported scheme" in replay_out["results"][0]["error"]
        assert "SECRET_SHOULD_NOT_LEAK" not in json.dumps(replay_out)

        # proxy_pool fetch_api_source blocks non-HTTP redirects without leaking file content
        assert proxy_pool_mod.fetch_api_source({"id": "r1", "url": ftp_redirect_url, "format": "raw"}) == []
        assert proxy_pool_mod.fetch_api_source({"id": "r2", "url": file_redirect_url, "format": "raw"}) == []
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 3. tools/proxy-pipeline/pipeline.py — URL parsing, SOCKS4/5, HTTP CONNECT, _relay
# ---------------------------------------------------------------------------


def test_pipeline_parse_proxy_url_supports_auth_and_ipv6() -> None:
    proto, host, port, user, pwd = pipeline_mod._parse_proxy_url("socks5://alice:s%40cret@127.0.0.1:1080")
    assert (proto, host, port, user, pwd) == ("socks5", "127.0.0.1", 1080, "alice", "s@cret")

    proto, host, port, user, pwd = pipeline_mod._parse_proxy_url("socks5://[::1]:1080")
    assert (proto, host, port, user, pwd) == ("socks5", "::1", 1080, None, None)

    proto, host, port, user, pwd = pipeline_mod._parse_proxy_url("http://u:p@[::1]:8080")
    assert (proto, host, port, user, pwd) == ("http", "::1", 8080, "u", "p")

    proto, host, port, user, pwd = pipeline_mod._parse_proxy_url("127.0.0.1:8888")
    assert (proto, host, port, user, pwd) == ("http", "127.0.0.1", 8888, None, None)

    with pytest.raises(ValueError):
        pipeline_mod._parse_proxy_url("socks5://")


def test_pipeline_socks4_raises_explicit_value_error_without_connecting(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_connect(*args: object, **kwargs: object) -> None:
        raise AssertionError("socks4 must fail before opening a socket or sending SOCKS5 greeting")

    monkeypatch.setattr(socket, "create_connection", _forbid_connect)
    with pytest.raises(ValueError, match="socks4 is not supported; use socks5 or http"):
        pipeline_mod._connect_via_proxy("example.com", 443, "socks4://127.0.0.1:1080")


def test_pipeline_http_connect_rejects_crlf_and_control_host_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_connect(*args: object, **kwargs: object) -> None:
        raise AssertionError("malformed target_host must be rejected before connecting")

    monkeypatch.setattr(socket, "create_connection", _forbid_connect)
    for bad_host in [
        "example.com\r\nX-Injected: yes",
        "example.com\nEvil: 1",
        "example.com evil.com",
        "example.com\x00.invalid",
        "example.com:80",
        "",
    ]:
        with pytest.raises(ValueError):
            pipeline_mod._connect_via_proxy(bad_host, 443, "http://127.0.0.1:8080")


def _run_one_shot_tcp_server(handler_fn) -> tuple[int, threading.Thread, list[Exception]]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    errors: list[Exception] = []

    def _worker() -> None:
        try:
            srv.settimeout(5.0)
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            try:
                handler_fn(conn)
            finally:
                conn.close()
        except Exception as exc:
            errors.append(exc)
        finally:
            srv.close()

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return port, t, errors


@pytest.mark.parametrize(
    ("atyp", "bnd_addr", "payload"),
    [
        (0x01, ipaddress.IPv4Address("127.0.0.1").packed, b"TUNNEL_PAYLOAD_IPV4"),
        (0x03, bytes([len(b"proxy.internal.test")]) + b"proxy.internal.test", b"TUNNEL_PAYLOAD_DOMAIN"),
        (0x04, ipaddress.IPv6Address("2001:db8::1").packed, b"TUNNEL_PAYLOAD_IPV6"),
    ],
)
def test_pipeline_socks5_consumes_exact_atyp_reply_with_fragmentation(
    atyp: int, bnd_addr: bytes, payload: bytes
) -> None:
    """SOCKS5 reply must read exact BND.ADDR+BND.PORT for IPv4/Domain/IPv6 even when TCP-fragmented."""
    reply = b"\x05\x00\x00" + bytes([atyp]) + bnd_addr + (1080).to_bytes(2, "big")

    def _mock_socks5(conn: socket.socket) -> None:
        greet = conn.recv(16)
        assert greet == b"\x05\x01\x00"
        conn.sendall(b"\x05\x00")
        req = conn.recv(256)
        assert req[:3] == b"\x05\x01\x00"
        # Send reply byte-by-byte to exercise _recv_exact under fragmentation
        for b in reply:
            conn.sendall(bytes([b]))
            time.sleep(0.001)
        # Immediately write application tunnel data after the reply
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)

    port, thread, errors = _run_one_shot_tcp_server(_mock_socks5)
    sock = pipeline_mod._connect_via_proxy("target.example", 443, f"socks5://127.0.0.1:{port}", timeout=5.0)
    try:
        received = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        assert bytes(received) == payload
    finally:
        sock.close()
        thread.join(timeout=5.0)
    assert not errors


def test_pipeline_socks5_username_password_auth() -> None:
    def _mock_socks5_auth(conn: socket.socket) -> None:
        greet = conn.recv(16)
        assert greet == b"\x05\x02\x00\x02"
        conn.sendall(b"\x05\x02")
        auth = conn.recv(128)
        assert auth == b"\x01\x04user\x04pass"
        conn.sendall(b"\x01\x00")
        req = conn.recv(256)
        assert req[:4] == b"\x05\x01\x00\x04"  # IPv6 target "::1"
        conn.sendall(b"\x05\x00\x00\x04" + ipaddress.IPv6Address("::1").packed + b"\x04\x38" + b"AUTH_OK")
        conn.shutdown(socket.SHUT_WR)

    port, thread, errors = _run_one_shot_tcp_server(_mock_socks5_auth)
    sock = pipeline_mod._connect_via_proxy("[::1]", 443, f"socks5://user:pass@127.0.0.1:{port}", timeout=5.0)
    try:
        assert pipeline_mod._recv_exact(sock, 7) == b"AUTH_OK"
    finally:
        sock.close()
        thread.join(timeout=5.0)
    assert not errors


def test_pipeline_http_connect_preserves_leftover_bytes_and_enforces_header_cap() -> None:
    leftover_banner = b"SSH-2.0-OpenSSH_9.6\r\n"

    def _mock_connect_with_banner(conn: socket.socket) -> None:
        req = conn.recv(4096)
        assert b"CONNECT example.com:22 HTTP/1.1\r\n" in req
        assert b"Proxy-Authorization: Basic dTpw\r\n" in req
        # Coalesce 200 header and first tunneled server bytes into one send
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n" + leftover_banner)
        conn.sendall(b"EXTRA_DATA")
        conn.shutdown(socket.SHUT_WR)

    port, thread, errors = _run_one_shot_tcp_server(_mock_connect_with_banner)
    sock = pipeline_mod._connect_via_proxy("example.com", 22, f"http://u:p@127.0.0.1:{port}", timeout=5.0)
    try:
        received = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        assert bytes(received) == leftover_banner + b"EXTRA_DATA"
    finally:
        sock.close()
        thread.join(timeout=5.0)
    assert not errors

    # Verify _relay also flushes leftover bytes from _BufferedSocket immediately to client
    def _mock_connect_banner_only(conn: socket.socket) -> None:
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + leftover_banner)
        conn.shutdown(socket.SHUT_WR)

    port2, thread2, errors2 = _run_one_shot_tcp_server(_mock_connect_banner_only)
    upstream = pipeline_mod._connect_via_proxy("example.com", 22, f"http://127.0.0.1:{port2}", timeout=5.0)
    c_app, c_relay = socket.socketpair()
    c_app.settimeout(5.0)
    relay_thread = threading.Thread(target=pipeline_mod._relay, args=(c_relay, upstream), daemon=True)
    relay_thread.start()
    try:
        c_app.shutdown(socket.SHUT_WR)
        got = bytearray()
        while True:
            chunk = c_app.recv(4096)
            if not chunk:
                break
            got.extend(chunk)
        assert bytes(got) == leftover_banner
    finally:
        c_app.close()
        relay_thread.join(timeout=5.0)
        thread2.join(timeout=5.0)
    assert not errors2

    # Oversized response headers (> 16 KiB without CRLFCRLF) must fail closed
    def _mock_oversized_headers(conn: socket.socket) -> None:
        conn.recv(4096)
        try:
            conn.sendall(b"HTTP/1.1 200 OK\r\n" + b"X-Pad: " + b"A" * (pipeline_mod.MAX_CONNECT_HEADER_BYTES + 2048))
        except OSError:
            pass

    port3, thread3, _ = _run_one_shot_tcp_server(_mock_oversized_headers)
    with pytest.raises(ConnectionError, match="exceeded"):
        pipeline_mod._connect_via_proxy("example.com", 443, f"http://127.0.0.1:{port3}", timeout=5.0)
    thread3.join(timeout=5.0)


def test_pipeline_relay_high_volume_bidirectional_and_blocking_io_resilience() -> None:
    """_relay must transfer large bidirectional payloads under backpressure without dropping on BlockingIOError."""
    # Part A: Real high-volume full-duplex TCP socketpair relay (>512 KiB each way)
    payload_a_to_b = (b"A2B-CHUNK-" * 64 + b"\n") * 1024  # ~656 KiB
    payload_b_to_a = (b"B2A-CHUNK-" * 64 + b"\n") * 1024  # ~656 KiB

    a_end, a_relay = socket.socketpair()
    b_relay, b_end = socket.socketpair()
    for s in (a_end, a_relay, b_relay, b_end):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        except OSError:
            pass

    relay_thread = threading.Thread(target=pipeline_mod._relay, args=(a_relay, b_relay), daemon=True)
    relay_thread.start()

    recv_at_a = bytearray()
    recv_at_b = bytearray()
    errs: list[Exception] = []

    def _sender(sock: socket.socket, data: bytes) -> None:
        try:
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
        except Exception as exc:
            errs.append(exc)

    def _receiver(sock: socket.socket, out: bytearray, delay_every: int = 0) -> None:
        try:
            sock.settimeout(15.0)
            i = 0
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                out.extend(chunk)
                i += 1
                if delay_every and (i % delay_every == 0):
                    time.sleep(0.001)  # Slow consumer to force real backpressure
        except Exception as exc:
            errs.append(exc)

    threads = [
        threading.Thread(target=_sender, args=(a_end, payload_a_to_b), daemon=True),
        threading.Thread(target=_sender, args=(b_end, payload_b_to_a), daemon=True),
        threading.Thread(target=_receiver, args=(b_end, recv_at_b, 8), daemon=True),
        threading.Thread(target=_receiver, args=(a_end, recv_at_a, 16), daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
    relay_thread.join(timeout=10.0)
    a_end.close()
    b_end.close()

    assert not errs
    assert hashlib.sha256(recv_at_b).hexdigest() == hashlib.sha256(payload_a_to_b).hexdigest()
    assert hashlib.sha256(recv_at_a).hexdigest() == hashlib.sha256(payload_b_to_a).hexdigest()

    # Part B: Deterministic BlockingIOError & partial-write resilience unit test
    class _FlakySendSocket:
        def __init__(self, incoming: bytes, fail_sends: int) -> None:
            self._in = bytearray(incoming)
            self._out = bytearray()
            self._fail_sends = fail_sends
            self.closed = False
            self.shut_wr = False

        def setblocking(self, flag: bool) -> None:
            pass

        def recv(self, n: int) -> bytes:
            if not self._in:
                return b""
            chunk = bytes(self._in[: min(n, 256)])
            del self._in[: len(chunk)]
            return chunk

        def send(self, data: bytes | bytearray) -> int:
            if self._fail_sends > 0:
                self._fail_sends -= 1
                raise BlockingIOError("simulated EWOULDBLOCK")
            n = min(len(data), 111)  # partial write
            self._out.extend(data[:n])
            return n

        def shutdown(self, how: int) -> None:
            self.shut_wr = True

        def close(self) -> None:
            self.closed = True

    fake_a = _FlakySendSocket(b"HELLO_FROM_A" * 50, fail_sends=3)
    fake_b = _FlakySendSocket(b"WORLD_FROM_B" * 50, fail_sends=4)

    orig_select = select.select

    def _fake_select(rlist, wlist, xlist, timeout=None):
        return list(rlist), list(wlist), []

    select.select = _fake_select
    try:
        pipeline_mod._relay(fake_a, fake_b, idle_timeout=2.0)
    finally:
        select.select = orig_select

    assert bytes(fake_b._out) == b"HELLO_FROM_A" * 50
    assert bytes(fake_a._out) == b"WORLD_FROM_B" * 50
    assert fake_a.shut_wr and fake_b.shut_wr
    assert fake_a.closed and fake_b.closed


# ---------------------------------------------------------------------------
# 4. .claude/workflows/*.js — syntax, fleet mixed terminal states, round quoting,
#    router fault isolation, and 7 attack workers execute:false compliance
# ---------------------------------------------------------------------------

MODIFIED_WORKFLOWS = [
    "ctf-24h-fleet.js",
    "ctf-24h-round.js",
    "ctf-attack-router.js",
    "ctf-attack-api_business.js",
    "ctf-attack-auth.js",
    "ctf-attack-client.js",
    "ctf-attack-cve_cloud_dos.js",
    "ctf-attack-file_ssrf.js",
    "ctf-attack-injection.js",
    "ctf-attack-recon.js",
]


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_modified_claude_workflows_syntax_and_runtime_contracts() -> None:
    wf_dir = ROOT / ".claude" / "workflows"
    for name in MODIFIED_WORKFLOWS:
        assert (wf_dir / name).is_file(), f"missing workflow: {name}"

    node_script = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const wfDir = process.argv[1];
const files = process.argv.slice(2);

function compileWorkflow(file) {
  const raw = fs.readFileSync(path.join(wfDir, file), 'utf8');
  const body = raw.replace(/^export\s+(const|let|var|function|async\s+function)\b/gm, '$1');
  const script = new vm.Script('(async function __wf__(args, context) {\n' + body + '\n})', { filename: file });
  return { raw, script };
}

async function runWorkflow(file, args, mocks) {
  const { script } = compileWorkflow(file);
  const sandbox = {
    console,
    phase: mocks.phase || (() => {}),
    agent: mocks.agent || (async () => '{}'),
    parallel: mocks.parallel || (async fns => Promise.all(fns.map(fn => fn()))),
    workflow: mocks.workflow || (async () => ({})),
  };
  const fn = script.runInNewContext(sandbox);
  return await fn(args, {});
}

(async () => {
  // 1) Syntax check all modified workflow scripts
  for (const f of files) {
    compileWorkflow(f);
  }

  // 2) ctf-24h-fleet.js: mixed terminal state (DONE + EXHAUSTED) MUST terminate as DONE,
  //    unauthorized target from LLM drift MUST be rejected, and parallel failure MUST be isolated.
  {
    const launched = [];
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test', 'http://c.test'] },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'fleet-plan') {
            return JSON.stringify({
              fleet: 'test',
              targets: [
                { target: 'http://a.test', caseName: 'c-a', enabled: true },
                { target: 'http://b.test', caseName: 'c-b', enabled: true },
                { target: 'http://c.test', caseName: 'c-c', enabled: true },
                { target: 'http://unauthorized-drift.evil', caseName: 'c-evil', enabled: true },
              ],
            });
          }
          assert.ok(prompt.includes('STATUS: DONE'), 'Phase 3 prompt must enforce STATUS: DONE');
          return 'STATUS: DONE\nFLEET: test\nTARGETS: 3\nREPORT: r.md\nNEXT: none';
        },
        workflow: async (name, wArgs) => {
          launched.push(wArgs.target);
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: DONE\nCASE: c-a' };
          if (wArgs.target === 'http://b.test') return { final: 'STATUS: EXHAUSTED\nCASE: c-b' };
          throw new Error('simulated worker crash');
        },
      },
    );
    assert.deepStrictEqual(launched, ['http://a.test', 'http://b.test', 'http://c.test']);
    assert.strictEqual(res.fleetSummary.status, 'DONE');
    assert.strictEqual(res.fleetSummary.counts.DONE, 1);
    assert.strictEqual(res.fleetSummary.counts.EXHAUSTED, 1);
    assert.strictEqual(res.fleetSummary.counts.ERROR, 1);
    assert.strictEqual(res.batchResults[0].results[2].ok, false);
    assert.ok(res.batchResults[0].results[2].error.includes('simulated worker crash'));
  }

  // 2b) ctf-24h-fleet.js: all EXHAUSTED/ERROR -> EXHAUSTED
  {
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test'] },
      {
        agent: async (prompt, opts) => (opts.label === 'fleet-plan' ? '{}' : 'STATUS: EXHAUSTED'),
        workflow: async (name, wArgs) => {
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: EXHAUSTED' };
          throw new Error('boom');
        },
      },
    );
    assert.strictEqual(res.fleetSummary.status, 'EXHAUSTED');
  }

  // 2c) ctf-24h-fleet.js: DONE + CONTINUE -> CONTINUE
  {
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test'] },
      {
        agent: async (prompt, opts) => (opts.label === 'fleet-plan' ? '{}' : 'STATUS: CONTINUE'),
        workflow: async (name, wArgs) => {
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: DONE' };
          return { final: 'STATUS: CONTINUE' };
        },
      },
    );
    assert.strictEqual(res.fleetSummary.status, 'CONTINUE');
  }

  // 3) ctf-24h-round.js: no `|| python3` double-run, and shell metacharacters in target are single-quoted
  {
    const prompts = [];
    const hostileTarget = "http://x.test/?a=$(id)&b='quoted'";
    await runWorkflow(
      'ctf-24h-round.js',
      { target: hostileTarget, caseName: 'demo', execute: false },
      {
        agent: async (prompt, opts) => {
          prompts.push({ label: opts.label, prompt });
          if (opts.label === 'checkpoint') {
            return JSON.stringify({ manifest: 'cases/demo/ai_manifest.json', loop_status: 'CONTINUE' });
          }
          return '{}';
        },
        workflow: async () => ({ routes: [], workerResults: [] }),
      },
    );
    const roundRaw = fs.readFileSync(path.join(wfDir, 'ctf-24h-round.js'), 'utf8');
    assert.ok(!roundRaw.includes('|| python3'), 'ctf-24h-round.js must not double-run via || python3');
    assert.ok(roundRaw.includes('PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)'));
    const ckptPrompt = prompts.find(p => p.label === 'checkpoint').prompt;
    assert.ok(
      ckptPrompt.includes("--url 'http://x.test/?a=$(id)&b='\\''quoted'\\'''"),
      'target must be safely single-quoted, got: ' + ckptPrompt,
    );
  }

  // 4) ctf-attack-router.js: parallel worker failure isolated via try/catch
  {
    const res = await runWorkflow(
      'ctf-attack-router.js',
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: false },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'attack-router') {
            return JSON.stringify({
              routes: [
                { worker: 'recon', trigger: 'init', priority: 1 },
                { worker: 'auth', trigger: 'cookie', priority: 2 },
              ],
            });
          }
          return '{"status":"CONTINUE"}';
        },
        workflow: async (name) => {
          if (name === 'ctf-attack-auth') throw new Error('auth worker blew up');
          return { ok: true, worker: name };
        },
      },
    );
    assert.strictEqual(res.workerResults.length, 2);
    assert.strictEqual(res.workerResults[0].ok, true);
    assert.strictEqual(res.workerResults[1].ok, false);
    assert.ok(res.workerResults[1].error.includes('auth worker blew up'));
  }

  // 5) All 7 ctf-attack-*.js workers honor execute: false without active probing
  const attackWorkers = files.filter(f => f.startsWith('ctf-attack-') && f !== 'ctf-attack-router.js');
  assert.strictEqual(attackWorkers.length, 7);
  for (const wf of attackWorkers) {
    const raw = fs.readFileSync(path.join(wfDir, wf), 'utf8');
    assert.ok(!raw.includes('|| python3'), `${wf} must not use || python3 double-run`);
    assert.ok(raw.includes('不要直接修改 ${manifest}'), `${wf} must keep manifest race guard`);

    const dryPrompts = [];
    const dryRes = await runWorkflow(
      wf,
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: false },
      {
        agent: async (prompt, opts) => {
          dryPrompts.push({ label: opts.label, prompt });
          return '{}';
        },
      },
    );
    assert.strictEqual(dryRes.execute, false, `${wf} must return execute:false`);
    const runPrompt = dryPrompts[1].prompt;
    assert.ok(runPrompt.includes('execute=false') && runPrompt.includes('严禁向'), `${wf} execute=false prompt missing dry-run guard`);

    const liveRes = await runWorkflow(
      wf,
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: true },
      { agent: async () => '{}' },
    );
    assert.strictEqual(liveRes.execute, true, `${wf} must return execute:true`);
  }

  console.log('ALL_WORKFLOW_CHECKS_PASSED');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [NODE_BIN, "-e", node_script, str(wf_dir), *MODIFIED_WORKFLOWS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "ALL_WORKFLOW_CHECKS_PASSED" in proc.stdout


# ---------------------------------------------------------------------------
# 5. scripts/ctf-website/install_missing_tools.ps1 — AST & .py shebang wrapper
# ---------------------------------------------------------------------------


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_install_missing_tools_ps1_ast_and_py_shebang_wrapper(tmp_path: Path) -> None:
    ps1_path = ROOT / "scripts" / "ctf-website" / "install_missing_tools.ps1"
    tools_dir = tmp_path / "tools" / "ctf-website"
    bin_dir = tools_dir / "bin"
    (tools_dir / "sqlmap").mkdir(parents=True)
    bin_dir.mkdir(parents=True)

    # .py with Unix shebang MUST use python, NOT bash!
    py_with_shebang = tools_dir / "sqlmap" / "sqlmap.py"
    py_with_shebang.write_bytes(b"#!/usr/bin/env python3\nprint('ok')\n")

    jar_file = tools_dir / "tool.jar"
    jar_file.write_bytes(b"PK\x03\x04")

    sh_file = tools_dir / "helper.sh"
    sh_file.write_bytes(b"#!/bin/sh\necho hi\n")

    noext_shebang = tools_dir / "searchsploit"
    noext_shebang.write_bytes(b"#!/usr/bin/env bash\necho hi\n")

    runner = tmp_path / "check_ps1.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null",
                "$errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{ps1_path}' -Raw",
                "$m = [regex]::Match($src, '(?s)function New-PythonWrapper \\{.*?\\r?\\n\\}')",
                "if (-not $m.Success) { throw 'New-PythonWrapper not found' }",
                "Invoke-Expression $m.Value",
                f"New-PythonWrapper -CmdName 'sqlmap' -ScriptPath '{py_with_shebang}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'tool' -ScriptPath '{jar_file}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'helper' -ScriptPath '{sh_file}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'searchsploit' -ScriptPath '{noext_shebang}' -BinDir '{bin_dir}' -Overwrite",
                "Write-Output 'PS1_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "PS1_OK" in proc.stdout

    sqlmap_bat = (bin_dir / "sqlmap.bat").read_text(encoding="ascii")
    tool_bat = (bin_dir / "tool.bat").read_text(encoding="ascii")
    helper_bat = (bin_dir / "helper.bat").read_text(encoding="ascii")
    searchsploit_bat = (bin_dir / "searchsploit.bat").read_text(encoding="ascii")

    assert 'python "%~dp0' in sqlmap_bat, sqlmap_bat
    assert "bash " not in sqlmap_bat, sqlmap_bat
    assert 'java -jar "%~dp0' in tool_bat, tool_bat
    assert 'bash "%~dp0' not in tool_bat
    assert 'bash "%~dp0' in helper_bat, helper_bat
    assert 'bash "%~dp0' in searchsploit_bat, searchsploit_bat


# ---------------------------------------------------------------------------
# 6. P0 regressions: pipeline HTTPS TLS & HTTP rewrite, workflow scope/manifest,
#    scan-re-tools natural version sort, install_frida_server & ctf_new_challenge
# ---------------------------------------------------------------------------


def test_pipeline_https_proxy_wraps_tls_before_sending_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []

    class _FakeWrappedSock:
        def __init__(self, inner) -> None:
            self._inner = inner
            self._resp = b"HTTP/1.1 200 Connection Established\r\n\r\n"

        def sendall(self, data: bytes) -> None:
            events.append("tls_send:" + data.decode("latin-1"))

        def recv(self, n: int) -> bytes:
            chunk = self._resp[:n]
            self._resp = self._resp[n:]
            return chunk

        def close(self) -> None:
            events.append("tls_close")

    class _FakeRawSock:
        def sendall(self, data: bytes) -> None:
            raise AssertionError("CONNECT/credentials must never be sent over raw unwrapped TCP for https:// proxy")

        def close(self) -> None:
            events.append("raw_close")

    class _FakeCtx:
        def wrap_socket(self, sock, server_hostname=None):
            events.append(f"wrap:{server_hostname}")
            return _FakeWrappedSock(sock)

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: _FakeRawSock())
    sock = pipeline_mod._connect_via_proxy(
        "example.com",
        443,
        "https://alice:secret@proxy.example.net:8443",
        timeout=5.0,
        ssl_context=_FakeCtx(),
    )
    assert events[0] == "wrap:proxy.example.net"
    assert any(ev.startswith("tls_send:CONNECT example.com:443 HTTP/1.1") for ev in events)
    assert any("Proxy-Authorization: Basic" in ev for ev in events)
    sock.close()


def test_pipeline_http_forward_rewrites_origin_form_and_strips_hop_by_hop_headers() -> None:
    raw = (
        b"GET http://origin.example.test:8080/api/v1?x=1 HTTP/1.1\r\n"
        b"Host: spoofed.invalid\r\n"
        b"Proxy-Authorization: Basic c2VjcmV0\r\n"
        b"Proxy-Connection: keep-alive\r\n"
        b"Connection: keep-alive, X-Hop-Secret\r\n"
        b"X-Hop-Secret: drop-me\r\n"
        b"User-Agent: ReverseLab/Test\r\n"
    )
    host, port, rewritten = pipeline_mod._rewrite_http_forward_request(raw)
    assert (host, port) == ("origin.example.test", 8080)
    text = rewritten.decode("latin-1")
    assert text.startswith("GET /api/v1?x=1 HTTP/1.1\r\n")
    assert "Host: origin.example.test:8080\r\n" in text
    assert "User-Agent: ReverseLab/Test\r\n" in text
    assert "Connection: close\r\n" in text
    assert "Proxy-Authorization" not in text
    assert "Proxy-Connection" not in text
    assert "X-Hop-Secret" not in text
    assert "spoofed.invalid" not in text


def test_pipeline_parse_host_port_rejects_malformed_authority_and_normalizes_origin_host() -> None:
    """P1-9: _parse_host_port must reject userinfo/path/query/fragment and origin-form Host must be canonical."""
    for bad in (
        "attacker.com@127.0.0.1:80",
        "attacker.com@127.0.0.1:80/evil",
        "user:pass@127.0.0.1:22/x",
        "example.com/evil",
        "example.com\\evil",
        "127.0.0.1:8080?x=1",
        "127.0.0.1:8080#frag",
        "example.com:80:90",
        "",
    ):
        with pytest.raises(ValueError):
            pipeline_mod._parse_host_port(bad, 80)

    assert pipeline_mod._parse_host_port("[::1]:8080", 80) == ("::1", 8080)
    assert pipeline_mod._parse_host_port("Example.COM:80", 80) == ("example.com", 80)

    # Origin-form request with malformed Host must be rejected
    with pytest.raises(ValueError):
        pipeline_mod._rewrite_http_forward_request(
            b"GET /admin HTTP/1.1\r\nHost: attacker.com@127.0.0.1:80/evil\r\n"
        )

    # Valid origin-form Host is normalized canonically
    host, port, rewritten = pipeline_mod._rewrite_http_forward_request(
        b"GET /ok HTTP/1.1\r\nHost: Example.COM:80\r\nUser-Agent: Test/1\r\n"
    )
    assert (host, port) == ("example.com", 80)
    assert b"Host: example.com\r\n" in rewritten

    host6, port6, rewritten6 = pipeline_mod._rewrite_http_forward_request(
        b"GET /v6 HTTP/1.1\r\nHost: [::1]:8080\r\n"
    )
    assert (host6, port6) == ("::1", 8080)
    assert b"Host: [::1]:8080\r\n" in rewritten6


def test_pipeline_relay_handles_tls_want_read_write_and_preserves_tls_recv_on_half_close() -> None:
    """P1-10: _relay must flip select() interest on SSLWantRead/WantWrite and not shutdown(SHUT_WR) an active TLS sock."""
    import ssl as _ssl

    class _FakePlainSocket:
        def __init__(self, incoming: bytes) -> None:
            self._in = bytearray(incoming)
            self._out = bytearray()
            self.closed = False
            self.shut_wr = False

        def setblocking(self, flag: bool) -> None:
            pass

        def recv(self, n: int) -> bytes:
            if not self._in:
                return b""
            chunk = bytes(self._in[:n])
            del self._in[: len(chunk)]
            return chunk

        def send(self, data: bytes | bytearray) -> int:
            self._out.extend(data)
            return len(data)

        def shutdown(self, how: int) -> None:
            self.shut_wr = True

        def close(self) -> None:
            self.closed = True

    class _FakeTlsSocket:
        def __init__(self, incoming: bytes) -> None:
            self._in = bytearray(incoming)
            self._out = bytearray()
            self.closed = False
            self.shutdown_called = False
            self._send_want_read_once = True
            self._recv_want_write_once = True

        def setblocking(self, flag: bool) -> None:
            pass

        def pending(self) -> int:
            return 0

        def send(self, data: bytes | bytearray) -> int:
            if self._send_want_read_once:
                self._send_want_read_once = False
                raise _ssl.SSLWantReadError("renegotiate read needed")
            self._out.extend(data)
            return len(data)

        def recv(self, n: int) -> bytes:
            if self.shutdown_called:
                raise AssertionError("SSLSocket.shutdown(SHUT_WR) must not be called while TLS response is still unread")
            if self._recv_want_write_once:
                self._recv_want_write_once = False
                raise _ssl.SSLWantWriteError("renegotiate write needed")
            if not self._in:
                return b""
            chunk = bytes(self._in[:n])
            del self._in[: len(chunk)]
            return chunk

        def shutdown(self, how: int) -> None:
            self.shutdown_called = True

        def close(self) -> None:
            self.closed = True

    client = _FakePlainSocket(b"REQUEST_BODY")
    tls_upstream = _FakeTlsSocket(b"TLS_RESPONSE_BODY")
    observed_selects: list[tuple[list[object], list[object]]] = []

    orig_select = select.select

    def _recording_select(rlist, wlist, xlist, timeout=None):
        observed_selects.append((list(rlist), list(wlist)))
        return list(rlist), list(wlist), []

    select.select = _recording_select
    try:
        pipeline_mod._relay(client, tls_upstream, idle_timeout=2.0)
    finally:
        select.select = orig_select

    assert bytes(tls_upstream._out) == b"REQUEST_BODY"
    assert bytes(client._out) == b"TLS_RESPONSE_BODY"
    assert client.closed and tls_upstream.closed
    # Verify select flipped interest: after send raised SSLWantReadError, tls_upstream left wlist and joined rlist
    assert any(
        tls_upstream in rlist and tls_upstream not in wlist
        for rlist, wlist in observed_selects
    )
    # Verify select flipped interest: after recv raised SSLWantWriteError, tls_upstream left rlist and joined wlist
    assert any(
        tls_upstream in wlist and tls_upstream not in rlist
        for rlist, wlist in observed_selects
    )


def test_pipeline_relay_clears_recv_wants_write_on_peer_send_error_and_flushes_other_direction() -> None:
    """P1-10: peer send error must clear recv_wants_write_a/b so buffered writes to that TLS socket still flush."""
    import ssl as _ssl

    class _ErrorSendPeer:
        def __init__(self, incoming: bytes, *, send_zero: bool = False) -> None:
            self._in = bytearray(incoming)
            self._out = bytearray()
            self._send_zero = send_zero
            self.closed = False

        def setblocking(self, flag: bool) -> None:
            pass

        def recv(self, n: int) -> bytes:
            if not self._in:
                return b""
            chunk = bytes(self._in[:n])
            del self._in[: len(chunk)]
            return chunk

        def send(self, data: bytes | bytearray) -> int:
            if self._send_zero:
                return 0
            raise ConnectionResetError("peer send failed")

        def shutdown(self, how: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    class _TlsWantWriteThenFlushPeer:
        def __init__(self, incoming: bytes) -> None:
            self._in = bytearray(incoming)
            self._out = bytearray()
            self.closed = False
            self._recv_count = 0

        def setblocking(self, flag: bool) -> None:
            pass

        def pending(self) -> int:
            return 0

        def recv(self, n: int) -> bytes:
            self._recv_count += 1
            if self._recv_count == 1:
                chunk = bytes(self._in[:n])
                del self._in[: len(chunk)]
                return chunk
            if self._recv_count == 2:
                raise _ssl.SSLWantWriteError("tls renegotiate write needed")
            return b""

        def send(self, data: bytes | bytearray) -> int:
            self._out.extend(data)
            return len(data)

        def shutdown(self, how: int) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    orig_select = select.select

    def _run_pair(sock_a, sock_b):
        # Gate sock_a.send() on the first iteration so sock_b hits SSLWantWriteError first
        # (setting recv_wants_write_b=True), then let sock_a.send() fail while buf_to_b still has data.
        step = {"n": 0}

        def _staged_select(rlist, wlist, xlist, timeout=None):
            step["n"] += 1
            if step["n"] == 1:
                return list(rlist), [], []
            if step["n"] == 2:
                # Only trigger recv on the TLS peer so it raises SSLWantWriteError before peer send errors.
                tls_sock = sock_b if isinstance(sock_b, _TlsWantWriteThenFlushPeer) else sock_a
                return ([tls_sock] if tls_sock in rlist else list(rlist)), [], []
            return list(rlist), list(wlist), []

        select.select = _staged_select
        try:
            pipeline_mod._relay(sock_a, sock_b, idle_timeout=2.0)
        finally:
            select.select = orig_select

    # Direction 1: sock_b is TLS (recv_wants_write_b leaked on sock_a.send error/0) -> buf_to_b must still flush
    for send_zero in (False, True):
        a = _ErrorSendPeer(b"MUST_REACH_B", send_zero=send_zero)
        b = _TlsWantWriteThenFlushPeer(b"FROM_B")
        _run_pair(a, b)
        assert bytes(b._out) == b"MUST_REACH_B"
        assert a.closed and b.closed

    # Direction 2 (symmetric): sock_a is TLS (recv_wants_write_a leaked on sock_b.send error/0) -> buf_to_a must still flush
    for send_zero in (False, True):
        a = _TlsWantWriteThenFlushPeer(b"FROM_A")
        b = _ErrorSendPeer(b"MUST_REACH_A", send_zero=send_zero)
        _run_pair(a, b)
        assert bytes(a._out) == b"MUST_REACH_A"
        assert a.closed and b.closed


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_workflow_scope_guard_and_checkpoint_hardening() -> None:
    wf_dir = ROOT / ".claude" / "workflows"
    node_script = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const wfDir = process.argv[1];

async function runWorkflow(file, args, mocks) {
  const raw = fs.readFileSync(path.join(wfDir, file), 'utf8');
  const body = raw.replace(/^export\s+(const|let|var|function|async\s+function)\b/gm, '$1');
  const script = new vm.Script('(async function __wf__(args, context) {\n' + body + '\n})', { filename: file });
  const sandbox = {
    console,
    phase: mocks.phase || (() => {}),
    agent: mocks.agent || (async () => '{}'),
    parallel: mocks.parallel || (async fns => Promise.all(fns.map(fn => fn()))),
    workflow: mocks.workflow || (async () => ({})),
  };
  const fn = script.runInNewContext(sandbox);
  return await fn(args, {});
}

(async () => {
  // 1) ctf-full-pipeline.js drops third-party domains outside target scope
  {
    let seenDosTargets = null;
    let seenVulnTargets = null;
    await runWorkflow(
      'ctf-full-pipeline.js',
      { domain: 'https://Target.Example.Test:8443/login', skipVerify: true },
      {
        agent: async (prompt, opts) => {
          if (opts.label === '数据提取') {
            return JSON.stringify({
              subdomains: ['api', 'app.target.example.test', 'cloudflare.com', 'evil.example.test.attacker.net'],
              targets: [
                { host: 'admin.target.example.test', type: 'web' },
                { host: 'github.com', type: 'web' },
                { host: 'bad host;id', type: 'web' },
              ],
              tech_stack: {},
            });
          }
          return 'summary';
        },
        workflow: async (name, wArgs) => {
          if (name === 'ctf-asset-discovery') return { synthesis: 'recon' };
          if (name === 'ctf-dos-assessment') {
            seenDosTargets = wArgs.targets;
            return { synthesis: 'dos' };
          }
          if (name === 'ctf-vuln-discovery') {
            seenVulnTargets = wArgs.subdomains;
            return { synthesis: 'vuln' };
          }
          return {};
        },
      },
    );
    assert.deepStrictEqual(Array.from(seenDosTargets, t => t.host), ['admin.target.example.test']);
    assert.deepStrictEqual(Array.from(seenVulnTargets), ['api.target.example.test', 'app.target.example.test']);
  }

  // 2) ctf-24h-round.js handles object loop_status AND rejects out-of-scope LLM manifest paths
  {
    const resDone = await runWorkflow(
      'ctf-24h-round.js',
      { target: 'http://demo.test', caseName: 'demo', execute: false },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'checkpoint') {
            return JSON.stringify({
              manifest: '../../.git/config',
              loop_status: { status: 'DONE', reason: 'flag captured' },
            });
          }
          throw new Error('should have short-circuited on DONE object loop_status');
        },
        workflow: async () => {
          throw new Error('should not invoke attack router when DONE');
        },
      },
    );
    assert.strictEqual(resDone.autopilot, null);
    assert.strictEqual(resDone.attackRound, null);
    assert.strictEqual(resDone.manifest, 'cases/demo/ai_manifest.json');
    assert.ok(resDone.final.includes('STATUS: DONE'));
    assert.ok(resDone.final.includes('(short-circuited)'));
  }

  // 3) ctf-24h-fleet.js deduplicates colliding caseName values across targets
  {
    const seenCases = [];
    await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://same.test/a', 'https://same.test/a'], fleetName: 'dup' },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'fleet-plan') {
            return JSON.stringify({
              targets: [
                { target: 'http://same.test/a', caseName: 'dup-same', enabled: true },
                { target: 'https://same.test/a', caseName: 'dup-same', enabled: true },
              ],
            });
          }
          return 'STATUS: DONE\nFLEET: dup\nTARGETS: 2\nREPORT: r\nNEXT: none';
        },
        workflow: async (name, wArgs) => {
          seenCases.push(wArgs.caseName);
          return { final: 'STATUS: DONE' };
        },
      },
    );
    assert.deepStrictEqual(seenCases, ['dup-same', 'dup-same-2']);
  }

  // 4) ctf-attack-router.js rejects unknown built-in workerIds
  {
    let threw = false;
    try {
      await runWorkflow(
        'ctf-attack-router.js',
        { target: 'http://demo.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', workerIds: ['../../evil'] },
        {},
      );
    } catch (e) {
      threw = /recognized built-in workerIds/.test(String(e.message || e));
    }
    assert.strictEqual(threw, true);
  }

  console.log('P0_WORKFLOW_CHECKS_PASSED');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [NODE_BIN, "-e", node_script, str(wf_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "P0_WORKFLOW_CHECKS_PASSED" in proc.stdout


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_scan_re_tools_natural_version_sort_and_ps1_param_guards(tmp_path: Path) -> None:
    scan_ps1 = ROOT / "tools" / "scan-re-tools.ps1"
    frida_ps1 = ROOT / "scripts" / "android" / "install_frida_server.ps1"
    new_chal_ps1 = ROOT / "scripts" / "ctf-website" / "ctf_new_challenge.ps1"

    # Build synthetic versioned dirs to verify 3.10.3 beats 3.9.11 and 12.2 beats 12.1.2
    for rel in (
        "tools/common/apache-maven-3.9.11/bin/mvn.cmd",
        "tools/common/apache-maven-3.10.3/bin/mvn.cmd",
        "tools/common/ghidra_12.1.2_PUBLIC/ghidraRun.bat",
        "tools/common/ghidra_12.2_PUBLIC/ghidraRun.bat",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("rem stub\n", encoding="ascii")

    runner = tmp_path / "verify_ps1_fixes.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                f"$scanSrc = Get-Content -LiteralPath '{scan_ps1}' -Raw",
                "$m1 = [regex]::Match($scanSrc, '(?s)function Get-NaturalSortKey \\{.*?\\r?\\n\\}')",
                "$m2 = [regex]::Match($scanSrc, '(?s)function Get-FileVersion \\{.*?\\r?\\n\\}')",
                "$m3 = [regex]::Match($scanSrc, '(?s)function Resolve-ToolPath \\{.*?\\r?\\n\\}')",
                "Invoke-Expression $m1.Value; Invoke-Expression $m2.Value; Invoke-Expression $m3.Value",
                f"$mvn = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{tmp_path}\\tools\\common\\apache-maven-*\\bin\\mvn.cmd'); Commands = @() }})",
                "if ($mvn.Path -notlike '*apache-maven-3.10.3*') { throw \"wrong maven picked: $($mvn.Path)\" }",
                f"$gh = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{tmp_path}\\tools\\common\\ghidra_*_PUBLIC\\ghidraRun.bat'); Commands = @() }})",
                "if ($gh.Path -notlike '*ghidra_12.2_PUBLIC*') { throw \"wrong ghidra picked: $($gh.Path)\" }",
                # install_frida_server.ps1 rejects bad serial and '/' remote path before touching adb
                "$failedBadSerial = $false",
                f"try {{ & '{frida_ps1}' -Serial '-s evil' }} catch {{ $failedBadSerial = $true }}",
                "if (-not $failedBadSerial) { throw 'expected bad serial to fail' }",
                "$failedRootPath = $false",
                f"try {{ & '{frida_ps1}' -RemotePath '/' }} catch {{ $failedRootPath = $true }}",
                "if (-not $failedRootPath) { throw 'expected root RemotePath to fail' }",
                # ctf_new_challenge.ps1 rejects traversal board
                "$failedBadBoard = $false",
                f"try {{ & '{new_chal_ps1}' -Name 'demo' -Board '..\\..\\evil' -Root '{tmp_path}' }} catch {{ $failedBadBoard = $true }}",
                "if (-not $failedBadBoard) { throw 'expected bad board to fail' }",
                "Write-Output 'PS1_P0_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "PS1_P0_OK" in proc.stdout
