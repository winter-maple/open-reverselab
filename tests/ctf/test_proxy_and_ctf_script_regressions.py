"""Regression tests for proxy TLS, merge_sources, mitmproxy, and CTF/Android script fixes."""

from __future__ import annotations

import argparse
import io
import json
import ssl
import sys
import types
import urllib.error
import urllib.request

import pytest

from conftest import ROOT, load_script_module


def test_proxy_pool_tls_default_verify_and_file_bounds(tmp_path, monkeypatch):
    pp = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_p2_test")
    tp = load_script_module("tools/proxy_pool/test_proxy.py", "test_proxy_p2_test")

    # Default SSL context verifies certificates
    assert pp._ssl_context().verify_mode == ssl.CERT_REQUIRED
    assert pp._ssl_context().check_hostname is True
    assert tp._ssl_context().verify_mode == ssl.CERT_REQUIRED
    assert tp._ssl_context(verify=False).verify_mode == ssl.CERT_NONE

    # SOCKS client passes verify=True by default
    recorded: dict[str, object] = {}

    class _FakeResp:
        text = '{"origin": "198.51.100.9"}'
        headers = {"Content-Type": "application/json"}

        def raise_for_status(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, **kwargs: object) -> None:
            recorded.update(kwargs)

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def get(self, url: str, headers: dict | None = None) -> _FakeResp:
            return _FakeResp()

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FakeClient  # type: ignore[attr-defined]
    fake_socksio = types.ModuleType("socksio")
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setitem(sys.modules, "socksio", fake_socksio)

    pp._validate_socks_proxy(pp.Proxy(url="socks5://127.0.0.1:1080"), "https://httpbin.org/ip", 5.0)
    assert recorded["verify"] is True

    # fetch_file_source rejects traversal outside ROOT and oversized files
    monkeypatch.setattr(pp, "ROOT", tmp_path)
    outside = tmp_path.parent / "escaped_proxies.txt"
    outside.write_text("http://127.0.0.1:8080\n", encoding="utf-8")
    try:
        assert pp.fetch_file_source({"id": "esc", "path": "../escaped_proxies.txt"}) == []
    finally:
        outside.unlink(missing_ok=True)

    big = tmp_path / "big.txt"
    big.write_text("http://127.0.0.1:8080\n", encoding="utf-8")
    monkeypatch.setattr(pp, "MAX_SOURCE_BYTES", 5)
    assert pp.fetch_file_source({"id": "big", "path": "big.txt"}) == []


def test_merge_sources_no_dedup_and_empty_ids(tmp_path):
    ms = load_script_module("tools/proxy_pool/merge_sources.py", "merge_sources_p2_test")
    f1 = tmp_path / "a.json"
    f2 = tmp_path / "b.json"
    out = tmp_path / "merged.json"
    f1.write_text(
        json.dumps({"sources": [{"id": "s1", "type": "inline"}, {"type": "inline", "proxies": ["1.1.1.1:80"]}]}),
        encoding="utf-8",
    )
    f2.write_text(
        json.dumps({"sources": [{"id": "s1", "type": "inline"}, {"id": "", "type": "inline", "proxies": ["2.2.2.2:80"]}]}),
        encoding="utf-8",
    )

    assert ms.main([str(f1), str(f2), "-o", str(out)]) == 0
    merged = json.loads(out.read_text(encoding="utf-8"))
    # Named duplicate s1 deduped, but both empty-id sources preserved
    assert len(merged["sources"]) == 3

    out2 = tmp_path / "merged_no_dedup.json"
    assert ms.main([str(f1), str(f2), "--no-dedup", "-o", str(out2)]) == 0
    merged2 = json.loads(out2.read_text(encoding="utf-8"))
    assert len(merged2["sources"]) == 4


def test_mitmproxy_capture_replay_http_error_and_craft_zero_false(monkeypatch, capsys):
    mitm = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_p2_test")
    sent_bodies: list[bytes | None] = []
    seen_verify_modes: list[int] = []

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 15):
            sent_bodies.append(req.data)
            raise urllib.error.HTTPError(
                req.full_url,
                403,
                "Forbidden",
                hdrs={"X-Test": "denied"},  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"detail":"forbidden"}'),
            )

    def _fake_build_opener(*handlers):
        for h in handlers:
            if isinstance(h, urllib.request.HTTPSHandler):
                seen_verify_modes.append(h._context.verify_mode)
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)

    # _replay_direct verifies TLS by default and preserves 403 status/body/headers
    args = argparse.Namespace(target="", timeout=5, max_body=1024, no_verify=False)
    rc = mitm._replay_direct([{"method": "GET", "url": "https://example.test/admin"}], args)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert seen_verify_modes[-1] == ssl.CERT_REQUIRED
    assert payload["results"][0]["status"] == 403
    assert payload["results"][0]["headers"]["X-Test"] == "denied"
    assert "forbidden" in payload["results"][0]["body_preview"]

    # craft preserves JSON 0 and false payloads
    sent_bodies.clear()
    rc2 = mitm.main(
        [
            "craft",
            "-d",
            json.dumps(
                [
                    {"url": "https://example.test/zero", "method": "POST", "body": 0},
                    {"url": "https://example.test/false", "method": "POST", "body": False},
                ]
            ),
        ]
    )
    assert rc2 == 0
    capsys.readouterr()
    assert sent_bodies == [b"0", b"false"]


def test_ctf_autopilot_loop_stops_on_idle_streak_and_executor_guards(tmp_path, monkeypatch, capsys):
    ctf_dir = str(ROOT / "scripts" / "ctf-website")
    if ctf_dir not in sys.path:
        sys.path.insert(0, ctf_dir)
    import ctf_attack_executor
    import ctf_autopilot
    import http_probe
    import kb_router

    # is_same_origin compares scheme as well as netloc
    assert ctf_attack_executor.is_same_origin("https://example.test/a", "http://example.test/b") is False
    assert ctf_attack_executor.is_same_origin("https://example.test/a", "https://example.test/b") is True

    # Open redirect checks actual Location hostname, not query/path substring echo
    assert ctf_attack_executor._location_targets_host("https://target.test/login?next=redirect.invalid", "redirect.invalid") is False
    assert ctf_attack_executor._location_targets_host("https://redirect.invalid/path", "redirect.invalid") is True
    assert ctf_attack_executor._location_targets_host("//redirect.invalid/path", "redirect.invalid") is True

    # Negative --limit rejected by CLI parser
    with pytest.raises(SystemExit) as exc_info:
        ctf_attack_executor.main([str(tmp_path / "m.json"), "--probe", "routes", "--limit", "-1"])
    assert exc_info.value.code == 2

    # ctf_autopilot run_loop stops with no_executable_actions on consecutive idle rounds
    manifest_path = tmp_path / "ai_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "case": "idle-loop",
                "target": {"url": "http://example.test/"},
                "paths": {
                    "case": str(tmp_path),
                    "exports": str(tmp_path / "exports"),
                    "reports": str(tmp_path / "reports"),
                },
                "baseline": {"status": 200, "headers": {}},
                "parsed": {"links": [], "scripts": [], "forms": []},
                "evidence": [],
                "dead_ends": [],
                "loop_status": {"status": "CONTINUE"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        ctf_autopilot.ctf_ai_next,
        "plan",
        lambda m, p: {"action_count": 1, "actions": [{"action": "Manual deep review", "priority": "P1", "why": "test"}]},
    )
    loop_res = ctf_autopilot.run_loop(
        manifest_path,
        max_rounds=5,
        max_actions=2,
        interval_seconds=0,
        execute=True,
        no_network_cve=True,
        command_timeout=30,
    )
    assert loop_res["stop_reason"] == "no_executable_actions"
    # Round 1 populates next_actions/next_round_focus; rounds 2 & 3 have 0 executed actions & identical state.
    assert loop_res["round_count"] == 3

    # http_probe CLI returns non-zero on failure
    assert http_probe.main(["file:///etc/passwd"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # kb_router --list --json returns valid JSON
    assert kb_router.main(["--list", "--json"]) == 0
    kb_list = json.loads(capsys.readouterr().out)
    assert kb_list["healthy"] >= 5
    assert any(b["board"] == "ctf-website" for b in kb_list["boards"])



def test_android_dex_repair_apk_repack_and_mitmproxy_p1_fixes(tmp_path, monkeypatch, capsys):
    import hashlib
    import struct
    import subprocess
    import zipfile
    import zlib

    # 1. repair_dex_header enforces >=112 bytes and syncs file_size before hashing
    dex_repair = load_script_module("scripts/android/repair_dex_header.py", "repair_dex_p1_test")
    short_dex = tmp_path / "short.dex"
    short_dex.write_bytes(b"dex\n035\x00" + b"\x00" * 40)
    with pytest.raises(ValueError, match="112 bytes"):
        dex_repair.repair_dex_header(short_dex)

    bad_ver_dex = tmp_path / "bad_ver.dex"
    bad_ver_dex.write_bytes(b"dex\nXXXX" + b"\x00" * 120)
    with pytest.raises(ValueError, match="magic"):
        dex_repair.repair_dex_header(bad_ver_dex)

    valid_dex = tmp_path / "sample.dex"
    raw_dex = bytearray(b"dex\n035\x00" + b"\x00" * 120)
    struct.pack_into("<I", raw_dex, 32, 9999)  # wrong stale file_size
    valid_dex.write_bytes(bytes(raw_dex))
    monkeypatch.setattr(sys, "argv", ["repair_dex_header.py", str(valid_dex)])
    dex_repair.main()
    dex_json = json.loads(capsys.readouterr().out)
    repaired = valid_dex.read_bytes()
    assert struct.unpack_from("<I", repaired, 32)[0] == len(repaired)
    assert dex_json["sha1"] == hashlib.sha1(repaired[32:]).hexdigest()
    assert int(dex_json["adler32_le"], 16) == (zlib.adler32(repaired[12:]) & 0xFFFFFFFF)

    # 2. repack_apk_entries rejects traversal names, preserves ZipInfo extra/compress_type, strips stale v1 sigs, and deduplicates
    apk_repack = load_script_module("scripts/android/repack_apk_entries.py", "repack_apk_p1_test")
    src_apk = tmp_path / "app.apk"
    valid_extra = b"\x35\xd9\x04\x00ABCD"
    with zipfile.ZipFile(src_apk, "w") as zf:
        zi = zipfile.ZipInfo("classes.dex")
        zi.compress_type = zipfile.ZIP_STORED
        zi.extra = valid_extra
        zi.comment = b"aligned"
        zf.writestr(zi, b"OLD_DEX")
        zf.writestr("META-INF/CERT.SF", b"sig")
        zf.writestr("META-INF/CERT.RSA", b"rsa")
        zf.writestr("META-INF/services/demo.Service", b"impl.Demo")

    repl = tmp_path / "new.dex"
    repl.write_bytes(b"NEW_DEX")
    with pytest.raises(ValueError, match="Invalid zip entry name"):
        apk_repack.parse_mapping([f"../evil.dex={repl}"])

    good_out = tmp_path / "patched.apk"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "repack_apk_entries.py",
            str(src_apk),
            str(good_out),
            "--backup",
            "--entry",
            f"classes.dex={repl}",
            "--entry",
            f"assets/extra.bin={repl}",
        ],
    )
    apk_repack.main()
    repack_json = json.loads(capsys.readouterr().out)
    assert repack_json["entries"] == ["assets/extra.bin", "classes.dex"]
    assert good_out.with_suffix(".apk.bak").is_file()
    with zipfile.ZipFile(good_out, "r") as zf:
        names = zf.namelist()
        assert names.count("classes.dex") == 1
        assert "META-INF/CERT.SF" not in names
        assert "META-INF/CERT.RSA" not in names
        assert "META-INF/services/demo.Service" in names
        assert zf.read("classes.dex") == b"NEW_DEX"
        info = zf.getinfo("classes.dex")
        assert info.compress_type == zipfile.ZIP_STORED
        assert info.extra == valid_extra
        assert info.comment == b"aligned"
        assert zf.read("assets/extra.bin") == b"NEW_DEX"

    # 3. mitmproxy_capture cmd_status handles timeout & non-zero exit cleanly
    mitm = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_p1_status_test")

    def _timeout_run(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="mitmdump", timeout=10)

    monkeypatch.setattr(mitm.subprocess, "run", _timeout_run)
    assert mitm.cmd_status(argparse.Namespace()) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    monkeypatch.setattr(
        mitm.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(["mitmdump"], 2, stdout="", stderr="broken binary"),
    )
    assert mitm.cmd_status(argparse.Namespace()) == 1
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["ok"] is False and "broken binary" in status_out["error"]

    # 4. capture_addon ModifyAddon skips invalid regex rules safely
    fake_mitmproxy = types.ModuleType("mitmproxy")
    fake_mitmproxy.http = types.SimpleNamespace(HTTPFlow=object)  # type: ignore[attr-defined]
    fake_mitmproxy.ctx = types.SimpleNamespace(  # type: ignore[attr-defined]
        log=types.SimpleNamespace(info=lambda *_a: None, warn=lambda *_a: None)
    )
    monkeypatch.setitem(sys.modules, "mitmproxy", fake_mitmproxy)
    addon_mod = load_script_module("tools/mitmproxy_capture/capture_addon.py", "capture_addon_p1_test")
    mod_addon = addon_mod.ModifyAddon()
    fake_flow = types.SimpleNamespace(request=types.SimpleNamespace(pretty_host="example.test", path="/api"))
    assert mod_addon._match_rule(fake_flow, {"host_pattern": "[unclosed", "path_pattern": ".*"}) is False


def test_merge_sources_default_test_url_and_cve_kev_cache(tmp_path, monkeypatch):
    ms = load_script_module("tools/proxy_pool/merge_sources.py", "merge_sources_default_url_test")
    src = tmp_path / "src.json"
    out = tmp_path / "merged.json"
    src.write_text(json.dumps({"sources": [{"id": "a", "type": "inline"}]}), encoding="utf-8")
    assert ms.main([str(src), "-o", str(out)]) == 0
    merged = json.loads(out.read_text(encoding="utf-8"))
    assert merged["test_url"].startswith("https://")

    cve_mod = load_script_module("scripts/ctf-website/cve_lookup.py", "cve_lookup_cache_test")
    fetches: list[str] = []

    def _fake_fetch(url: str, timeout: float = 20.0, extra_headers=None):
        fetches.append(url)
        return {
            "catalogVersion": "2026.01.01",
            "dateReleased": "2026-01-01",
            "vulnerabilities": [{"cveID": "CVE-2024-36401"}],
        }

    monkeypatch.setattr(cve_mod, "fetch_json", _fake_fetch)
    cache_file = tmp_path / ".kev_cache.json"
    first = cve_mod.kev_lookup("CVE-2024-36401", cache_path=cache_file, cache_ttl=3600)
    second = cve_mod.kev_lookup("CVE-2024-36401", cache_path=cache_file, cache_ttl=3600)
    assert first["count"] == 1 and second["count"] == 1
    assert len(fetches) == 1
    assert cache_file.is_file()

    # Modest positive mtime skew (e.g. Windows NTFS tick vs time.time()) must still hit cache
    import os
    import time

    future = time.time() + 1.0
    os.utime(cache_file, (future, future))
    third = cve_mod.kev_lookup("CVE-2024-36401", cache_path=cache_file, cache_ttl=3600)
    assert third["count"] == 1
    assert len(fetches) == 1

    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert cve_mod.nvd_rate_limit_delay() >= 6.0
    monkeypatch.setenv("NVD_API_KEY", "test-key")
    assert cve_mod.nvd_rate_limit_delay() < 1.0


def test_merge_sources_and_pipeline_malformed_configs_and_test_guards(
    tmp_path, monkeypatch, capsys
):
    import socket

    ms = load_script_module("tools/proxy_pool/merge_sources.py", "merge_sources_b23_test")
    bad_cfg = tmp_path / "bad.json"
    good_cfg = tmp_path / "good.json"
    out = tmp_path / "merged.json"
    bad_cfg.write_text("[]", encoding="utf-8")
    good_cfg.write_text(
        json.dumps({"sources": ["not-dict", {"id": "ok", "type": "inline", "proxies": ["http://198.51.100.1:8080"]}]}),
        encoding="utf-8",
    )
    assert ms.main([str(bad_cfg), str(good_cfg), "-o", str(out)]) == 0
    err = capsys.readouterr().err
    assert "->" in err
    assert list(tmp_path.glob("*.tmp")) == []
    merged = json.loads(out.read_text(encoding="utf-8"))
    assert [s["id"] for s in merged["sources"]] == ["ok"]

    pipe = load_script_module("tools/proxy-pipeline/pipeline.py", "pipeline_b23_test")
    list_cfg = tmp_path / "list_cfg.json"
    list_cfg.write_text("[]", encoding="utf-8")
    assert pipe.main(["chain", "--config", str(list_cfg)]) == 1
    assert pipe.main(["route", "--config", str(list_cfg), "--rule", "r1"]) == 1
    capsys.readouterr()

    mixed_cfg = tmp_path / "mixed_cfg.json"
    mixed_cfg.write_text(
        json.dumps(
            {
                "hops": ["bad", {"id": "h1", "enabled": True, "proxy": "http://198.51.100.2:8080"}],
                "rules": ["bad", {"id": "r1", "target": "pool", "pool_state": str(tmp_path / "pool.json")}],
            }
        ),
        encoding="utf-8",
    )
    assert pipe.main(["chain", "--config", str(mixed_cfg)]) == 0
    chain_out = json.loads(capsys.readouterr().out)
    assert chain_out["hops"] == [{"id": "h1", "proxy": "http://198.51.100.2:8080"}]

    bad_pool = tmp_path / "pool.json"
    bad_pool.write_text(json.dumps({"proxies": ["bad", {"latency_ms": True, "url": "http://198.51.100.3:8080"}]}), encoding="utf-8")
    assert pipe.main(["route", "--config", str(mixed_cfg), "--rule", "r1"]) == 1
    capsys.readouterr()

    def _forbid_connect(*args, **kwargs):
        raise AssertionError("socket.create_connection must not be called for invalid port/timeout")

    monkeypatch.setattr(socket, "create_connection", _forbid_connect)
    assert pipe.main(["test", "example.invalid", "--port", "0"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert pipe.main(["test", "example.invalid", "--timeout", "0"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
