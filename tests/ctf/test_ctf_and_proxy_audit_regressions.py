"""Regression tests for post-9ded50a CTF pipeline and proxy tool audit fixes."""

from __future__ import annotations

import argparse
import json
import sys

import pytest

from conftest import ROOT, load_script_module
from reverselab_mcp.tools import mcp_update

CTF_DIR = str(ROOT / "scripts" / "ctf-website")
if CTF_DIR not in sys.path:
    sys.path.insert(0, CTF_DIR)


def test_mitmproxy_capture_template_and_modify_gen_rule(tmp_path):
    mod = load_script_module("tools/mitmproxy_capture/mitmproxy_capture.py", "mitm_cap_audit_test")
    rendered = mod.ADDON_TEMPLATE.format(
        save_path=str(tmp_path / "out.json"),
        filter_host="",
        collect_body=False,
        max_body=1024,
    )
    compile(rendered, "capture_addon.py", "exec")
    assert "if COLLECT_BODY else" in rendered

    replay_rendered = mod.REPLAY_ADDON.format(
        flows_json=json.dumps([{"method": "GET", "host": "example.com", "ok": True, "err": None}]),
        target="https://staging.example.com:8443",
    )
    compile(replay_rendered, "replay_addon.py", "exec")
    assert "ctx.master.shutdown()" in replay_rendered

    out_rule = tmp_path / "custom_rule.py"
    rc = mod.cmd_modify(argparse.Namespace(rule="base", gen_rule=str(out_rule), port=8080, timeout=0, listen_host="127.0.0.1"))
    assert rc == 0
    assert out_rule.is_file()


def test_proxy_pool_urlsplit_handler_and_raw_source():
    mod = load_script_module("tools/proxy_pool/proxy_pool.py", "proxy_pool_audit_test")
    p = mod.Proxy(url="http://user:pass@127.0.0.1:8888")
    assert p.protocol == "http" and p.host == "127.0.0.1" and p.port == 8888
    handler = mod._urllib_proxy_handler(p)
    assert "http" in handler.proxies and "https" in handler.proxies

    socks = mod.Proxy(url="socks5://127.0.0.1:1080")
    with pytest.raises(ValueError, match="does not support socks5"):
        mod._urllib_proxy_handler(socks)



def test_ctf_loop_status_rejected_and_flag_evidence():
    import ctf_loop_status

    assert "rejected" in ctf_loop_status.TERMINAL_HYPOTHESIS_STATES
    assert "confirmed" in ctf_loop_status.TERMINAL_HYPOTHESIS_STATES
    assert ctf_loop_status.has_flag_evidence(
        {"evidence": [{"type": "note", "status": "rejected", "detail": "flag{fake_false_positive}"}]}
    ) is False
    assert ctf_loop_status.has_flag_evidence(
        {"evidence": [{"type": "note", "detail": "DASCTF{real_flag_value}"}]}
    ) is True
    assert ctf_loop_status.has_flag_evidence({"evidence": [123, None]}) is False


def test_ctf_ai_next_does_not_mark_skipped_completed():
    import ctf_ai_next

    manifest = {
        "autopilot": {
            "rounds": [
                {
                    "execute": True,
                    "actions": [
                        {
                            "action": "Run fingerprint-to-CVE graph and chain pipeline",
                            "execution": {"status": "skipped", "reason": "fingerprints.json is missing"},
                        }
                    ],
                }
            ]
        }
    }
    completed_actions, _cmds, _has = ctf_ai_next._completed_history(manifest)
    assert "Run fingerprint-to-CVE graph and chain pipeline" not in completed_actions


def test_ctf_attack_executor_rejects_non_http_and_third_party_scripts(tmp_path, monkeypatch):
    import ctf_attack_executor

    res = ctf_attack_executor.request_url("file:///etc/passwd")
    assert res["status"] == 0 and "unsupported URL scheme" in res["error"]

    manifest_path = tmp_path / "ai_manifest.json"
    manifest = {
        "case": "js-origin",
        "target": {"url": "http://target.invalid/"},
        "paths": {"exports": str(tmp_path / "exports")},
        "parsed": {
            "scripts": [
                "https://cdn.thirdparty.invalid/jquery.js",
                "http://target.invalid/static/app.js",
            ]
        },
        "evidence": [],
        "next_round_focus": [],
    }
    seen: list[str] = []
    monkeypatch.setattr(
        ctf_attack_executor,
        "request_url",
        lambda u, **kw: (seen.append(u) or {"status": 200, "body_text": "", "body_size": 0, "error": ""}),
    )
    ctf_attack_executor.inspect_javascript(manifest, manifest_path, limit=10)
    assert seen == ["http://target.invalid/static/app.js"]



def test_ctf_scripts_reject_non_http_schemes_and_catalog_rejects_traversal():
    http_probe_mod = load_script_module("scripts/ctf-website/http_probe.py", "http_probe_test")
    cve_lookup_mod = load_script_module("scripts/ctf-website/cve_lookup.py", "cve_lookup_test")
    fp_mod = load_script_module("scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_test")
    cat_mod = load_script_module("scripts/misc/gen_mcp_tool_catalog.py", "gen_catalog_test")

    res = http_probe_mod.probe("file:///etc/passwd")
    assert res["ok"] is False and "unsupported URL scheme" in res["error"]
    with pytest.raises(ValueError, match="unsupported URL scheme"):
        cve_lookup_mod.fetch_json("file:///etc/passwd")
    with pytest.raises(ValueError, match="unsupported URL scheme"):
        fp_mod.fetch_json("file:///etc/passwd")
    with pytest.raises(ValueError, match="unsafe MCP tool name"):
        cat_mod._tool_filename({"name": "../escape"})
    assert mcp_update._strip_pypi_spec("mcp[cli]>=1.2.0") == "mcp"


def test_ctf_ai_next_and_loop_status_survive_null_and_wrong_typed_fields():
    import ctf_ai_next
    import ctf_loop_status

    malformed = {
        "parsed": None,
        "baseline": None,
        "target": None,
        "paths": None,
        "autopilot": "bad",
        "evidence": "bad",
        "hypotheses": None,
        "dead_ends": 42,
        "next_actions": "bad",
        "next_round_focus": None,
        "attack_paths": 123,
    }
    planned = ctf_ai_next.plan(malformed)
    assert isinstance(planned["actions"], list)
    status = ctf_loop_status.evaluate_manifest(malformed)
    assert status["status"] == "CONTINUE"


def test_batch26_ctf_scripts_validation_and_malformed_state_resilience(tmp_path, monkeypatch):
    import urllib.error
    import urllib.request

    import ctf_attack_executor
    import ctf_autopilot
    import ctf_intake
    import cve_lookup
    import http_probe

    # http_probe rejects non-positive / bool / NaN timeout and CR/LF method
    for bad_timeout in (0, False, float("nan")):
        res = http_probe.probe("http://example.invalid/", timeout=bad_timeout)
        assert res["ok"] is False and "timeout" in res["error"]
    bad_method = http_probe.probe("http://example.invalid/", method="GET\r\nX-Inject: 1")
    assert bad_method["ok"] is False and "invalid HTTP method" in bad_method["error"]

    # ctf_intake reserved-name slugging, timeout validation, and pre-urljoin redirect checks
    assert ctf_intake.slugify("CON") == "case-con"
    with pytest.raises(ValueError, match="timeout"):
        ctf_intake.fetch("http://example.invalid/", timeout=0)
    intake_handler = ctf_intake._SameOriginRedirectHandler("http://example.invalid/")
    req = urllib.request.Request("http://example.invalid/start")
    for bad_loc in ("http://", "http://example.invalid/\r\nX: 1"):
        with pytest.raises(urllib.error.URLError):
            intake_handler.redirect_request(req, None, 302, "Found", {}, bad_loc)

    # ctf_attack_executor timeout/max_body guards, pre-urljoin redirect checks, negative limit, malformed manifest
    assert "timeout" in ctf_attack_executor.request_url("http://example.invalid/", timeout=0)["error"]
    assert "timeout" in ctf_attack_executor.request_url("http://example.invalid/", timeout=False)["error"]
    assert "max_body" in ctf_attack_executor.request_url("http://example.invalid/", max_body=-1)["error"]
    assert "max_body" in ctf_attack_executor.request_url("http://example.invalid/", max_body=True)["error"]
    exec_handler = ctf_attack_executor._SameOriginRedirectHandler("http://example.invalid/")
    with pytest.raises(urllib.error.URLError):
        exec_handler.redirect_request(req, None, 302, "Found", {}, "http://")

    manifest_path = tmp_path / "ai_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "case": "bad-state",
                "target": None,
                "parsed": "bad",
                "paths": {"exports": str(tmp_path / "exports")},
                "evidence": "bad",
                "next_round_focus": None,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(ctf_attack_executor, "request_url", lambda *a, **kw: pytest.fail("unexpected request"))
    exec_res = ctf_attack_executor.execute(
        manifest_path,
        ["routes", "javascript", "ssrf", "open_redirect", "lfi", "xss"],
        limit=-1,
        origin="https://origin.invalid",
        ssrf_targets=["http://127.0.0.1/"],
        redirect_host="redirect.invalid",
        lfi_payloads=["../etc/passwd"],
        write=False,
    )
    assert len(exec_res["results"]) == 6

    # ctf_autopilot repairs malformed manifest shape, rejects bad timeout, survives non-dict autopilot
    broken = {
        "target": "bad",
        "paths": None,
        "baseline": 123,
        "parsed": [],
        "loop_status": "bad",
        "hypotheses": "bad",
        "next_actions": {},
        "next_round_focus": 1,
        "attack_paths": "bad",
        "evidence": "bad",
        "dead_ends": None,
        "autopilot": "bad",
    }
    ctf_autopilot.ensure_manifest_shape(broken, manifest_path)
    assert isinstance(broken["paths"], dict) and isinstance(broken["evidence"], list)
    with pytest.raises(ValueError, match="timeout"):
        ctf_autopilot.run_command([sys.executable, "-c", "pass"], timeout=0)
    ctf_autopilot.update_autopilot_state(
        broken,
        round_record={"round_id": "R-1", "started_at": "2026-01-01T00:00:00Z", "execute": False, "actions": []},
        max_rounds=1,
        execute=False,
    )
    assert isinstance(broken["autopilot"], dict)

    # cve_lookup survives malformed NVD/EPSS/KEV shapes and rejects non-positive timeout
    with pytest.raises(ValueError, match="timeout"):
        cve_lookup.fetch_json("http://example.invalid/", timeout=0)
    monkeypatch.setattr(cve_lookup, "load_kev_catalog", lambda **kw: {"vulnerabilities": ["bad", None]})
    assert cve_lookup.kev_lookup("CVE-2026-0001")["count"] == 0
    summary = cve_lookup.summarize(
        "CVE-2026-0001",
        {"vulnerabilities": [{"cve": {"descriptions": ["bad"], "references": "bad", "metrics": []}}]},
        {"data": ["bad"]},
        {"count": 0},
    )
    assert summary["description"] == "" and summary["references"] == [] and summary["epss"] == {}


def test_payment_lost_update_quota_delta_rejects_bool():
    pytest.importorskip("requests")
    mod = load_script_module("scripts/ctf-website/payment_lost_update_probe.py", "lost_update_test")
    assert mod.quota_delta({"quota": True}, {"quota": 10}) is None
    assert mod.quota_delta({"quota": 10}, {"quota": False}) is None
    assert mod.quota_delta({"quota": 10}, {"quota": 6}) == -4


