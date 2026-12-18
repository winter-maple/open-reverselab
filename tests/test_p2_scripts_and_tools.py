"""Regression tests for P2 shared frontmatter, diagnostic/AI scripts, proxy TLS, mitmproxy, and CTF tooling."""

from __future__ import annotations

import argparse
import io
import json
import ssl
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from conftest import ROOT, load_script_module
from reverselab_core.frontmatter import (
    has_frontmatter,
    parse_frontmatter,
    split_frontmatter,
    strip_frontmatter,
)


# ── 1. Shared frontmatter & doc sync ──


def test_shared_frontmatter_handles_bom_crlf_and_embedded_dashes():
    doc = (
        "\ufeff---\r\n"
        'title: "Alpha --- Beta"\r\n'
        "title_en: 'Single Quoted'\r\n"
        "summary: >\r\n"
        "  Line one with --- inside\r\n"
        "  and line two.\r\n"
        "signals: [jwt, 'sql---i']\r\n"
        "---\r\n"
        "\r\n"
        "# Body Heading\r\n"
    )
    fm_raw, body = split_frontmatter(doc)
    assert fm_raw is not None
    assert "Alpha --- Beta" in fm_raw
    assert body.lstrip().startswith("# Body Heading")
    assert has_frontmatter(doc) is True
    assert strip_frontmatter(doc).startswith("# Body Heading")

    parsed = parse_frontmatter(doc)
    assert parsed["title"] == "Alpha --- Beta"
    assert parsed["title_en"] == "Single Quoted"
    assert "Line one with --- inside" in parsed["summary"]
    assert parsed["signals"] == ["jwt", "sql---i"]


def test_generate_llms_txt_respects_env_url_word_boundary_and_crlf(tmp_path, monkeypatch):
    llms = load_script_module("scripts/misc/generate_llms_txt.py", "llms_p2_test")
    monkeypatch.setenv("VITEPRESS_SITE_URL", "https://mirror.example.org/")

    assert llms._resolve_site_url() == "https://mirror.example.org"
    long_summary = "Reverse engineering workflow for " + ("authentication " * 20)
    truncated = llms._truncate_summary(long_summary, max_len=60)
    assert len(truncated) <= 60
    assert truncated.endswith("…")
    assert not truncated[:-1].endswith("authen")

    assert llms._comparable("Generated: 2026-01-01\r\nhello\r\n") == llms._comparable(
        "Generated: 2026-12-31\nhello\n"
    )
    single_quoted = "---\ntitle: 'Single Title'\n---\n# Heading\n"
    assert llms._get_frontmatter_field(single_quoted, "title") == "Single Title"


def test_sync_generated_docs_check_and_fix_orchestration(tmp_path, monkeypatch, capsys):
    sync_mod = load_script_module("scripts/misc/sync_generated_docs.py", "sync_gen_docs_p2_test")
    calls: list[tuple[str, list[str]]] = []

    def fake_run_step(name: str, cmd: list[str], cwd: Path = ROOT) -> dict:
        calls.append((name, list(cmd)))
        return {"name": name, "cmd": cmd, "ok": True, "returncode": 0, "stdout": "OK", "stderr": ""}

    monkeypatch.setattr(sync_mod, "_run_step", fake_run_step)
    monkeypatch.setattr(
        sync_mod,
        "_check_sidebar_outputs",
        lambda root=ROOT: {"name": "gen_vitepress_sidebar", "ok": True, "returncode": 0, "stdout": "OK", "stderr": ""},
    )

    rc = sync_mod.main(["--check", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "check"
    assert payload["ok"] is True
    assert [s["name"] for s in payload["steps"]] == [
        "sync_kb_index_signals",
        "generate_llms_txt",
        "gen_vitepress_sidebar",
        "check_doc_counts",
    ]
    assert "--check" in calls[0][1]
    assert "--check" in calls[1][1]

    calls.clear()
    rc2 = sync_mod.main(["--fix", "--json"])
    assert rc2 == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["mode"] == "fix"
    assert any(name == "gen_vitepress_sidebar" for name, _ in calls)
    assert any("--fix" in cmd for name, cmd in calls if name == "check_doc_counts")


# ── 2. Diagnostic, archive, junction, and AI scripts ──


def test_prepush_check_json_has_no_text_noise_and_strict_fails_without_uv(monkeypatch, capsys):
    prepush = load_script_module("scripts/misc/prepush_check.py", "prepush_p2_test")
    monkeypatch.setattr(prepush, "build_checks", lambda skip_site: [("demo-ok", [sys.executable, "-c", "pass"], ROOT, 10)])
    monkeypatch.setattr(prepush, "_run", lambda name, cmd, cwd, timeout: {"name": name, "cmd": " ".join(cmd), "code": 0, "seconds": 0.1, "output": ""})
    monkeypatch.setattr(prepush.shutil, "which", lambda exe: None if exe == "uv" else sys.executable)
    monkeypatch.setattr(sys, "argv", ["prepush_check.py", "--skip-site", "--strict", "--json"])

    rc = prepush.main()
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.out)
    assert data["failures"] == 1
    assert any(r["name"] == "uv" and r["code"] == 127 for r in data["results"])
    assert "[ OK ]" not in captured.out
    assert "[SKIP]" not in captured.out


def test_switch_mcp_profile_warns_on_mcp_json_shadow_and_clears(tmp_path, monkeypatch, capsys):
    mod = load_script_module("scripts/misc/switch_mcp_profile.py", "switch_mcp_p2_test")
    mcp_json = tmp_path / ".mcp.json"
    local_file = tmp_path / ".reverselab-local" / "mcp-profile"
    mcp_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "reverse_lab_tools": {
                        "command": "uv",
                        "env": {"REVERSELAB_MCP_PROFILE": "core"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "MCP_JSON", mcp_json)
    monkeypatch.setattr(mod, "LOCAL_PROFILE_FILE", local_file)

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe"])
    assert mod.main() == 0
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert out["shadowed_by_mcp_json"] == "core"
    assert "shadows" in out["warning"]
    assert "REVERSELAB_MCP_PROFILE" in captured.err

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe", "--clear-mcp-json-env"])
    assert mod.main() == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["cleared_mcp_json_env"] is True
    assert "shadowed_by_mcp_json" not in out2
    refreshed = json.loads(mcp_json.read_text(encoding="utf-8"))
    assert "REVERSELAB_MCP_PROFILE" not in refreshed["mcpServers"]["reverse_lab_tools"].get("env", {})


def test_env_snapshot_redacts_at_password_schemeless_proxy_and_all_proxy():
    env_snap = load_script_module("scripts/misc/env_snapshot.py", "env_snapshot_p2_test")
    with_at = env_snap.redact_env_value("https_proxy", "http://user:p@ss@word@proxy.internal:8080")
    assert "p@ss@word" not in with_at
    assert "http://***:***@proxy.internal:8080" in with_at

    schemeless = env_snap.redact_env_value("ALL_PROXY", "alice:s3cr3t@10.0.0.2:1080")
    assert "s3cr3t" not in schemeless
    assert "***:***@10.0.0.2:1080" in schemeless

    for key in ("ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        assert key in env_snap.SAFE_ENV_KEYS
    assert all(label != "adb" for label, _, _ in env_snap.RE_TOOLS)


def test_lab_healthcheck_prunes_dirs_and_compiles_without_pyc(tmp_path):
    hc = load_script_module("scripts/misc/lab_healthcheck.py", "lab_healthcheck_p2_test")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "samples" / "bad").mkdir(parents=True)
    (tmp_path / "tools" / "windows" / "thirdparty").mkdir(parents=True)
    (tmp_path / "tools" / "proxy_pool").mkdir(parents=True)

    good = tmp_path / "scripts" / "ok.py"
    good.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "samples" / "bad" / "py2.py").write_text("print 1\n", encoding="utf-8")
    (tmp_path / "tools" / "windows" / "thirdparty" / "py2.py").write_text("print 2\n", encoding="utf-8")
    (tmp_path / "tools" / "proxy_pool" / "ok2.py").write_text("y = 2\n", encoding="utf-8")

    found = {p.relative_to(tmp_path).as_posix() for p in hc.iter_python_files(tmp_path)}
    assert "scripts/ok.py" in found
    assert "tools/proxy_pool/ok2.py" in found
    assert "samples/bad/py2.py" not in found
    assert "tools/windows/thirdparty/py2.py" not in found

    hc.compile_python_file(good)
    assert not (tmp_path / "scripts" / "__pycache__").exists()


def test_ai_tools_context_and_finding_resilience_and_redaction(tmp_path, monkeypatch, capsys):
    ai_finding = load_script_module("scripts/misc/ai_finding.py", "ai_finding_p2_test")
    ai_context = load_script_module("scripts/misc/ai_context.py", "ai_context_p2_test")
    ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_p2_test")

    kb_dir = tmp_path / "ai-findings"
    findings_file = kb_dir / "findings.jsonl"
    index_md = kb_dir / "README.md"
    kb_dir.mkdir(parents=True)

    monkeypatch.setattr(ai_finding, "KB_DIR", kb_dir)
    monkeypatch.setattr(ai_finding, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_finding, "INDEX_MD", index_md)
    monkeypatch.setattr(ai_context, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_tool, "FINDINGS", findings_file)
    monkeypatch.setattr(ai_tool, "ai_finding", ai_finding)

    # Corrupt line + active + superseded findings
    findings_file.write_text(
        "{corrupt-json\n"
        + json.dumps(
            {
                "id": "old-1",
                "status": "superseded",
                "board": "pe-reverse",
                "title": "Old PE packing note",
                "trigger": "pe 脱壳",
                "reuse": "old step",
                "evidence": "old",
                "keywords": ["pe", "脱壳"],
                "tools": ["windows.diec"],
            },
            ensure_ascii=False,
        )
        + "\n"
        + json.dumps(
            {
                "id": "new-1",
                "board": "pe-reverse",
                "title": "PE 脱壳与 Go 符号恢复",
                "trigger": "pe 脱壳 go",
                "reuse": "use diec then static_headless_analyze",
                "evidence": "clean dump",
                "keywords": ["pe", "脱壳", "go"],
                "tools": ["windows.diec"],
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    assert {"pe", "go", "js", "脱壳"} <= set(ai_context.extract_query_terms("pe go js 脱壳"))
    assert len(ai_context.load_findings()) == 2
    ctx = ai_context.build_context("pe 脱壳 go")
    assert any(f["title"] == "PE 脱壳与 Go 符号恢复" for f in ctx["related_findings"])

    # promote filters superseded by default
    rc = ai_finding.main(["promote", "pe"])
    assert rc == 0
    draft = json.loads(capsys.readouterr().out)
    assert draft["derived_from_findings"] == ["new-1"]

    # redaction helper strips API keys, Bearer tokens, proxy creds, and user paths
    secret_key = "sk-" + ("z" * 24)
    sample_home = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"
    redacted = ai_finding.redact_text(
        f"Authorization: Bearer abcdef1234567890 key={secret_key} http://u:p@10.0.0.1 {sample_home}"
    )
    assert "abcdef1234567890" not in redacted
    assert secret_key not in redacted
    assert "u:p@" not in redacted
    assert "alice" not in redacted


# ── 3. Proxy TLS, merge_sources, mitmproxy, registry, CTF scripts ──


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


def test_registry_playbook_and_claude_assets_consistency():
    registry = json.loads((ROOT / "tools" / "ai-tool-registry.json").read_text(encoding="utf-8"))
    cutter = next(t for t in registry["tools"] if t["id"] == "windows.cutter")
    assert cutter["command"] == "tools/windows/Cutter/**/cutter.exe"
    assert cutter["safe_probe"]["path"] == "tools/windows/Cutter/**/cutter.exe"

    playbook_raw = (ROOT / "tools" / "ai-tool-playbook.json").read_text(encoding="utf-8")
    assert "TOOL-PAYLOAD-MAP.md" not in playbook_raw
    assert "signature_surface_probe.py" not in playbook_raw

    for rel in (".claude/commands/ctf-24h.md", ".claude/commands/ctf-24h-fleet.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "MultiEdit" not in text
        assert ", LS," not in text
        assert "mcp__reverse_lab_tools__*" in text
