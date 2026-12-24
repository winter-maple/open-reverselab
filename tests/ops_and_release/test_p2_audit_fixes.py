"""Regression tests for P2 architecture, prompt/profile, triage cache, and 24h loop state machine fixes."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
CTF_SCRIPT_DIR = ROOT / "scripts" / "ctf-website"
MISC_SCRIPT_DIR = ROOT / "scripts" / "misc"

for entry in (str(CTF_SCRIPT_DIR), str(MISC_SCRIPT_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import configure_codex_model_instructions  # noqa: E402
import ctf_ai_next  # noqa: E402
import ctf_attack_executor  # noqa: E402
import ctf_autopilot  # noqa: E402
import ctf_loop_status  # noqa: E402
import env_snapshot  # noqa: E402
import setup_unattended_ctf_runner  # noqa: E402
import switch_mcp_profile  # noqa: E402
from reverselab_mcp import registry  # noqa: E402
from reverselab_mcp.tools import triage  # noqa: E402


def test_triage_cache_deduplicates_subprocess_and_invalidates_on_change(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ\x90\x00test-payload")
    monkeypatch.setattr(triage, "check_tool", lambda *_a, **_kw: None)
    triage._TRIAGE_CACHE.clear()

    calls: list[list[str]] = []

    def fake_run(cmd, timeout=60):
        calls.append(list(cmd))
        return 0, json.dumps({"info": {"bintype": "pe", "arch": "x86"}}), ""

    monkeypatch.setattr(triage, "run", fake_run)

    first = triage.rz_bin_json(sample, "-I")
    first["stdout"]["info"]["bintype"] = "mutated-by-caller"
    second = triage.rz_bin_json(sample, "-I")

    assert len(calls) == 1
    assert second["stdout"]["info"]["bintype"] == "pe"

    # Changing file size/mtime must invalidate the cache entry.
    sample.write_bytes(b"MZ\x90\x00test-payload-extended")
    triage.rz_bin_json(sample, "-I")
    assert len(calls) == 2


def test_mcp_profiles_include_general_and_shared_crypto_without_leaks():
    from reverselab_mcp.effects import registered_tool_defs

    summary = registry.profile_summary()
    assert "general" in summary["profiles"]

    all_tools = [t[0] for t in registered_tool_defs(ROOT / "reverselab_mcp" / "tools")]
    android_tools = {t for t in all_tools if registry._is_tool_in_profile(t, "android")}
    pe_tools = {t for t in all_tools if registry._is_tool_in_profile(t, "pe")}
    general_tools = {t for t in all_tools if registry._is_tool_in_profile(t, "general")}

    # Android JNI/SO reverse requires Ghidra + generic Frida crypto postprocess.
    assert "ghidra_headless_analyze" in android_tools
    assert "postprocess_frida_crypto_result" in android_tools
    assert "triage_pe" not in android_tools

    # PE should have generic crypto postprocess, not Android-only recipe parser.
    assert "postprocess_frida_crypto_result" in pe_tools
    assert "parse_android_crypto_unpack_result" not in pe_tools

    # General covers ELF/Go/crypto/triage without MuMu ADB or Web SQLMap clutter.
    assert "inspect_go_binary" in general_tools
    assert "ghidra_headless_analyze" in general_tools
    assert "android_adb_devices" not in general_tools
    assert "run_sqlmap_request" not in general_tools


def test_tool_meta_filters_artifact_edges_by_active_profile():
    from reverselab_mcp.effects import registered_tool_defs

    all_tools = [t[0] for t in registered_tool_defs(ROOT / "reverselab_mcp" / "tools")]
    web_tools = {t for t in all_tools if registry._is_tool_in_profile(t, "web")}

    for tool_name in web_tools:
        meta = registry.tool_meta(tool_name, profile="web")
        edges = meta.get("x-artifact-edges")
        if not edges:
            continue
        for upstream in edges.get("consumes", []):
            assert upstream["from"] in web_tools
        for downstream in edges.get("produces", []):
            assert downstream["to"] in web_tools


def test_switch_mcp_profile_uses_gitignored_local_override(tmp_path, monkeypatch):
    local_override = tmp_path / ".reverselab-local" / "mcp-profile"
    mcp_json = tmp_path / ".mcp.json"
    original_json = '{"mcpServers":{"reverse_lab_tools":{"command":"uv"}}}\n'
    mcp_json.write_text(original_json, encoding="utf-8")

    monkeypatch.setattr(switch_mcp_profile, "ROOT", tmp_path)
    monkeypatch.setattr(switch_mcp_profile, "LOCAL_PROFILE_FILE", local_override)
    monkeypatch.setattr(switch_mcp_profile, "MCP_JSON", mcp_json)
    monkeypatch.setattr(registry, "LOCAL_PROFILE_FILE", local_override)
    monkeypatch.delenv("REVERSELAB_MCP_PROFILE", raising=False)

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "pe"])
    rc = switch_mcp_profile.main()
    assert rc == 0
    assert local_override.read_text(encoding="utf-8").strip() == "pe"
    assert registry._active_profile() == "pe"
    # Tracked .mcp.json remains byte-for-byte untouched!
    assert mcp_json.read_text(encoding="utf-8") == original_json

    monkeypatch.setattr(sys, "argv", ["switch_mcp_profile.py", "--profile", "all"])
    switch_mcp_profile.main()
    assert not local_override.exists()
    assert registry._active_profile() == "all"


def test_env_snapshot_redacts_secrets_and_proxy_credentials():
    fake_api_key = "sk-" + ("a" * 28)
    fake_gh_token = "ghp_" + ("x" * 30)
    proxy_val = env_snapshot.redact_env_value(
        "HTTPS_PROXY", "http://alice:SuperSecretPass123@proxy.corp.local:8080"
    )
    api_val = env_snapshot.redact_env_value("OPENAI_API_KEY", fake_api_key)
    token_val = env_snapshot.redact_env_value("GITHUB_TOKEN", fake_gh_token)

    assert "SuperSecretPass123" not in proxy_val
    assert "http://***:***@proxy.corp.local:8080" in proxy_val
    assert fake_api_key not in api_val and "脱敏" in api_val
    assert fake_gh_token not in token_val and "脱敏" in token_val


def test_setup_unattended_ctf_runner_merges_claude_settings(tmp_path):
    settings_path = tmp_path / ".claude" / "settings.local.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    existing = {
        "enabledMcpjsonServers": ["custom_server"],
        "permissions": {
            "allow": ["CustomTool(*)", "Read(*)", "MultiEdit(*)", "WebSearch(*)"],
            "deny": ["Bash(format *:*)"],
        },
        "customKey": True,
    }
    settings_path.write_text(json.dumps(existing), encoding="utf-8")
    status = setup_unattended_ctf_runner.merge_claude_settings(
        settings_path, setup_unattended_ctf_runner.CLAUDE_SETTINGS, True
    )
    assert status == "merged"
    merged = json.loads(settings_path.read_text(encoding="utf-8"))
    assert "custom_server" in merged["enabledMcpjsonServers"]
    assert "reverse_lab_tools" in merged["enabledMcpjsonServers"]
    assert merged["customKey"] is True
    assert "CustomTool(*)" in merged["permissions"]["allow"]
    assert "mcp__reverse_lab_tools__*" in merged["permissions"]["allow"]
    assert "Bash(format *:*)" in merged["permissions"]["deny"]
    # Legacy script-generated rules are pruned; bare-name replacements present.
    for legacy in ("Read(*)", "MultiEdit(*)", "WebSearch(*)"):
        assert legacy not in merged["permissions"]["allow"]
    for rule in ("Read", "Write", "Edit", "Glob", "Grep", "WebFetch", "WebSearch"):
        assert rule in merged["permissions"]["allow"]


def test_ctf_ai_next_uses_from_dir_and_autopilot_loop_converges_to_exhausted(tmp_path):
    manifest_path = tmp_path / "ai_manifest.json"
    cve_dir = tmp_path / "reports" / "cve"
    cve_dir.mkdir(parents=True)
    manifest = {
        "schema": "reverselab.ctf_website.ai_manifest.v1",
        "case": "p2-state-machine",
        "board": "ctf-website",
        "target": {"url": "http://example.test/"},
        "paths": {
            "case": str(tmp_path),
            "exports": str(tmp_path / "exports"),
            "reports": str(tmp_path / "reports"),
            "cve_reports": str(cve_dir),
        },
        "baseline": {"status": 200, "headers": {}},
        "parsed": {"links": [f"http://example.test/p{i}" for i in range(6)], "scripts": [], "forms": []},
        "evidence": [],
        "dead_ends": [],
    }
    planned = ctf_ai_next.plan(manifest, manifest_path)
    cve_cmds = [a["command"] for a in planned["actions"] if "cve_graph.py" in a["command"]]
    assert cve_cmds
    assert "--from-dir" in cve_cmds[0]
    assert "--input-dir" not in cve_cmds[0]

    # Minimal manifest where only Create version fingerprint evidence file + deterministic probes exist:
    # verify terminal attack_paths do not block EXHAUSTED and run_loop stops on EXHAUSTED.
    exhaust_manifest = {
        "schema": "reverselab.ctf_website.ai_manifest.v1",
        "case": "p2-loop-exhaust",
        "board": "ctf-website",
        "target": {"url": ""},
        "paths": {
            "case": str(tmp_path),
            "exports": str(tmp_path / "exports"),
            "reports": str(tmp_path / "reports"),
        },
        "baseline": {"status": 200, "headers": {}},
        "parsed": {"links": [f"http://example.test/p{i}" for i in range(5)], "scripts": [], "forms": []},
        "attack_paths": [{"id": "sqli-login", "status": "dead"}],
        "evidence": [],
        "dead_ends": [
            {"action": "Run deterministic client and redirect probes"},
            {"action": "Run deterministic SSRF and file-read probes"},
            {"action": "Run fingerprint-to-CVE graph and chain pipeline"},
        ],
    }
    manifest_path.write_text(json.dumps(exhaust_manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    loop_res = ctf_autopilot.run_loop(
        manifest_path,
        max_rounds=5,
        max_actions=0,
        interval_seconds=0,
        execute=True,
        no_network_cve=True,
        command_timeout=30,
    )
    assert loop_res["stop_reason"] == "exhausted"
    assert loop_res["round_count"] < 5
    saved = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert saved["loop_status"]["status"] == "EXHAUSTED"


def test_loop_status_respects_active_vs_terminal_attack_paths():
    active = ctf_loop_status.evaluate_manifest(
        {
            "hypotheses": [{"status": "dead"}],
            "attack_paths": [{"id": "path-1", "status": "pending"}],
            "next_actions": [],
            "next_round_focus": [],
        }
    )
    assert active["status"] == "CONTINUE"

    terminal = ctf_loop_status.evaluate_manifest(
        {
            "hypotheses": [{"status": "dead"}],
            "attack_paths": [{"id": "path-1", "status": "confirmed-negative"}],
            "next_actions": [],
            "next_round_focus": [],
        }
    )
    assert terminal["status"] == "EXHAUSTED"


def test_attack_executor_filters_third_party_origins(tmp_path, monkeypatch):
    manifest_path = tmp_path / "ai_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "case": "same-origin-guard",
                "target": {"url": "http://target.invalid/"},
                "paths": {"exports": str(tmp_path / "exports")},
                "parsed": {
                    "links": [
                        "https://github.com/org/repo?next=https://example.org&id=1",
                        "http://target.invalid/search?q=hello&next=/home",
                    ],
                    "scripts": [],
                    "forms": [],
                },
                "evidence": [],
                "next_round_focus": [],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    seen_urls: list[str] = []

    def fake_request(url, **kwargs):
        seen_urls.append(url)
        return {
            "url": url,
            "final_url": url,
            "status": 200,
            "elapsed_ms": 1,
            "headers": {},
            "body_text": "ok",
            "body_size": 2,
            "error": "",
        }

    monkeypatch.setattr(ctf_attack_executor, "request_url", fake_request)
    ctf_attack_executor.execute(
        manifest_path,
        ["sqli", "open_redirect", "xss"],
        limit=10,
        origin="https://origin.invalid",
        ssrf_targets=[],
        redirect_host="redirect.invalid",
        lfi_payloads=[],
        write=False,
    )

    assert seen_urls
    assert all("github.com" not in u for u in seen_urls)
    assert any("target.invalid" in u for u in seen_urls)


def test_claude_workflows_parse_json_routes_and_avoid_parallel_manifest_races():
    workflow_dir = ROOT / ".claude" / "workflows"
    worker_files = sorted(workflow_dir.glob("ctf-attack-*.js"))
    assert len(worker_files) == 8  # router + 7 workers

    for wf in sorted(workflow_dir.glob("ctf-*.js")):
        text = wf.read_text(encoding="utf-8")
        if wf.name != "ctf-attack-router.js" and wf.name.startswith("ctf-attack-"):
            assert "不要直接修改 ${manifest}" in text, wf.name

    # Validate JS syntax + router JSON parsing via Node
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node not installed")
    node_check = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const dir = process.argv[1];
for (const file of fs.readdirSync(dir).filter(f => f.startsWith('ctf-') && f.endsWith('.js'))) {
  const src = fs.readFileSync(path.join(dir, file), 'utf8')
    .replace(/^export\s+const\s+meta\s*=/m, 'const meta =');
  new vm.Script(`(async () => {\n${src}\n})`, { filename: file });
}

// Verify parseRoutePlan preserves route metadata and ignores worker names only mentioned in other fields.
const routerSrc = fs.readFileSync(path.join(dir, 'ctf-attack-router.js'), 'utf8');
const fnMatch = /function parseRoutePlan\([\s\S]*?\n\}/.exec(routerSrc);
if (!fnMatch) throw new Error('parseRoutePlan missing');
const parseRoutePlan = vm.runInNewContext(`(${fnMatch[0]})`);
const plan = parseRoutePlan('```json\n{"routes":[{"worker":"recon","trigger":"observed endpoint","priority":1}],"deferred":[{"worker":"cve_cloud_dos","reason":"no version evidence"}],"reason":"skipping injection"}\n```');
if (!plan || plan.routes.length !== 1 || plan.routes[0].worker !== 'recon' || plan.routes[0].trigger !== 'observed endpoint') {
  throw new Error('Unexpected parsed route plan: ' + JSON.stringify(plan));
}
const invalid = parseRoutePlan('not json');
if (invalid !== null) throw new Error('Invalid route plan should return null');
"""
    proc = subprocess.run(
        [node_bin, "-e", node_check, str(workflow_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_configure_codex_model_instructions_produces_valid_toml():
    original = 'model_instructions_file = "ctf_optimized.md"\napproval_policy = "never"\n'
    updated = configure_codex_model_instructions.upsert_model_instructions(original)
    assert "ctf_optimized.md" not in updated
    parsed = tomllib.loads(updated)
    assert parsed["model_instructions_file"] == "../CODEX.md"
    assert parsed["approval_policy"] == "never"


def test_configure_codex_model_instructions_strips_inline_comment(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('model_instructions_file = "../CODEX.md" # standard\n', encoding="utf-8")
    assert configure_codex_model_instructions.read_current_value(cfg) == "../CODEX.md"
    assert configure_codex_model_instructions.configure_file(cfg, overwrite_key=False) == "unchanged"


def test_setup_unattended_ctf_runner_handles_scalar_permission_fields(tmp_path):
    settings_path = tmp_path / ".claude" / "settings.local.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(
        json.dumps(
            {
                "permissions": {"allow": "Bash(*)", "deny": "bad"},
                "enabledMcpjsonServers": "reverse_lab_tools",
            }
        ),
        encoding="utf-8",
    )
    status = setup_unattended_ctf_runner.merge_claude_settings(
        settings_path, setup_unattended_ctf_runner.CLAUDE_SETTINGS, True
    )
    assert status == "merged"
    merged = json.loads(settings_path.read_text(encoding="utf-8"))
    assert isinstance(merged["permissions"]["allow"], list)
    assert "Bash(*)" in merged["permissions"]["allow"]
    assert merged["permissions"]["deny"] == []
    assert merged["enabledMcpjsonServers"] == ["reverse_lab_tools"]

