from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = ROOT / "scripts" / "ctf-website"
sys.path.insert(0, str(SCRIPT_DIR))

import ctf_attack_executor  # noqa: E402


def write_manifest(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def test_probe_routes_writes_evidence_without_network(tmp_path, monkeypatch):
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "case": "executor-routes",
            "target": {"url": "http://target.invalid/"},
            "paths": {"exports": str(tmp_path / "exports")},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "next_round_focus": [],
        },
    )

    def fake_request(url, **kwargs):
        status = 200 if url.endswith("/robots.txt") else 404
        return {"url": url, "final_url": url, "status": status, "elapsed_ms": 1, "headers": {}, "body_text": "", "body_size": 0, "error": ""}

    monkeypatch.setattr(ctf_attack_executor, "request_url", fake_request)
    result = ctf_attack_executor.execute(manifest_path, ["routes"], limit=1, origin="https://origin.invalid", ssrf_targets=[], redirect_host="redirect.invalid", lfi_payloads=[], write=True)

    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert result["results"][0]["handler"] == "probe_routes"
    assert updated["evidence"][0]["type"] == "route_discovery"
    assert updated["next_round_focus"]


def test_probe_open_redirect_detects_location(tmp_path, monkeypatch):
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "case": "executor-redirect",
            "target": {"url": "http://target.invalid/"},
            "paths": {"exports": str(tmp_path / "exports")},
            "parsed": {"links": ["http://target.invalid/login?next=/home"], "scripts": [], "forms": []},
            "evidence": [],
            "next_round_focus": [],
        },
    )

    def fake_request(url, **kwargs):
        return {"url": url, "final_url": url, "status": 302, "elapsed_ms": 1, "headers": {"Location": "https://redirect.invalid"}, "body_text": "", "body_size": 0, "error": ""}

    monkeypatch.setattr(ctf_attack_executor, "request_url", fake_request)
    result = ctf_attack_executor.execute(manifest_path, ["open_redirect"], limit=2, origin="https://origin.invalid", ssrf_targets=[], redirect_host="redirect.invalid", lfi_payloads=[], write=True)

    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert result["results"][0]["finding_count"] >= 1
    assert updated["evidence"][0]["type"] == "open_redirect"


def test_attack_executor_rejects_escaping_manifest_paths(tmp_path, monkeypatch):
    import pytest

    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
    workspace = tmp_path / "workspace"
    case_dir = workspace / "cases" / "exec-escape"
    case_dir.mkdir(parents=True)
    monkeypatch.setattr(ctf_attack_executor, "ROOT", workspace)

    outside_exports = tmp_path / "escaped-exports"
    manifest_path = case_dir / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "case": "exec-escape",
            "target": {"url": "http://target.invalid/"},
            "paths": {"exports": str(outside_exports)},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "next_round_focus": [],
        },
    )

    with pytest.raises(ValueError, match="escapes workspace root"):
        ctf_attack_executor.execute(
            manifest_path,
            ["routes"],
            limit=1,
            origin="https://origin.invalid",
            ssrf_targets=[],
            redirect_host="redirect.invalid",
            lfi_payloads=[],
            write=False,
        )
    assert not outside_exports.exists()

    # Protected repo subdirs inside ROOT (e.g. .git or scripts) must also be rejected
    write_manifest(
        manifest_path,
        {
            "case": "exec-escape",
            "target": {"url": "http://target.invalid/"},
            "paths": {"exports": str(workspace / "scripts" / "evil")},
            "parsed": {"links": [], "scripts": [], "forms": []},
            "evidence": [],
            "next_round_focus": [],
        },
    )
    with pytest.raises(ValueError, match="escapes workspace root"):
        ctf_attack_executor.execute(
            manifest_path,
            ["routes"],
            limit=1,
            origin="https://origin.invalid",
            ssrf_targets=[],
            redirect_host="redirect.invalid",
            lfi_payloads=[],
            write=False,
        )


def test_attack_executor_same_origin_query_preservation_and_multi_param_probe(tmp_path, monkeypatch):
    # is_same_origin: fail-closed when base_url is empty + normalize default ports
    assert ctf_attack_executor.is_same_origin("", "https://external.invalid/a") is False
    assert ctf_attack_executor.is_same_origin("", "/relative/path") is True
    assert ctf_attack_executor.is_same_origin("http://target.invalid:80/a", "http://target.invalid/b") is True
    assert ctf_attack_executor.is_same_origin("https://target.invalid:443/a", "https://target.invalid/b") is True
    assert ctf_attack_executor.is_same_origin("http://target.invalid:8080/a", "http://target.invalid/b") is False

    # append_query preserves duplicate query keys and pre-encoded %XX tokens
    updated = ctf_attack_executor.append_query(
        "http://target.invalid/item?tag=1&tag=2&p=orig",
        {"p": "a%2Fb"},
    )
    assert "tag=1&tag=2" in updated
    assert "p=a%2Fb" in updated
    assert "%252F" not in updated

    # probe_sqli iterates all query parameters within limit
    manifest_path = tmp_path / "ai_manifest.json"
    write_manifest(
        manifest_path,
        {
            "case": "multi-param",
            "target": {"url": "http://target.invalid/"},
            "paths": {"exports": str(tmp_path / "exports")},
            "parsed": {"links": ["http://target.invalid/search?a=1&b=2"], "scripts": [], "forms": []},
            "evidence": [],
            "next_round_focus": [],
        },
    )
    monkeypatch.setattr(
        ctf_attack_executor,
        "request_url",
        lambda url, **kwargs: {
            "url": url,
            "final_url": url,
            "status": 200,
            "elapsed_ms": 1,
            "headers": {},
            "body_text": "ok",
            "body_size": 2,
            "error": "",
        },
    )
    res = ctf_attack_executor.execute(
        manifest_path,
        ["sqli"],
        limit=5,
        origin="https://origin.invalid",
        ssrf_targets=[],
        redirect_host="redirect.invalid",
        lfi_payloads=[],
        write=False,
    )
    assert res["results"][0]["tested"] == 2
