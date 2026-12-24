"""Regression tests for CTF redirect/path guards and cross-stage NVD rate limiting."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from conftest import ROOT, load_script_module


def test_ctf_executor_and_intake_constrain_3xx_redirects_to_same_origin_and_urljoin() -> None:
    executor = load_script_module(
        "scripts/ctf-website/ctf_attack_executor.py", "ctf_exec_b3b_test"
    )
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_b3b_test")

    other_hits: list[str] = []

    class _OtherOriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            other_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"CROSS_ORIGIN_SECRET")

        def log_message(self, format: str, *args: object) -> None:
            pass

    other_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtherOriginHandler)
    other_port = other_server.server_address[1]
    other_thread = threading.Thread(target=other_server.serve_forever, daemon=True)
    other_thread.start()

    class _OriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/rel-ok":
                self.send_response(302)
                self.send_header("Location", "/final?ok=1")
                self.end_headers()
            elif self.path == "/sub/up":
                self.send_response(302)
                self.send_header("Location", "../final?from=sub")
                self.end_headers()
            elif self.path.startswith("/final"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SAME_ORIGIN_OK")
            elif self.path == "/cross-port":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other_port}/secret")
                self.end_headers()
            elif self.path == "/proto-rel":
                self.send_response(302)
                self.send_header("Location", f"//127.0.0.1:{other_port}/secret")
                self.end_headers()
            elif self.path == "/cross-scheme":
                self.send_response(302)
                self.send_header("Location", f"https://127.0.0.1:{origin_port}/final")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    origin_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    origin_port = origin_server.server_address[1]
    origin_thread = threading.Thread(target=origin_server.serve_forever, daemon=True)
    origin_thread.start()

    base = f"http://127.0.0.1:{origin_port}"
    try:
        # Relative Location redirects on the same origin MUST succeed via urljoin
        for path, expected_suffix in (
            ("/rel-ok", "/final?ok=1"),
            ("/sub/up", "/final?from=sub"),
        ):
            ex_res = executor.request_url(base + path, timeout=5.0)
            assert ex_res["status"] == 200
            assert ex_res["final_url"] == base + expected_suffix
            assert ex_res["body_text"] == "SAME_ORIGIN_OK"

            in_res = intake.fetch(base + path, timeout=5.0)
            assert in_res["status"] == 200
            assert in_res["final_url"] == base + expected_suffix
            assert in_res["body_text"] == "SAME_ORIGIN_OK"

        # Cross-port, protocol-relative cross-origin, and cross-scheme redirects MUST fail closed
        for bad_path in ("/cross-port", "/proto-rel", "/cross-scheme"):
            ex_bad = executor.request_url(base + bad_path, timeout=5.0)
            assert ex_bad["status"] == 0
            assert "cross-origin redirect" in ex_bad["error"]
            assert "CROSS_ORIGIN_SECRET" not in ex_bad["body_text"]

            with pytest.raises(urllib.error.URLError, match="cross-origin redirect"):
                intake.fetch(base + bad_path, timeout=5.0)

        assert other_hits == [], f"cross-origin server was hit: {other_hits}"
    finally:
        origin_server.shutdown()
        origin_server.server_close()
        other_server.shutdown()
        other_server.server_close()

    # _location_targets_host resolves relative Location headers with urljoin so relative
    # percent-encoded paths do not produce false positives, while real vectors still trigger.
    probe_url = "http://target.invalid/login?next=x"
    assert executor._location_targets_host("%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("https%3A%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("/redirect.invalid/path", "redirect.invalid", base_url=probe_url) is False
    assert executor._location_targets_host("https://redirect.invalid/x", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("//redirect.invalid/x", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("\\\\redirect.invalid", "redirect.invalid", base_url=probe_url) is True
    assert executor._location_targets_host("https:%2F%2Fredirect.invalid", "redirect.invalid", base_url=probe_url) is True


def test_ctf_intake_confines_case_dir_under_cases_and_honors_allowed_manifest_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_case_dir_test")
    monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Non-cases subdirs inside workspace, cases/ root itself, and traversal must all be rejected
    for bad_case_dir in (
        "scripts/evil",
        ".git/hooks",
        "cases",
        "cases/.",
        "cases/../scripts/evil",
        "../../outside/cases/demo",
        str(outside / "cases" / "demo"),
    ):
        with pytest.raises(ValueError, match="cases/"):
            intake.main(["BadCase", "--root", str(workspace), "--case-dir", bad_case_dir])

    assert not (workspace / "scripts" / "evil").exists()
    assert not (outside / "cases" / "demo").exists()

    # Relative & absolute subdirs strictly under workspace/cases/ succeed
    rc1 = intake.main(["RelCase", "--root", str(workspace), "--case-dir", "cases/rel-demo"])
    assert rc1 == 0
    assert (workspace / "cases" / "rel-demo" / "ai_manifest.json").is_file()

    # External REVERSELAB_DATA_ROOT/cases/<case> is allowed via allowed_manifest_roots,
    # while REVERSELAB_DATA_ROOT/scripts/evil is still rejected
    data_root = tmp_path / "ext-data"
    data_root.mkdir()
    monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))

    ext_case = data_root / "cases" / "ext-demo"
    rc2 = intake.main(["ExtCase", "--root", str(workspace), "--case-dir", str(ext_case)])
    assert rc2 == 0
    assert (ext_case / "ai_manifest.json").is_file()
    capsys.readouterr()

    with pytest.raises(ValueError, match="cases/"):
        intake.main(["ExtBad", "--root", str(workspace), "--case-dir", str(data_root / "scripts" / "evil")])


def test_ctf_executor_urljoins_relative_links_and_scripts_same_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor = load_script_module(
        "scripts/ctf-website/ctf_attack_executor.py", "ctf_exec_rel_urljoin_test"
    )

    manifest = {
        "target": {"url": "http://127.0.0.1:8080/app/index.html"},
        "parsed": {
            "links": [
                "/",
                "/login?next=1",
                "sub/item?id=2",
                "//127.0.0.1:8080/proto-same",
                "//evil.invalid/proto-cross",
                "http://127.0.0.1:8080/",
                "https://127.0.0.1:8080/cross-scheme",
                "http://evil.invalid/other",
                "javascript:alert(1)",
                "mailto:test@example.invalid",
                "data:text/html,hi",
            ],
            "scripts": [
                "/app.js",
                "js/util.js",
                "//127.0.0.1:8080/static/common.js",
                "//cdn.evil.invalid/lib.js",
                "https://cdn.evil.invalid/ext.js",
                "javascript:void(0)",
                "data:text/javascript,1",
            ],
        },
        "paths": {"exports": str(tmp_path / "exports" / "ctf-website" / "demo")},
        "evidence": [],
        "next_round_focus": [],
    }
    assert executor.same_origin_links(manifest) == [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/login?next=1",
        "http://127.0.0.1:8080/app/sub/item?id=2",
        "http://127.0.0.1:8080/proto-same",
    ]
    # Without target.url, relative links cannot be resolved to valid HTTP(S) URLs
    assert executor.same_origin_links({"target": {"url": ""}, "parsed": {"links": ["/", "/login"]}}) == []

    requested: list[str] = []

    def _fake_request_url(url: str, **kwargs: Any) -> dict[str, Any]:
        requested.append(url)
        assert url.startswith("http://127.0.0.1:8080/")
        return {
            "url": url,
            "final_url": url,
            "status": 200,
            "body_text": 'fetch("/api/secret")',
            "body_size": 21,
            "error": "",
        }

    monkeypatch.setattr(executor, "request_url", _fake_request_url)
    monkeypatch.setattr(executor, "ROOT", tmp_path)
    case_dir = tmp_path / "cases" / "demo"
    case_dir.mkdir(parents=True)
    res = executor.inspect_javascript(manifest, case_dir / "ai_manifest.json", limit=10)
    assert res["status"] == "executed"
    assert requested == [
        "http://127.0.0.1:8080/app.js",
        "http://127.0.0.1:8080/app/js/util.js",
        "http://127.0.0.1:8080/static/common.js",
    ]


def _make_dir_link(link_path: Path, target_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
    else:
        os.symlink(target_path, link_path, target_is_directory=True)


def _remove_dir_link(link_path: Path) -> None:
    if sys.platform == "win32":
        try:
            st = os.lstat(link_path)
        except OSError:
            return
        is_reparse = bool(getattr(st, "st_file_attributes", 0) & 0x0400)
        if is_reparse or link_path.is_symlink():
            os.rmdir(link_path)
    elif link_path.is_symlink():
        link_path.unlink()


def test_ctf_intake_supports_junction_to_data_root_and_blocks_rogue_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    intake = load_script_module("scripts/ctf-website/ctf_intake.py", "ctf_intake_junction_test")

    workspace = tmp_path / "workspace"
    rogue_ws = tmp_path / "rogue-workspace"
    data_root = tmp_path / "ext-data"
    rogue_outside = tmp_path / "rogue-outside"
    workspace.mkdir()
    rogue_ws.mkdir()
    data_root.mkdir()
    rogue_outside.mkdir()

    exports_link = workspace / "exports" / "ctf-website"
    samples_link = workspace / "samples" / "ctf-website"
    cases_link = workspace / "cases"
    rogue_link = rogue_ws / "notes" / "ctf-website"
    cross_subdir_link = rogue_ws / "patches" / "ctf-website"

    try:
        _make_dir_link(exports_link, data_root / "exports" / "ctf-website")
        _make_dir_link(samples_link, data_root / "samples" / "ctf-website")
        _make_dir_link(cases_link, data_root / "cases")

        monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))
        rc = intake.main(["demo", "--root", str(workspace), "--no-date-prefix"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert (data_root / "cases" / "demo" / "ai_manifest.json").is_file()
        assert (data_root / "exports" / "ctf-website" / "demo").is_dir()
        assert (data_root / "samples" / "ctf-website" / "demo").is_dir()
        assert Path(out["paths"]["exports"]).resolve() == (data_root / "exports" / "ctf-website" / "demo").resolve()

        # Without REVERSELAB_DATA_ROOT, the external junction target is outside allowed roots -> fail closed
        monkeypatch.delenv("REVERSELAB_DATA_ROOT", raising=False)
        with pytest.raises(ValueError, match="escapes allowed"):
            intake.main(["demo-untrusted", "--root", str(workspace), "--no-date-prefix"])

        # Rogue junction pointing to outside directory OR wrong subdir under data_root -> fail closed
        monkeypatch.setenv("REVERSELAB_DATA_ROOT", str(data_root))
        _make_dir_link(rogue_link, rogue_outside / "notes" / "ctf-website")
        with pytest.raises(ValueError, match="escapes allowed notes/"):
            intake.main(["demo-rogue", "--root", str(rogue_ws), "--no-date-prefix"])
        _remove_dir_link(rogue_link)

        _make_dir_link(cross_subdir_link, data_root / "scripts" / "ctf-website")
        with pytest.raises(ValueError, match="escapes allowed patches/"):
            intake.main(["demo-cross", "--root", str(rogue_ws), "--no-date-prefix"])
    finally:
        for lnk in (cross_subdir_link, rogue_link, exports_link, samples_link, cases_link):
            _remove_dir_link(lnk)



def test_fingerprint_cve_pipeline_enforces_cross_stage_nvd_rate_limit_and_offline_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fp_mod = load_script_module(
        "scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_b3b_test"
    )
    fp_mod.reset_nvd_rate_limiter()
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    clock = {"now": 1000.0}
    sleeps: list[float] = []
    events: list[tuple[str, float]] = []

    def _fake_sleep(secs: float) -> None:
        sleeps.append(round(secs, 3))
        clock["now"] += secs

    monkeypatch.setattr(fp_mod.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(fp_mod.time, "sleep", _fake_sleep)

    def _fake_search(fp, limit=20):
        events.append((f"search:{fp.product}", clock["now"]))
        clock["now"] += 0.2
        if fp.product == "geoserver":
            return [
                {"cve": {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "geoserver 2.25.1 remote code execution"}]}},
                {"cve": {"id": "CVE-2024-0002", "descriptions": [{"lang": "en", "value": "geoserver 2.25.1 rce"}]}},
            ]
        return [
            {"cve": {"id": "CVE-2024-0003", "descriptions": [{"lang": "en", "value": "geotools 31.1 sql injection"}]}},
        ]

    monkeypatch.setattr(fp_mod, "nvd_keyword_search", _fake_search)

    fps = [
        fp_mod.Fingerprint(product="geoserver", version="2.25.1"),
        fp_mod.Fingerprint(product="geotools", version="31.1"),
    ]
    candidates = fp_mod.collect_candidate_cves(fps, per_fp_limit=10, min_score=20)
    assert set(candidates) == {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}
    # Between search #1 and search #2: one sleep of 6.1s; no trailing sleep after search #2
    assert sleeps == [6.1]

    # Transition immediately into enrichment (0.5s elapsed since last NVD search)
    clock["now"] += 0.5
    cve_out = tmp_path / "cve"
    cve_out.mkdir()
    # Pre-populate cache for CVE-2024-0001 so it is skipped without hitting network or sleeping
    (cve_out / "CVE-2024-0001.json").write_text("{}", encoding="utf-8")

    def _fake_run(cmd: list[str], cwd: Path = ROOT) -> None:
        events.append((f"enrich:{cmd[2]}", clock["now"]))
        clock["now"] += 0.1

    monkeypatch.setattr(fp_mod, "run", _fake_run)
    enriched = fp_mod.enrich_cves(candidates, cve_out, max_cves=10, no_network=False)
    assert set(enriched) == {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}

    # Sleep #2 must bridge the search->enrichment boundary (6.1 - 0.5 = 5.6s),
    # and sleep #3 must space the two uncached enrichments by 6.1s.
    assert sleeps == [6.1, 5.6, 6.1]
    assert [name for name, _ in events] == [
        "search:geoserver",
        "search:geotools",
        "enrich:CVE-2024-0002",
        "enrich:CVE-2024-0003",
    ]
    # Verify actual monotonic delta across the search->enrichment boundary is >= 6.1s
    search_end_to_first_enrich = events[2][1] - (events[1][1] + 0.2)
    assert search_end_to_first_enrich >= 6.09

    # Offline mode (--no-network) loads cached CVE-*.json, sleeps 0 times, and writes pipeline artifacts
    fp_mod.reset_nvd_rate_limiter()
    sleeps.clear()
    offline_cmds: list[list[str]] = []
    monkeypatch.setattr(fp_mod, "run", lambda cmd, cwd=ROOT: offline_cmds.append(list(cmd)))

    fp_file = tmp_path / "fingerprints.json"
    fp_file.write_text(json.dumps({"fingerprints": [{"product": "geoserver", "version": "2.25.1"}]}), encoding="utf-8")
    pipe_out = tmp_path / "pipeline-out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "fingerprint_cve_pipeline.py",
            "--fingerprints",
            str(fp_file),
            "--cve-out",
            str(cve_out),
            "--graph-out",
            str(tmp_path / "graph"),
            "--chain-out",
            str(tmp_path / "chain"),
            "--pipeline-out",
            str(pipe_out),
            "--no-network",
        ],
    )
    assert fp_mod.main() == 0
    assert sleeps == []
    assert any("cve_graph.py" in " ".join(c) for c in offline_cmds)
    assert any("cve_chain_planner.py" in " ".join(c) for c in offline_cmds)
    assert list(pipe_out.glob("fingerprint_cve_*.json"))
    assert list(pipe_out.glob("fingerprint_cve_*.md"))


def test_fingerprint_cve_pipeline_validation_and_md_escaping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fp_mod = load_script_module("scripts/ctf-website/fingerprint_cve_pipeline.py", "fp_pipeline_b27_test")

    scalar_fp = tmp_path / "scalar.json"
    scalar_fp.write_text(json.dumps({"fingerprints": "oops"}), encoding="utf-8")
    assert fp_mod.load_fingerprints(scalar_fp) == []

    blank_fp = tmp_path / "blank.json"
    blank_fp.write_text(json.dumps({"fingerprints": ["   ", "", "demo 1.0"]}), encoding="utf-8")
    loaded = fp_mod.load_fingerprints(blank_fp)
    assert [fp.product for fp in loaded] == ["demo"]

    with pytest.raises(ValueError, match="timeout"):
        fp_mod.fetch_json("http://example.invalid/", timeout=0)
    with pytest.raises(ValueError, match="timeout"):
        fp_mod.fetch_json("http://example.invalid/", timeout=False)

    monkeypatch.setattr(
        fp_mod,
        "nvd_keyword_search",
        lambda fp, limit=20: ["bad", None, {"cve": {"id": "CVE-2026-0001", "descriptions": ["bad"]}}],
    )
    monkeypatch.setattr(fp_mod.time, "sleep", lambda _s: None)
    fp_mod.reset_nvd_rate_limiter()
    assert fp_mod.collect_candidate_cves(loaded, per_fp_limit=5, min_score=0) != {}

    assert fp_mod.enrich_cves({"CVE-2026-0001": {}, "CVE-2026-0002": {}}, tmp_path, max_cves=-1, no_network=True) == []

    md = fp_mod.render_pipeline_md(
        [fp_mod.Fingerprint(product="a|b", version="1\n2", vendor="v", evidence="e\r\nf")],
        {"CVE-2026-0001": {"score": 20, "reasons": ["r1|r2"]}},
        {"json": "out.json"},
    )
    assert "a\\|b" in md and "1 2" in md and "e f" in md and "r1\\|r2" in md


