from __future__ import annotations

from conftest import ROOT, load_script_module


cve_chain_planner = load_script_module("scripts/ctf-website/cve_chain_planner.py", "cve_chain_planner_test")


def test_cve_fixture_builds_chain_candidates():
    fixture_dir = ROOT / "tests" / "fixtures" / "cve-chain"
    nodes = cve_chain_planner.load_reports(sorted(fixture_dir.glob("CVE-*.json")))
    candidates = cve_chain_planner.build_chain_candidates(nodes)

    assert len(nodes) == 3
    assert candidates
    assert any("info_leak" in candidate["primitives"] for candidate in candidates)
    assert any("rce" in candidate["primitives"] for candidate in candidates)
    assert any(len(candidate["cves"]) >= 2 for candidate in candidates)


def test_cve_fixture_render_contains_mermaid():
    fixture_dir = ROOT / "tests" / "fixtures" / "cve-chain"
    nodes = cve_chain_planner.load_reports(sorted(fixture_dir.glob("CVE-*.json")))
    candidates = cve_chain_planner.build_chain_candidates(nodes)
    markdown = cve_chain_planner.render_md(nodes, candidates, "2026-01-01T00:00:00+00:00")

    assert "# Multi-CVE Chain Plan" in markdown
    assert "```mermaid" in markdown
    assert "subgraph c1_" in markdown
    assert "c1_CVE_" in markdown


def test_order_group_appends_remaining_and_parse_cpe_strips_backslashes():
    n1 = cve_chain_planner.CveNode(cve="CVE-2026-0001", description="auth bypass", cvss=9.0, primitives={"auth_bypass"})
    n2 = cve_chain_planner.CveNode(cve="CVE-2026-0002", description="rce", cvss=9.8, primitives={"rce"})
    n3 = cve_chain_planner.CveNode(cve="CVE-2026-0003", description="info leak", cvss=5.0, primitives={"info_leak"})
    ordered = cve_chain_planner.order_group_for_pattern([n1, n2, n3], ["auth_bypass", "rce"])
    assert [n.cve for n in ordered] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]

    vendor, product = cve_chain_planner.parse_cpe(r"cpe:2.3:a:vendor\:inc:my\_app:1.0:*:*:*:*:*:*:*")
    assert vendor == "vendor"
    assert product == "inc"
    vendor2, product2 = cve_chain_planner.parse_cpe(r"cpe:2.3:a:acme_corp:web\_server:2.0:*:*:*:*:*:*:*")
    assert vendor2 == "acme corp"
    assert product2 == "web server"
