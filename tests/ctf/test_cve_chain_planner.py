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


def test_cve_graph_and_chain_planner_handle_string_references_and_mermaid_escaping():
    cve_graph = load_script_module("scripts/ctf-website/cve_graph.py", "cve_graph_b19_test")

    report = {
        "summary": {
            "cve": "CVE-2026-1001",
            "description": "remote code execution via parser\nline2",
            "cvss": {"cvssMetricV31": ["not-a-dict"]},
            "weaknesses": ["bad", {"description": ["bad", {"value": "CWE-94"}]}],
            "references": [
                "https://advisory.invalid/CVE-2026-1001",
                {"url": "https://vendor.invalid/patch"},
                None,
            ],
            "kev": {"matches": ["bad", {"vendorProject": "Acme", "product": "Demo", "cwes": ["CWE-78"]}]},
        },
        "raw": {"nvd": {"vulnerabilities": ["bad"]}},
    }

    fact = cve_graph.extract_fact(report)
    assert fact.references == [
        "https://advisory.invalid/CVE-2026-1001",
        "https://vendor.invalid/patch",
    ]
    assert fact.reference_domains == {"advisory.invalid", "vendor.invalid"}
    assert fact.cwes == {"CWE-94", "CWE-78"}
    assert fact.cvss is None

    node = cve_chain_planner.extract_node(report)
    assert node.references == fact.references
    assert node.cwes == {"CWE-94", "CWE-78"}
    assert "rce" in node.primitives

    candidates = [
        {
            "name": 'Auth\\bypass "chain"\nline2\rline3',
            "cves": ["CVE-2026-1001"],
            "primitives": ["rce"],
            "score": 95.0,
            "reasons": ["demo"],
            "validation_steps": ["verify"],
        }
    ]
    md = cve_chain_planner.render_md([node], candidates, "2026-01-01T00:00:00+00:00")
    mermaid_block = md.split("```mermaid", 1)[1].split("```", 1)[0]
    subgraph_lines = [line for line in mermaid_block.splitlines() if "subgraph " in line]
    assert len(subgraph_lines) == 1
    assert '["Auth\\\\bypass \'chain\' line2 line3"]' in subgraph_lines[0]
