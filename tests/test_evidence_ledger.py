import sys
from pathlib import Path
import pytest

# Ensure ReverseLabToolsMCP is on sys.path
MCP_ROOT = Path(__file__).resolve().parents[1] / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

from reverselab_mcp.errors import ToolError  # noqa: E402
from reverselab_mcp.evidence_ledger import (  # noqa: E402
    get_evidence,
    inspect_analysis_view,
    list_evidence,
    record_evidence,
)


def test_record_and_get_evidence():
    payload = {
        "metadata": {"arch": "x64", "format": "pe"},
        "functions": [{"name": f"sub_{i:04x}", "address": hex(0x1000 + i * 16)} for i in range(120)],
        "strings": ["Hello", "World", "Password123"],
    }
    ev_id = record_evidence("sample_binary.exe", "test_analysis", payload, metadata={"tag": "unit-test"})
    assert ev_id.startswith("ev_test_analysis_")

    rec = get_evidence(ev_id)
    assert rec is not None
    assert rec["evidence_id"] == ev_id
    assert rec["target"] == "sample_binary.exe"
    assert rec["operation"] == "test_analysis"
    assert "functions" in rec["facets"]
    assert "strings" in rec["facets"]
    assert rec["data"]["metadata"]["arch"] == "x64"

    # List evidence
    items = list_evidence(limit=10)
    assert any(i["evidence_id"] == ev_id for i in items)


def test_inspect_analysis_view_summary():
    payload = {
        "functions": [{"name": f"f_{i}"} for i in range(75)],
        "imports": [{"dll": "kernel32.dll", "func": "CreateFileW"}],
    }
    ev_id = record_evidence("test_target.exe", "triage", payload)

    view_summary = inspect_analysis_view(ev_id, facet="summary")
    assert view_summary["evidence_id"] == ev_id
    assert view_summary["facet"] == "summary"
    assert set(view_summary["available_facets"]) == {"functions", "imports"}
    assert view_summary["facet_counts"]["functions"] == 75
    assert view_summary["facet_counts"]["imports"] == 1


def test_inspect_analysis_view_pagination_and_filter():
    payload = {
        "functions": [
            {"name": f"crypto_func_{i}", "size": 100 + i} for i in range(30)
        ] + [
            {"name": f"normal_func_{i}", "size": 50 + i} for i in range(50)
        ]
    }
    ev_id = record_evidence("crypto_target.exe", "crypto_scan", payload)

    # First page: limit 20
    page1 = inspect_analysis_view(ev_id, facet="functions", offset=0, limit=20)
    assert page1["total_available"] == 80
    assert page1["total_filtered"] == 80
    assert len(page1["items"]) == 20
    assert page1["has_more"] is True
    assert page1["next_offset"] == 20

    # Second page: offset 20, limit 20
    page2 = inspect_analysis_view(ev_id, facet="functions", offset=20, limit=20)
    assert len(page2["items"]) == 20
    assert page2["items"][0]["name"] == "crypto_func_20"
    assert page2["has_more"] is True

    # Filter query: "crypto"
    filtered = inspect_analysis_view(ev_id, facet="functions", offset=0, limit=10, filter_query="crypto")
    assert filtered["total_available"] == 80
    assert filtered["total_filtered"] == 30
    assert len(filtered["items"]) == 10
    assert all("crypto" in item["name"] for item in filtered["items"])


def test_inspect_analysis_view_unknown_facet():
    payload = {"functions": []}
    ev_id = record_evidence("target.exe", "op", payload)
    with pytest.raises(ToolError, match="Facet 'non_existent' not found"):
        inspect_analysis_view(ev_id, facet="non_existent")


def test_evidence_ledger_prunes_oldest_and_survives_stat_error(tmp_path, monkeypatch):
    import os
    from reverselab_mcp import evidence_ledger

    ev_dir = tmp_path / "evidence"
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", ev_dir)
    monkeypatch.setattr(evidence_ledger, "MAX_EVIDENCE_RECORDS", 3)

    ids: list[str] = []
    for idx in range(5):
        ev_id = evidence_ledger.record_evidence(f"sample_{idx}.exe", "scan", {"items": [idx]})
        ids.append(ev_id)
        json_path = ev_dir / f"{ev_id}.json"
        ts = 1_700_000_000 + idx * 10
        os.utime(json_path, (ts, ts))

    # After 5 writes with cap=3, only the newest 3 records and their meta files remain
    remaining = sorted(p.stem for p in ev_dir.glob("ev_*.json") if not p.name.endswith(".meta.json"))
    assert len(remaining) == 3
    assert set(remaining) == set(ids[-3:])
    for dropped in ids[:2]:
        assert not (ev_dir / f"{dropped}.meta.json").exists()

    # list_evidence gracefully handles OSError during stat() (e.g. concurrent eviction)
    orig_stat = Path.stat
    fail_once = {"done": False}

    def flaky_stat(self, *args, **kwargs):
        if self.name.startswith("ev_") and not fail_once["done"]:
            fail_once["done"] = True
            raise FileNotFoundError(self)
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    listed = evidence_ledger.list_evidence(limit=10)
    assert len(listed) == 3
