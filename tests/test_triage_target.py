"""Tests for the live triage engine (scripts/misc/triage_target.py)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "misc" / "triage_target.py"


def run_triage(target: str | Path) -> dict:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_missing_target_reports_error_without_inventing_data() -> None:
    data = run_triage("definitely-not-here-xyz")
    assert "error" in data
    assert data["board"] == "general"
    assert "arch" not in data
    assert "capabilities" not in data


def test_regular_file_returns_real_hashes(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello")
    data = run_triage(sample)
    assert data["sizeBytes"] == 5
    assert len(data["sha256"]) == 64
    assert data["fileType"] == "Generic Binary"


def test_container_directory_discovers_primary_binary(tmp_path: Path) -> None:
    container = tmp_path / "container"
    container.mkdir()
    (container / "a.exe").write_bytes(b"MZ" + b"\x00" * 256)
    (container / "b.dll").write_bytes(b"MZ" + b"\x00" * 128)

    data = run_triage(container)
    assert data["isContainerDirectory"] is True
    assert Path(data["resolvedBinary"]).name == "a.exe"
    assert len(data["discoveredSamples"]) == 2
    primary = [s for s in data["discoveredSamples"] if s.get("isPrimary")]
    assert [s["name"] for s in primary] == ["a.exe"]
