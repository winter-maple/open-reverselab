"""Syntax and structural tests for .claude/workflows/*.js and site/scripts/*.mjs."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE_BIN = shutil.which("node")


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_all_claude_workflows_pass_node_syntax_check() -> None:
    """Claude workflow scripts export `meta` and run body inside an async workflow wrapper."""
    workflows = sorted((ROOT / ".claude" / "workflows").glob("*.js"))
    assert len(workflows) >= 15
    checker = (
        "const fs = require('fs');"
        "const vm = require('vm');"
        "for (const file of process.argv.slice(1)) {"
        "  const raw = fs.readFileSync(file, 'utf8');"
        "  const body = raw.replace(/^export\\s+(const|let|var|function|async\\s+function)\\b/gm, '$1');"
        "  new vm.Script('(async function __wf__(args, context) {\\n' + body + '\\n});', { filename: file });"
        "}"
    )
    proc = subprocess.run(
        [NODE_BIN, "-e", checker, *[str(wf) for wf in workflows]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_all_site_scripts_pass_node_syntax_check() -> None:
    scripts = sorted((ROOT / "site" / "scripts").glob("*.mjs"))
    assert len(scripts) >= 3
    for script in scripts:
        proc = subprocess.run(
            [NODE_BIN, "--check", str(script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        assert proc.returncode == 0, f"{script.name}: {proc.stderr or proc.stdout}"


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_gen_en_kb_stubs_is_idempotent() -> None:
    proc = subprocess.run(
        [NODE_BIN, str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")],
        cwd=str(ROOT / "site"),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "0 written, 0 removed" in proc.stdout
