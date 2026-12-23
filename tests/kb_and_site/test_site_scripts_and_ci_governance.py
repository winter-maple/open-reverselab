"""Syntax and structural tests for .claude/workflows/*.js, site/scripts/*.mjs, and CI governance."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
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
def test_gen_en_kb_stubs_is_idempotent(tmp_path: Path) -> None:
    """Sandbox gen-en-kb-stubs against synthetic tmp_path fixtures without touching site/kb."""
    site_dir = tmp_path / "site"
    kb_dir = site_dir / "kb" / "ctf-website"
    tech_dir = kb_dir / "techniques"
    tech_dir.mkdir(parents=True)

    (kb_dir / "README.md").write_text(
        "---\ntitle: CTF 总览\n---\n\n# CTF\n",
        encoding="utf-8",
    )
    (tech_dir / "sample-sqli.md").write_text(
        (
            "---\n"
            'id: "ctf-website/sample-sqli"\n'
            'title: "SQL 注入示例"\n'
            'title_en: "SQL Injection Sample"\n'
            "summary_en: >\n"
            "  Minimal synthetic article used to verify\n"
            "  English stub generation idempotency.\n"
            "---\n\n"
            "# SQL 注入示例\n"
        ),
        encoding="utf-8",
    )
    orphan = site_dir / "en" / "kb" / "obsolete" / "stale.md"
    orphan.parent.mkdir(parents=True)
    orphan.write_text("<!-- @include: @/kb/obsolete/stale.md -->\n", encoding="utf-8")

    script = str(ROOT / "site" / "scripts" / "gen-en-kb-stubs.mjs")

    first = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert first.returncode == 0, first.stderr or first.stdout
    assert "2 written, 1 removed" in first.stdout
    assert not orphan.exists()
    assert not orphan.parent.exists()

    generated = (site_dir / "en" / "kb" / "ctf-website" / "techniques" / "sample-sqli.md").read_text(
        encoding="utf-8"
    )
    assert 'title: "SQL Injection Sample"' in generated
    assert 'description: "Minimal synthetic article used to verify English stub generation idempotency."' in generated
    assert "<!-- @include: @/kb/ctf-website/techniques/sample-sqli.md -->" in generated

    second = subprocess.run(
        [NODE_BIN, script, "--site-dir", str(site_dir)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert second.returncode == 0, second.stderr or second.stdout
    assert "0 written, 0 removed" in second.stdout

    env = dict(os.environ)
    env["REVERSELAB_SITE_DIR"] = str(site_dir)
    third = subprocess.run(
        [NODE_BIN, script],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert third.returncode == 0, third.stderr or third.stdout
    assert "0 written, 0 removed" in third.stdout


def test_release_check_workflow_multiline_pwsh_steps_fail_fast() -> None:
    """Every multi-line pwsh step in release-check.yml must guard native exit codes."""
    workflow_path = ROOT / ".github" / "workflows" / "release-check.yml"
    data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    steps = data["jobs"]["windows-smoke"]["steps"]

    checked_strict_steps = 0
    for step in steps:
        if step.get("shell") != "pwsh":
            continue
        run_block = str(step.get("run", ""))
        lines = [ln.strip() for ln in run_block.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if len(lines) <= 1:
            continue
        assert "$ErrorActionPreference = 'Stop'" in run_block, (
            f"pwsh step {step.get('name')!r} missing $ErrorActionPreference = 'Stop'"
        )
        if "$LASTEXITCODE" in run_block:
            # Explicit exit-code inspection (e.g. 0/1 allowed for hook --check)
            assert "$PSNativeCommandUseErrorActionPreference = $false" in run_block
        else:
            assert "$PSNativeCommandUseErrorActionPreference = $true" in run_block, (
                f"multi-line pwsh step {step.get('name')!r} must set "
                "$PSNativeCommandUseErrorActionPreference = $true"
            )
            checked_strict_steps += 1

    assert checked_strict_steps >= 3


def test_homepage_agent_commands_do_not_expose_unattended_dangerous_runner() -> None:
    """Homepage one-click copy snippet must use safe everyday commands, not danger-full-access setup."""
    homepage = (ROOT / "site" / ".vitepress" / "theme" / "HomePage.vue").read_text(encoding="utf-8")
    assert "setup_unattended_ctf_runner.py" not in homepage
    assert "danger-full-access" not in homepage
    assert "python scripts/misc/demo_walkthrough.py" in homepage
    assert "python scripts/misc/configure_codex_model_instructions.py" in homepage
    assert "python scripts/misc/mcp_smoke_check.py" in homepage


def test_github_workflows_pin_actions_by_sha_set_timeouts_and_scope_permissions() -> None:
    """All GitHub Actions in CI/deploy/release workflows must be 40-hex SHA pinned with job timeouts."""
    sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    workflow_files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert len(workflow_files) >= 3, f"expected >=3 workflow files, found {workflow_files}"
    for wf_path in workflow_files:
        rel = wf_path.relative_to(ROOT).as_posix()
        data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        assert isinstance(data.get("permissions"), dict), f"{rel} must declare explicit top-level permissions"
        jobs = data.get("jobs", {})
        assert jobs, f"{rel} has no jobs"
        for job_name, job in jobs.items():
            timeout = job.get("timeout-minutes")
            assert isinstance(timeout, int) and 1 <= timeout <= 60, (
                f"{rel}:{job_name} missing valid timeout-minutes: {timeout!r}"
            )
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    assert sha_pin_re.match(uses), f"{rel}:{job_name} action not 40-hex SHA pinned: {uses!r}"

    deploy = yaml.safe_load((ROOT / ".github" / "workflows" / "deploy-site.yml").read_text(encoding="utf-8"))
    gh_build = deploy["jobs"]["github-pages-build"]
    assert "github.event_name != 'pull_request'" in str(gh_build.get("if", "")), (
        "github-pages-build holds pages:write/id-token:write and must not run on pull_request"
    )
    assert "github.event_name == 'pull_request'" in str(deploy.get("concurrency", {}).get("group", ""))

    release_check = yaml.safe_load((ROOT / ".github" / "workflows" / "release-check.yml").read_text(encoding="utf-8"))
    for job_name in ("windows-smoke", "linux-smoke"):
        steps_text = "\n".join(str(s.get("run", "")) for s in release_check["jobs"][job_name]["steps"])
        assert "pytest -rs" in steps_text, f"{job_name} must pass -rs to pytest"
        assert "tests/mcp_server/test_mcp_core_behavior.py" in steps_text, f"{job_name} must run test_mcp_core_behavior.py in uv"
        assert "tests/mcp_server/test_demo_walkthrough.py" in steps_text, f"{job_name} must run test_demo_walkthrough.py in uv"

    release_wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    assert release_wf["permissions"] == {"contents": "read"}
    pub_job = release_wf["jobs"]["publish-release"]
    assert pub_job["permissions"] == {"contents": "write"}
    for step in pub_job["steps"]:
        assert "${{ github." not in str(step.get("run", "")), "pass github context via env, not inline shell interpolation"


def test_github_governance_templates_and_dependabot_parse_cleanly() -> None:
    """Repository governance YAML/Markdown configs must exist and parse without syntax errors."""
    dependabot = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    assert dependabot["version"] == 2
    ecosystems = {(u["package-ecosystem"], u["directory"]) for u in dependabot["updates"]}
    assert ("github-actions", "/") in ecosystems
    assert ("npm", "/site") in ecosystems
    assert ("uv", "/tools/skills/mcp/ReverseLabToolsMCP") in ecosystems

    for tpl in ("config.yml", "bug_report.yml", "feature_request.yml"):
        parsed = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / tpl).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict) and parsed, f"invalid issue template: {tpl}"

    assert (ROOT / "SECURITY.md").is_file(), "missing root SECURITY.md"
    assert not (ROOT / ".github" / "SECURITY.md").exists(), (
        "duplicate .github/SECURITY.md diverges from root SECURITY.md"
    )
    assert (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").is_file(), "missing .github/PULL_REQUEST_TEMPLATE.md"


def test_mcp_subproject_versions_and_workflows_readme_stay_in_sync() -> None:
    import tomllib

    root_ver = str(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])
    for rel in (
        "tools/skills/mcp/ReverseLabToolsMCP/pyproject.toml",
        "tools/skills/mcp/ExaPoolMCP/pyproject.toml",
    ):
        sub_ver = str(tomllib.loads((ROOT / rel).read_text(encoding="utf-8"))["project"]["version"])
        assert sub_ver == root_ver, f"{rel} version {sub_ver} != root {root_ver}"

    wf_dir = ROOT / ".claude" / "workflows"
    readme = (wf_dir / "README.md").read_text(encoding="utf-8")
    for wf in sorted(wf_dir.glob("*.js")):
        assert wf.stem in readme, f"{wf.name} missing from .claude/workflows/README.md"

