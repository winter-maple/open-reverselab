#!/usr/bin/env python3
"""Run every gate CI enforces, locally and in the same order.

CI splits the checks across two workflows (`release-check.yml` and `deploy-site.yml`). These have failed on commits
whose `public-release-check` was green:

  - the site build (Deploy to GitHub Pages / Cloudflare Pages) catches
    Vue template errors in Markdown, e.g. a bare `<id>` in prose;
  - the documented-count gate catches a KB edit that leaves README, site
    config, FAQ or board READMEs quoting stale numbers.

This script runs them all before a push so neither is discovered after the
fact. It is a convenience wrapper, not a replacement for CI — CI still runs
on a clean checkout.

Usage:
    python scripts/misc/prepush_check.py
    python scripts/misc/prepush_check.py --fast          # non-slow pytest, skip live MCP & site build
    python scripts/misc/prepush_check.py --skip-site     # skip the slow build
    python scripts/misc/prepush_check.py --json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"


def _resolve(cmd: list[str]) -> list[str]:
    """Make the command launchable on Windows.

    `npx` on Windows is `npx.cmd`, which subprocess does not find without a
    shell. shutil.which() applies PATHEXT, so resolving the first element
    through it is enough — and it keeps shell=False (no quoting surprises).
    """
    exe = shutil.which(cmd[0])
    if exe:
        return [exe, *cmd[1:]]
    return cmd


def _run(name: str, cmd: list[str], cwd: Path = ROOT, timeout: int = 600) -> dict:
    started = time.monotonic()
    resolved = _resolve(cmd)
    try:
        proc = subprocess.run(
            resolved,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        code = proc.returncode
        output = (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        code = 127
        output = f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        code = 124
        output = f"timed out after {timeout}s"
    return {
        "name": name,
        "cmd": " ".join(cmd),
        "code": code,
        "seconds": round(time.monotonic() - started, 1),
        "output": output,
    }


def build_checks(skip_site: bool, *, fast: bool = False) -> list[tuple[str, list[str], Path, int]]:
    py = sys.executable
    pytest_cmd = [py, "-m", "pytest", "-m", "not slow", "-q"] if fast else [py, "-m", "pytest", "-q"]
    checks: list[tuple[str, list[str], Path, int]] = [
        ("public release", [py, "scripts/misc/public_release_check.py"], ROOT, 300),
        ("lab healthcheck", [py, "scripts/misc/lab_healthcheck.py"], ROOT, 300),
        ("kb doc audit", [py, "scripts/misc/kb_doc_audit.py"], ROOT, 300),
        ("kb frontmatter", [py, "scripts/misc/add_frontmatter.py", "--verify"], ROOT, 300),
        ("llms generation", [py, "scripts/misc/generate_llms_txt.py"], ROOT, 300),
        ("seo audit", [py, "scripts/misc/seo_audit.py"], ROOT, 300),
        ("doc counts", [py, "scripts/misc/check_doc_counts.py"], ROOT, 300),
        ("kb signal sync", [py, "scripts/misc/sync_kb_index_signals.py", "--check"], ROOT, 300),
        ("dead links", [py, "scripts/misc/check_dead_links.py"], ROOT, 300),
        ("ruff", [py, "-m", "ruff", "check", "."], ROOT, 300),
        ("pytest", pytest_cmd, ROOT, 900),
    ]
    if shutil.which("uv"):
        mcp_project = ROOT / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
        exa_project = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP"
        checks.append(
            (
                "mcp pyrefly",
                ["uv", "run", "--locked", "pyrefly", "check"],
                mcp_project,
                300,
            )
        )
        checks.append(
            (
                "exapool pyrefly",
                ["uv", "run", "--locked", "pyrefly", "check"],
                exa_project,
                300,
            )
        )
        metadata_cmd = [
            "uv",
            "run",
            "--locked",
            "--project",
            str(mcp_project),
            "python",
            "scripts/misc/lab_metadata_check.py",
        ]
        if not (ROOT / "mcps" / "reverse_lab_tools" / "tools").is_dir():
            metadata_cmd.append("--skip-catalog")
        checks.append(("mcp metadata", metadata_cmd, ROOT, 300))
        if not fast:
            checks.append(
                (
                    "mcp live tests",
                    [
                        "uv",
                        "run",
                        "--locked",
                        "--project",
                        str(mcp_project),
                        "pytest",
                        "tests/mcp_server/test_mcp_audit_coverage.py",
                        "tests/mcp_server/test_mcp_input_guard.py",
                        "tests/mcp_server/test_mcp_output_schemas.py",
                        "tests/mcp_server/test_mcp_tool_profiles.py",
                        "tests/mcp_server/test_mcp_artifact_edges.py",
                        "tests/mcp_server/test_mcp_tool_effects.py",
                        "tests/mcp_server/test_mcp_core_behavior.py",
                        "tests/mcp_server/test_demo_walkthrough.py",
                        "tests/mcp_server/test_p2_core_mcp_quality.py",
                        "-q",
                    ],
                    ROOT,
                    300,
                )
            )
            checks.append(
                (
                    "exapool live tests",
                    [
                        "uv",
                        "run",
                        "--locked",
                        "--project",
                        str(exa_project),
                        "pytest",
                        "tests/mcp_server/test_audit_scripts_and_exapool.py",
                        "-k",
                        "exapool",
                        "-q",
                    ],
                    ROOT,
                    300,
                )
            )
    if not skip_site and not fast:
        checks.append(
            (
                "site build",
                ["npm", "run", "build"],  # vitepress build with generators
                SITE,
                900,
            )
        )
    return checks


def _summarise(result: dict) -> str:
    """Last meaningful line, so a failure is actionable without the full log."""
    lines = [ln.strip() for ln in result["output"].splitlines() if ln.strip()]
    for line in reversed(lines):
        if any(
            marker in line
            for marker in ("error", "Error", "FAIL", "failed", "FAILED", "mismatch", "STALE")
        ):
            return line[:200]
    return lines[-1][:200] if lines else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-site",
        action="store_true",
        help="skip the VitePress build (slow, needs site/node_modules)",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="run fast dev subset (pytest -m 'not slow', skip live MCP suites and site build)",
    )
    parser.add_argument("--strict", action="store_true", help="fail if optional dependencies (node_modules, uv) are missing")
    parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    args = parser.parse_args()

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass

    results: list[dict] = []
    failures = 0

    if args.fast:
        args.skip_site = True

    if not args.skip_site and not (SITE / "node_modules").is_dir():
        print(
            f"[WARN] {SITE / 'node_modules'} missing — site build skipped. "
            "Run `npm ci` in site/ to enable it (CI enforces npm run build).",
            file=sys.stderr,
        )
        if args.strict:
            results.append(
                {
                    "name": "site node_modules",
                    "cmd": "npm ci",
                    "code": 1,
                    "seconds": 0.0,
                    "output": "--strict enabled: site/node_modules is required.",
                }
            )
            failures += 1
            if not args.json:
                print("[FAIL] --strict enabled: site/node_modules is required.", file=sys.stderr)
        args.skip_site = True

    if shutil.which("uv") is None:
        print(
            "[WARN] uv not found in PATH — MCP pyrefly/metadata/live tests skipped.",
            file=sys.stderr,
        )
        if args.strict:
            results.append(
                {
                    "name": "uv",
                    "cmd": "uv",
                    "code": 127,
                    "seconds": 0.0,
                    "output": "--strict enabled: uv executable is required.",
                }
            )
            failures += 1
            if not args.json:
                print("[FAIL] --strict enabled: uv executable is required.", file=sys.stderr)

    checks = build_checks(True, fast=True) if args.fast else build_checks(args.skip_site)

    for name, cmd, cwd, timeout in checks:
        if shutil.which(cmd[0]) is None and not Path(cmd[0]).exists():
            results.append(
                {"name": name, "cmd": " ".join(cmd), "code": 127,
                 "seconds": 0.0, "output": f"missing executable: {cmd[0]}"}
            )
            failures += 1
            if not args.json:
                print(f"[FAIL] {name}: missing executable {cmd[0]}")
            continue
        result = _run(name, cmd, cwd, timeout)
        results.append(result)
        if result["code"] == 0:
            if not args.json:
                print(f"[ OK ] {name} ({result['seconds']}s)")
        else:
            failures += 1
            if not args.json:
                detail = _summarise(result)
                print(f"[FAIL] {name} ({result['seconds']}s) exit={result['code']}")
                if detail:
                    print(f"       {detail}")

    if args.json:
        payload_str = json.dumps({"failures": failures, "results": results}, ensure_ascii=False, indent=2)
        try:
            print(payload_str)
        except UnicodeEncodeError:
            print(json.dumps({"failures": failures, "results": results}, ensure_ascii=True, indent=2))
    else:
        print()
        print("PASS" if failures == 0 else f"FAILED ({failures} gate(s))")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
