#!/usr/bin/env python3
"""One-click orchestrator for generated KB/site artifacts and doc counts.

Chains:
  1. scripts/misc/sync_kb_index_signals.py
  2. scripts/misc/generate_llms_txt.py
  3. scripts/misc/gen_vitepress_sidebar.py
  4. scripts/misc/check_doc_counts.py

Usage:
    python scripts/misc/sync_generated_docs.py --check
    python scripts/misc/sync_generated_docs.py --fix
    python scripts/misc/sync_generated_docs.py --check --json
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.stdio import configure_utf8_stdio as _configure_stdio  # noqa: E402

SIDEBAR_OUTPUT_FILES = (
    "sidebar.ts",
    "boards.json",
    "mcp-tools.json",
    "mcp-server-tools.json",
    "mcp-tool-graph.json",
)


def _run_step(name: str, cmd: list[str], cwd: Path = ROOT) -> dict[str, Any]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return {
        "name": name,
        "cmd": cmd,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def _check_sidebar_outputs(root: Path = ROOT) -> dict[str, Any]:
    """Run gen_vitepress_sidebar into a temp dir and diff against site/.vitepress/."""
    script_path = root / "scripts" / "misc" / "gen_vitepress_sidebar.py"
    out_dir = root / "site" / ".vitepress"
    spec = importlib.util.spec_from_file_location("gen_vitepress_sidebar_sync_check", script_path)
    if not spec or not spec.loader:
        return {
            "name": "gen_vitepress_sidebar",
            "ok": False,
            "returncode": 1,
            "stdout": "",
            "stderr": f"Failed to load {script_path}",
        }
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    stale: list[str] = []
    with tempfile.TemporaryDirectory(prefix="reverselab_sidebar_check_") as tmpdir:
        tmp_path = Path(tmpdir)
        old_out = module.OUT_DIR
        captured_out = io.StringIO()
        try:
            module.OUT_DIR = tmp_path
            with contextlib.redirect_stdout(captured_out):
                rc = module.main()
        except Exception as exc:
            return {
                "name": "gen_vitepress_sidebar",
                "ok": False,
                "returncode": 1,
                "stdout": captured_out.getvalue().strip(),
                "stderr": str(exc),
            }
        finally:
            module.OUT_DIR = old_out

        if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
            return {
                "name": "gen_vitepress_sidebar",
                "ok": False,
                "returncode": rc,
                "stdout": captured_out.getvalue().strip(),
                "stderr": f"gen_vitepress_sidebar exited with {rc}",
            }

        for fname in SIDEBAR_OUTPUT_FILES:
            expected_file = tmp_path / fname
            actual_file = out_dir / fname
            if not expected_file.is_file():
                stale.append(f"MISSING_GENERATED: {fname}")
                continue
            if not actual_file.is_file():
                stale.append(f"MISSING: site/.vitepress/{fname}")
                continue
            expected = expected_file.read_text(encoding="utf-8").replace("\r\n", "\n")
            actual = actual_file.read_text(encoding="utf-8").replace("\r\n", "\n")
            if expected != actual:
                stale.append(f"STALE: site/.vitepress/{fname}")

    return {
        "name": "gen_vitepress_sidebar",
        "ok": not stale,
        "returncode": 0 if not stale else 1,
        "stdout": "OK" if not stale else "\n".join(stale),
        "stderr": "",
    }


def run_sync(*, fix: bool = False, root: Path = ROOT) -> dict[str, Any]:
    py = sys.executable
    steps: list[dict[str, Any]] = []

    sync_cmd = [py, str(root / "scripts/misc/sync_kb_index_signals.py")]
    if not fix:
        sync_cmd.append("--check")
    steps.append(_run_step("sync_kb_index_signals", sync_cmd, cwd=root))

    llms_cmd = [py, str(root / "scripts/misc/generate_llms_txt.py")]
    if not fix:
        llms_cmd.append("--check")
    steps.append(_run_step("generate_llms_txt", llms_cmd, cwd=root))

    if fix:
        sidebar_cmd = [py, str(root / "scripts/misc/gen_vitepress_sidebar.py")]
        steps.append(_run_step("gen_vitepress_sidebar", sidebar_cmd, cwd=root))
    else:
        steps.append(_check_sidebar_outputs(root=root))

    counts_cmd = [py, str(root / "scripts/misc/check_doc_counts.py")]
    if fix:
        counts_cmd.append("--fix")
    steps.append(_run_step("check_doc_counts", counts_cmd, cwd=root))

    ok = all(step["ok"] for step in steps)
    return {
        "mode": "fix" if fix else "check",
        "ok": ok,
        "steps": steps,
    }


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify generated docs and counts without modifying files")
    mode.add_argument("--fix", action="store_true", help="regenerate derived docs and refresh hand-written counts")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON output")
    args = parser.parse_args(argv)

    fix = bool(args.fix)
    report = run_sync(fix=fix)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for step in report["steps"]:
            tag = "[OK]" if step["ok"] else "[FAIL]"
            print(f"{tag} {step['name']}")
            if not step["ok"]:
                detail = step["stderr"] or step["stdout"]
                if detail:
                    for line in detail.splitlines()[:10]:
                        print(f"    {line}")
        print(f"\nsync_generated_docs ({report['mode']}): {'PASS' if report['ok'] else 'FAIL'}")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
