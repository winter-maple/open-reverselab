#!/usr/bin/env python3
"""Install a local pre-commit hook that runs the release and MCP metadata gates.

Why: `public_release_check.py` catches leaks, but only when it is run. By then a
polluted working tree has already existed, and a careless `git add -A` plus
commit would carry it into history. The ignore rules stop most of it, but rules
drift as new tools appear. A pre-commit hook is the earliest automatic gate.

The hook lives in `.git/hooks/` (never committed, per-clone) and scans only the
files being committed, so it stays fast.

Usage:
    python scripts/misc/install_git_hooks.py            # install
    python scripts/misc/install_git_hooks.py --remove   # uninstall
    python scripts/misc/install_git_hooks.py --check    # report status
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

HOOK_MARKER = "# reverselab-public-release-gate"

HOOK_BODY = f"""#!/bin/sh
{HOOK_MARKER}
# Installed by scripts/misc/install_git_hooks.py — remove with --remove.
# Two gates:
#   1. privacy/leak gate on staged content (always, ~0.2s)
#   2. MCP metadata gate — only when MCP files are staged (~2.5s)
#      Verifies annotations / output schemas / wiring actually reach the
#      client. Unit tests can't catch "declared but silently dropped".

set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"

# Prefer the project's own interpreter when available.
if command -v python >/dev/null 2>&1; then
    PY=python
elif command -v python3 >/dev/null 2>&1; then
    PY=python3
else
    echo "[pre-commit] python not found; skipping gates" >&2
    exit 0
fi

if ! "$PY" "$REPO_ROOT/scripts/misc/public_release_check.py" --staged; then
    echo "" >&2
    echo "[pre-commit] blocked: staged files failed the public-release gate." >&2
    echo "             Fix the reported paths, or commit with --no-verify to bypass." >&2
    exit 1
fi

# MCP metadata gate — 只在动了 MCP server / 检查脚本时跑。
# 每次都跑会拖慢无关提交；改了 MCP 却不跑则会放过「声明了但没生效」——
# 这类缺陷单元测试抓不到（schema 裁剪、序列化别名、快照漂移）。
if git diff --cached --name-only | grep -qE '^(tools/skills/mcp/ReverseLabToolsMCP/|scripts/misc/lab_metadata_check[.]py)'; then
    echo "[pre-commit] MCP files staged — running metadata gate..." >&2
    if ! "$PY" "$REPO_ROOT/scripts/misc/lab_metadata_check.py"; then
        echo "" >&2
        echo "[pre-commit] blocked: MCP metadata check failed." >&2
        echo "             Annotations / schemas / wiring are not reaching the client." >&2
        exit 1
    fi
fi
exit 0
"""


def hooks_dir() -> Path:
    """Resolve .git/hooks, honouring worktrees and core.hooksPath."""
    configured = subprocess.run(
        ["git", "-C", str(ROOT), "config", "--get", "core.hooksPath"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    if configured:
        return Path(configured) if Path(configured).is_absolute() else ROOT / configured

    git_dir = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--git-dir"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    git_path = Path(git_dir)
    if not git_path.is_absolute():
        git_path = ROOT / git_path
    return git_path / "hooks"


def install() -> int:
    target_dir = hooks_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    hook = target_dir / "pre-commit"

    if hook.exists():
        existing = hook.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing:
            print(f"[!] {hook} already exists and was not created by this script.")
            print("    Refusing to overwrite. Inspect it, then re-run with --remove first.")
            return 1

    hook.write_text(HOOK_BODY, encoding="utf-8")
    if os.name != "nt":
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[OK] installed pre-commit hook: {hook}")
    print("     Gate 1: public_release_check.py --staged (privacy/leak)")
    print("     Gate 2: lab_metadata_check.py (only when MCP files are staged)")
    print("     Bypass a single commit with: git commit --no-verify")
    return 0


def remove() -> int:
    hook = hooks_dir() / "pre-commit"
    if not hook.exists():
        print("[i] no pre-commit hook to remove")
        return 0
    text = hook.read_text(encoding="utf-8", errors="replace")
    if HOOK_MARKER not in text:
        print(f"[!] {hook} was not created by this script; leaving it alone.")
        return 1
    hook.unlink()
    print(f"[OK] removed pre-commit hook: {hook}")
    return 0


def check() -> int:
    hook = hooks_dir() / "pre-commit"
    if not hook.exists():
        print("[i] pre-commit hook NOT installed")
        print("    Install with: python scripts/misc/install_git_hooks.py")
        return 1
    text = hook.read_text(encoding="utf-8", errors="replace")
    if HOOK_MARKER in text:
        print(f"[OK] release + metadata gates installed: {hook}")
        return 0
    print(f"[!] {hook} exists but is not the release gate hook")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--remove", action="store_true", help="uninstall the hook")
    group.add_argument("--check", action="store_true", help="report installation status")
    args = parser.parse_args(argv)

    if args.remove:
        return remove()
    if args.check:
        return check()
    return install()


if __name__ == "__main__":
    raise SystemExit(main())
