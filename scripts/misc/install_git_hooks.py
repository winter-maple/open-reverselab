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
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

HOOK_MARKER = "# reverselab-public-release-gate"

# pre-push runs the full CI gate set. It is deliberately NOT in pre-commit:
# the site build alone takes ~50s, and every commit would pay for it.
PREPUSH_MARKER = "# reverselab-prepush-gate"

PREPUSH_BODY = f"""#!/bin/sh
{PREPUSH_MARKER}
# Installed by scripts/misc/install_git_hooks.py — remove with --remove.
# Runs every gate CI enforces, in the same order. Two of them have failed on
# commits whose public-release-check was green:
#   - site build catches Vue template errors in Markdown (bare `<id>` in prose)
#   - llms freshness catches a KB edit without regenerated LLM dumps / documented counts
#
# Skip the slow site build with:  git push --no-verify
# Or run the gates directly:      python scripts/misc/prepush_check.py

set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

if command -v python >/dev/null 2>&1; then
    PY=python
elif command -v python3 >/dev/null 2>&1; then
    PY=python3
else
    echo "[pre-push] blocked: python not found; cannot run release/CI gates." >&2
    echo "           Install Python 3.11+, or bypass once with: git push --no-verify" >&2
    exit 1
fi

echo "[pre-push] running full gate set (site build included)..." >&2
if ! "$PY" "$REPO_ROOT/scripts/misc/prepush_check.py"; then
    echo "" >&2
    echo "[pre-push] blocked: a gate failed. Fix it, or push with --no-verify." >&2
    exit 1
fi
exit 0
"""

HOOK_BODY = f"""#!/bin/sh
{HOOK_MARKER}
# Installed by scripts/misc/install_git_hooks.py — remove with --remove.
# Two gates:
#   1. privacy/leak gate on staged content (always, ~0.2s)
#   2. MCP metadata gate — only when MCP / core / config files are staged (~2.5s)
#      Verifies annotations / output schemas / wiring actually reach the
#      client. Unit tests can't catch "declared but silently dropped".

set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# Fail closed when Python is unavailable instead of silently bypassing leak gates.
if command -v python >/dev/null 2>&1; then
    PY=python
elif command -v python3 >/dev/null 2>&1; then
    PY=python3
else
    echo "[pre-commit] blocked: python not found; cannot run release/metadata gates." >&2
    echo "             Install Python 3.11+, or bypass once with: git commit --no-verify" >&2
    exit 1
fi

if ! "$PY" "$REPO_ROOT/scripts/misc/public_release_check.py" --staged; then
    echo "" >&2
    echo "[pre-commit] blocked: staged files failed the public-release gate." >&2
    echo "             Fix the reported paths, or commit with --no-verify to bypass." >&2
    exit 1
fi

run_metadata_check() {{
    if command -v uv >/dev/null 2>&1; then
        uv run --project tools/skills/mcp/ReverseLabToolsMCP python "$@"
    else
        "$PY" "$@"
    fi
}}

# MCP metadata gate — 只在动了 MCP server / 共享核心 / .mcp.json / 检查脚本时跑。
# 每次都跑会拖慢无关提交；改了 MCP 却不跑则会放过「声明了但没生效」——
# 这类缺陷单元测试抓不到（schema 裁剪、序列化别名、快照漂移）。
if git diff --cached --name-only | grep -qE '^(reverselab_mcp/|tools/skills/mcp/ReverseLabToolsMCP/|reverselab_core/|scripts/misc/lab_metadata_check[.]py$|[.]mcp[.]json$)'; then
    echo "[pre-commit] MCP files staged — running metadata gate..." >&2
    set -- scripts/misc/lab_metadata_check.py
    if [ ! -d "$REPO_ROOT/mcps/reverse_lab_tools/tools" ]; then
        set -- "$@" --skip-catalog
    fi
    if ! run_metadata_check "$@"; then
        echo "" >&2
        echo "[pre-commit] blocked: MCP metadata check failed." >&2
        echo "             Annotations / schemas / wiring are not reaching the client." >&2
        exit 1
    fi
fi
exit 0
"""


def hooks_dir() -> Path:
    """Resolve the active Git hooks directory, honouring worktrees and core.hooksPath."""
    git_path_proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--git-path", "hooks"],
        capture_output=True,
        text=True,
    )
    resolved_raw = (git_path_proc.stdout or "").strip()
    if git_path_proc.returncode == 0 and resolved_raw:
        resolved = Path(resolved_raw).expanduser()
        return resolved if resolved.is_absolute() else ROOT / resolved

    configured = subprocess.run(
        ["git", "-C", str(ROOT), "config", "--get", "core.hooksPath"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    if configured:
        cfg_path = Path(configured).expanduser()
        return cfg_path if cfg_path.is_absolute() else ROOT / cfg_path

    git_dir = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--git-dir"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    git_path = Path(git_dir).expanduser()
    if not git_path.is_absolute():
        git_path = ROOT / git_path
    return git_path / "hooks"


def install() -> int:
    target_dir = hooks_dir()
    target_dir.mkdir(parents=True, exist_ok=True)

    hooks = [
        ("pre-commit", HOOK_MARKER, HOOK_BODY,
         ["Gate 1: public_release_check.py --staged (privacy/leak)",
          "Gate 2: lab_metadata_check.py (only when MCP/core/.mcp.json files are staged)",
          "Bypass a single commit with: git commit --no-verify"]),
        ("pre-push", PREPUSH_MARKER, PREPUSH_BODY,
         ["Gate: prepush_check.py — release / kb audit / seo / llms / catalog /",
          "      ruff / pytest / site build",
          "Bypass a single push with: git push --no-verify"]),
    ]

    # Pre-flight conflict validation across ALL hooks before writing any file.
    for name, marker, _body, _notes in hooks:
        hook = target_dir / name
        if hook.exists():
            existing = hook.read_text(encoding="utf-8", errors="replace")
            if marker not in existing:
                print(f"[!] {hook} already exists and was not created by this script.")
                print("    Refusing to overwrite. Inspect it, then re-run with --remove first.")
                return 1

    for name, _marker, body, notes in hooks:
        hook = target_dir / name
        tmp = hook.with_name(f".{name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(body.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
            if os.name != "nt":
                tmp.chmod(tmp.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            os.replace(tmp, hook)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        print(f"[OK] installed {name} hook: {hook}")
        for note in notes:
            print(f"     {note}")
    return 0


def remove() -> int:
    target_dir = hooks_dir()
    targets = (("pre-commit", HOOK_MARKER), ("pre-push", PREPUSH_MARKER))
    for name, marker in targets:
        hook = target_dir / name
        if not hook.exists():
            continue
        text = hook.read_text(encoding="utf-8", errors="replace")
        if marker not in text:
            print(f"[!] {hook} was not created by this script; leaving it alone.")
            return 1

    for name, _marker in targets:
        hook = target_dir / name
        if not hook.exists():
            print(f"[i] no {name} hook to remove")
            continue
        hook.unlink()
        print(f"[OK] removed {name} hook: {hook}")
    return 0


def check() -> int:
    target_dir = hooks_dir()
    ok = True
    for name, marker, label in (
        ("pre-commit", HOOK_MARKER, "release + metadata gates"),
        ("pre-push", PREPUSH_MARKER, "full CI gate set"),
    ):
        hook = target_dir / name
        if not hook.exists():
            print(f"[i] {name} hook NOT installed ({label})")
            ok = False
            continue
        text = hook.read_text(encoding="utf-8", errors="replace")
        if marker in text:
            print(f"[OK] {label} installed: {hook}")
        else:
            print(f"[!] {hook} exists but is not the {name} gate hook")
            ok = False
    if not ok:
        print("    Install with: python scripts/misc/install_git_hooks.py")
    return 0 if ok else 1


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
