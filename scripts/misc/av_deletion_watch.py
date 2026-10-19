#!/usr/bin/env python3
"""Detect files silently deleted from gitignored directories.

Why this exists
---------------
The directories AV products target — `tools/ctf-website/exploitdb/`, `samples/`,
`exports/`, `cases/`, `work/` — are exactly the ones `.gitignore` excludes. So
when an AV real-time scan deletes a webshell sample out of `exploitdb/exploits/`,
`git status` still reports clean and nothing anywhere raises an error. On
2026-10-06 a Huorong (火绒) real-time scan removed **141 files** from
`tools/ctf-website/exploitdb/exploits/**` during a robocopy run; it was caught
only because someone happened to diff the two trees afterwards.

This keeps a manifest of (path, size, mtime) for those directories and reports
what disappeared between runs. It cannot prevent the deletion — only an AV
allowlist can — but it turns a silent loss into a loud one.

Usage:
    python scripts/misc/av_deletion_watch.py --snapshot   # record current state
    python scripts/misc/av_deletion_watch.py --check      # compare, report losses
    python scripts/misc/av_deletion_watch.py --check --strict   # exit 1 on loss

State lives in `.work/av-watch/manifest.json` (git-ignored). `--check` also
refreshes the manifest for surviving files, so an accepted deletion does not get
reported forever; use `--no-update` to keep the old baseline.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE_DIR = ROOT / ".work" / "av-watch"
MANIFEST = STATE_DIR / "manifest.json"

# 这些目录全部被 .gitignore 排除，删除后 git 不会报告。
WATCHED_DIRS = [
    "tools/ctf-website/exploitdb",
    "tools/ctf-website/sqlmap",
    "tools/ctf-website/dirsearch",
    "tools/ctf-website/jwt_tool",
    "tools/ctf-website/tplmap",
    "samples",
    "exports",
    "cases",
    "work",
    "patches",
    "projects",
]
# 目录自身可能很大；只记录文件元数据，不读内容。
SKIP_DIR_NAMES = {"__pycache__", ".git", "node_modules", ".venv", ".pytest_cache"}

# 易失输出：MCP 响应溢出文件按时间戳命名、用完即弃，不是 AV 删除的对象。
# 把它们算进基线会让每次 --check 都报 LOSS-DETECTED（实测 18 个
# exports/misc/spill/response-*.json），真删除反而被噪声淹没。
VOLATILE_DIRS = [
    "exports/misc/spill",
]


def _is_volatile(rel: str) -> bool:
    return any(rel == v or rel.startswith(v + "/") for v in VOLATILE_DIRS)


def iter_files(base: Path):
    """Walk a watched directory, skipping noise dirs and following no links."""
    if not base.is_dir():
        return
    stack = [base]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    # Junction/reparse points may leave the tree entirely; the
                    # manifest is about local files, so do not descend.
                    continue
                if entry.is_dir():
                    if entry.name in SKIP_DIR_NAMES:
                        continue
                    try:
                        rel_dir = entry.relative_to(ROOT).as_posix()
                    except ValueError:
                        continue
                    if _is_volatile(rel_dir):
                        continue
                    stack.append(entry)
                    continue
                if not entry.is_file():
                    continue
                stat = entry.stat()
            except OSError:
                continue
            yield entry, stat.st_size, int(stat.st_mtime)


def snapshot() -> dict[str, dict[str, int]]:
    manifest: dict[str, dict[str, int]] = {}
    for rel in WATCHED_DIRS:
        base = ROOT / rel
        for path, size, mtime in iter_files(base):
            try:
                key = path.relative_to(ROOT).as_posix()
            except ValueError:
                continue
            manifest[key] = {"size": size, "mtime": mtime}
    return manifest


def load_manifest() -> dict[str, dict[str, int]] | None:
    """返回基线文件表；None 表示**没有基线**（与"基线为空"区分）。

    空 dict 是 falsy，直接用它判断存在性会把"合法但空"的基线当成不存在 ——
    当被监视目录被整体清空时，刷新后的基线正好是空的。
    """
    if not MANIFEST.exists():
        return None
    try:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    files = data.get("files")
    return files if isinstance(files, dict) else None


def save_manifest(files: dict[str, dict[str, int]]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 2,
        "watched": WATCHED_DIRS,
        "volatile": VOLATILE_DIRS,
        "count": len(files),
        "files": files,
    }
    MANIFEST.write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--snapshot", action="store_true", help="record current state as the baseline")
    group.add_argument("--check", action="store_true", help="compare against the baseline")
    ap.add_argument("--strict", action="store_true", help="exit 1 when files are missing")
    ap.add_argument("--no-update", action="store_true", help="do not refresh the baseline after a check")
    ap.add_argument("--limit", type=int, default=50, help="max missing paths to list (default 50)")
    args = ap.parse_args()

    current = snapshot()

    if args.snapshot:
        save_manifest(current)
        print(json.dumps({
            "action": "snapshot",
            "manifest": str(MANIFEST.relative_to(ROOT)),
            "files": len(current),
            "watched": WATCHED_DIRS,
        }, ensure_ascii=False, indent=2))
        return 0

    previous = load_manifest()
    if previous is None:
        print(json.dumps({
            "overall": "NO-BASELINE",
            "detail": "no manifest yet; run --snapshot first to establish a baseline",
            "manifest": str(MANIFEST.relative_to(ROOT)),
            "current_files": len(current),
        }, ensure_ascii=False, indent=2))
        return 0

    missing = sorted(set(previous) - set(current))
    added = sorted(set(current) - set(previous))
    # 大小变化不算删除，但同样值得知道（截断/半写）。
    changed = sorted(
        key for key in set(previous) & set(current)
        if previous[key].get("size") != current[key].get("size")
    )

    result = {
        "overall": "LOSS-DETECTED" if missing else "PASS",
        "baseline_files": len(previous),
        "current_files": len(current),
        "missing_count": len(missing),
        "added_count": len(added),
        "size_changed_count": len(changed),
        "missing": missing[: max(0, args.limit)],
        "size_changed": changed[: max(0, args.limit)],
    }
    if missing:
        result["note"] = (
            "Files under gitignored directories disappeared. AV real-time scanning is the "
            "known cause here; git will NOT report these as deleted. Restore from the "
            "archive or the upstream tool, and add the path to the AV allowlist."
        )

    if not args.no_update:
        save_manifest(current)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if (missing and args.strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
