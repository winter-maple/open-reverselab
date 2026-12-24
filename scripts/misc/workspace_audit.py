#!/usr/bin/env python3
"""Report workspace hygiene and storage drift without modifying files."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.winlinks import is_link_or_junction, safe_exists, safe_walk  # noqa: E402
ARTIFACT_ROOTS = (
    "cases",
    "exports",
    "notes",
    "patches",
    "projects",
    "reports",
    "samples",
)
BOARD_ALIASES = {
    "apk-reverse": "android",
    "pe-reverse": "windows",
}
ROOT_LOCAL_ALLOWLIST = {".env", "LOCAL-WORKSPACE.md"}


def run_git(root: Path, *args: str) -> tuple[bytes, str | None]:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        return b"", result.stderr.decode("utf-8", errors="replace").strip()
    return result.stdout, None


def git_untracked_paths(root: Path) -> tuple[list[Path], str | None]:
    raw, error = run_git(root, "status", "--porcelain=v1", "-z", "-uall")
    if error:
        return [], error

    paths: list[Path] = []
    for record in raw.decode("utf-8", errors="surrogateescape").split("\0"):
        if record.startswith("?? "):
            paths.append(Path(record[3:]))
    return sorted(paths, key=lambda path: path.as_posix()), None


def git_tracked_root_names(root: Path) -> tuple[set[str], str | None]:
    raw, error = run_git(root, "ls-files", "--cached", "-z")
    if error:
        return set(), error

    names = {
        path.name
        for item in raw.decode("utf-8", errors="surrogateescape").split("\0")
        if item and len((path := Path(item)).parts) == 1
    }
    return names, None


def directory_usage(root: Path) -> list[dict[str, int | float | str]]:
    buckets: dict[str, dict[str, int]] = {}
    for directory, dirnames, filenames in safe_walk(root):
        directory_path = Path(directory)
        relative = directory_path.relative_to(root)
        if relative == Path("."):
            dirnames[:] = [name for name in dirnames if name != ".git"]
            bucket = "."
        else:
            bucket = relative.parts[0]

        stats = buckets.setdefault(bucket, {"files": 0, "bytes": 0})
        for filename in filenames:
            try:
                stats["bytes"] += (directory_path / filename).stat(follow_symlinks=False).st_size
                stats["files"] += 1
            except OSError:
                continue

    return [
        {
            "path": path,
            "files": stats["files"],
            "bytes": stats["bytes"],
            "mib": round(stats["bytes"] / (1024 * 1024), 2),
        }
        for path, stats in sorted(
            buckets.items(), key=lambda item: (-item[1]["bytes"], item[0])
        )
    ]


def root_local_file_names(root: Path, tracked_root_names: set[str]) -> list[str]:
    return sorted(
        path.name
        for path in root.iterdir()
        if path.is_file()
        and path.name not in tracked_root_names
        and path.name not in ROOT_LOCAL_ALLOWLIST
    )


def git_ignored_paths(root: Path, paths: list[Path]) -> tuple[set[str], str | None]:
    if not paths:
        return set(), None

    input_data = b"\0".join(os.fsencode(path.as_posix()) for path in paths) + b"\0"
    result = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-z", "--stdin"],
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode not in (0, 1):
        return set(), result.stderr.decode("utf-8", errors="replace").strip()

    return {
        item
        for item in result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
        if item
    }, None


def find_root_local_files(
    root: Path,
    tracked_root_names: set[str],
    ignored_root_names: set[str] | None = None,
) -> list[str]:
    ignored = ignored_root_names or set()
    return [
        name
        for name in root_local_file_names(root, tracked_root_names)
        if name not in ignored
    ]


def find_legacy_aliases(root: Path) -> list[dict[str, str]]:
    aliases: list[dict[str, str]] = []
    for artifact_root in ARTIFACT_ROOTS:
        for legacy, canonical in BOARD_ALIASES.items():
            legacy_path = root / artifact_root / legacy
            linked = is_link_or_junction(legacy_path)
            if linked or safe_exists(legacy_path):
                aliases.append(
                    {
                        "path": legacy_path.relative_to(root).as_posix(),
                        "canonical_path": f"{artifact_root}/{canonical}",
                        "kind": "junction" if linked else "directory",
                    }
                )
    return aliases


def legacy_board_migrations(aliases: list[dict[str, str]]) -> list[dict[str, str]]:
    """Return legacy directories that still need content migration."""
    return [item for item in aliases if item.get("kind", "directory") != "junction"]


def group_by_top_level(paths: list[Path]) -> dict[str, int]:
    grouped = Counter(path.parts[0] if path.parts else "." for path in paths)
    return dict(sorted(grouped.items()))


def build_report(root: Path, include_usage: bool = True) -> dict[str, Any]:
    untracked, untracked_error = git_untracked_paths(root)
    tracked_root_names, tracked_error = git_tracked_root_names(root)
    root_candidate_names = root_local_file_names(root, tracked_root_names)
    ignored_root_files, ignored_root_error = git_ignored_paths(
        root, [Path(name) for name in root_candidate_names]
    )
    git_errors = [
        error
        for error in (untracked_error, tracked_error, ignored_root_error)
        if error
    ]
    root_local_files = find_root_local_files(
        root, tracked_root_names, ignored_root_files
    )
    aliases = find_legacy_aliases(root)

    report: dict[str, Any] = {
        "workspace": ".",
        "directory_usage": directory_usage(root) if include_usage else [],
        "untracked": {
            "count": len(untracked),
            "by_top_level": group_by_top_level(untracked),
            "paths": [path.as_posix() for path in untracked],
        },
        "root_local_files": root_local_files,
        "ignored_root_local_files": sorted(ignored_root_files),
        "legacy_board_aliases": aliases,
        "git_errors": git_errors,
    }
    report["overall"] = "WARN" if has_actionable_findings(report) else "PASS"
    return report


def has_actionable_findings(report: dict[str, Any]) -> bool:
    return bool(
        report["untracked"]["count"]
        or report["root_local_files"]
        or legacy_board_migrations(report["legacy_board_aliases"])
        or report["git_errors"]
    )


def render_text(report: dict[str, Any], limit: int) -> str:
    limit = max(0, limit)
    lines = [f"Workspace audit: {report['overall']}"]
    usage = report["directory_usage"][:limit]
    if usage:
        lines.append("Largest directories:")
        lines.extend(
            f"  {row['path']}: {row['mib']:.2f} MiB ({row['files']} files)"
            for row in usage
        )

    untracked = report["untracked"]
    lines.append(f"Nonignored untracked paths: {untracked['count']}")
    if untracked["by_top_level"]:
        lines.append(
            "  " + ", ".join(
                f"{name}={count}" for name, count in untracked["by_top_level"].items()
            )
        )
    if report["root_local_files"]:
        lines.append("Root local files: " + ", ".join(report["root_local_files"][:limit]))
    ignored_root_files = report.get("ignored_root_local_files", [])
    if ignored_root_files:
        lines.append("Ignored root local files: " + ", ".join(ignored_root_files[:limit]))
    migrations = legacy_board_migrations(report["legacy_board_aliases"])
    compatibility_aliases = [
        item
        for item in report["legacy_board_aliases"]
        if item.get("kind") == "junction"
    ]
    if migrations:
        lines.append("Legacy board migration candidates:")
        lines.extend(
            f"  {item['path']} -> {item['canonical_path']}"
            for item in migrations[:limit]
        )
    if compatibility_aliases:
        lines.append("Compatibility board aliases:")
        lines.extend(
            f"  {item['path']} -> {item['canonical_path']}"
            for item in compatibility_aliases[:limit]
        )
    if report["git_errors"]:
        lines.append("Git errors: " + "; ".join(report["git_errors"]))
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="workspace root to inspect")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--top", type=int, default=12, help="maximum rows shown by text output")
    parser.add_argument("--no-usage", action="store_true", help="skip the recursive disk-usage scan")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="return nonzero for untracked files, unignored root local files, or legacy directories needing migration",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"workspace root does not exist: {root}")
    if args.top < 1:
        parser.error("--top must be at least 1")

    report = build_report(root, include_usage=not args.no_usage)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_text(report, args.top))
    return 1 if args.strict and has_actionable_findings(report) else 0


if __name__ == "__main__":
    raise SystemExit(main())
