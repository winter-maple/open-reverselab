#!/usr/bin/env python3
"""Archive a local artifact tree to a zip, verify it, then delete the original.

Why this exists
---------------
Pruning local evidence (`samples/`, `exports/`, `cases/`, `projects/`, ...) is a
routine maintenance task, but the obvious implementations get three things wrong
on Windows:

1. **Reparse points get followed.** `exports/<board>`,
   `cases/<case-name>`, `projects/<board>` and friends may be
   junctions into an external `<data-root>`. A recursive delete that follows
   them destroys real data outside the repository.
2. **Read-only files abort the delete.** Git marks `.git/objects/pack/*.idx`
   read-only, so `shutil.rmtree` raises `Access denied` partway through and
   leaves a half-deleted tree.
3. **`Compress-Archive` skips hidden files.** `.git/`, `.github/`, `.npmrc`
   silently vanish, so the "backup" is not actually a backup.

This tool runs the whole sequence with explicit guards:

    scan -> zip (hidden files included) -> verify -> unlink reparse points
         -> clear read-only -> re-scan for links -> delete

Tracked skeleton placeholders (`.gitkeep`, `README.md`, `AI-USAGE.md`) are kept
in place, so pruning `exports/windows/procmon` removes the Procmon capture and
leaves the tracked `.gitkeep` untouched. Anything else git tracks makes the tool
refuse unless `--allow-tracked` is passed.

Usage:
    python scripts/misc/archive_and_prune.py samples/example-repo --dry-run
    python scripts/misc/archive_and_prune.py samples/example-repo --archive-dir _archive
    python scripts/misc/archive_and_prune.py exports/windows/procmon --archive-only

The archive directory is `$REVERSELAB_ARCHIVE_DIR` when set, otherwise
`<repo>/.work/prune-archive` (git-ignored).
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import uuid
import zipfile
from datetime import datetime
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from reverselab_core.winlinks import is_reparse_point  # noqa: E402
# scratch, never repository sources (kb/, scripts/, tools/, ...).
DEFAULT_PRUNE_ROOTS = frozenset(
    {"cases", "exports", "logs", "notes", "patches", "projects", "reports", "samples", "tmp", "work", ".work"}
)
# Tracked placeholders that must survive a prune (they are the repo's skeleton).
SKELETON_NAMES = frozenset({"README.md", "AI-USAGE.md", ".gitkeep"})



def scan_tree(root: Path) -> tuple[list[Path], list[Path], list[Path], int]:
    """Walk `root` without following reparse points.

    Returns (files, dirs, links, total_bytes) where `links` are the reparse
    points that must be unlinked before deletion.
    """
    files: list[Path] = []
    dirs: list[Path] = []
    links: list[Path] = []
    total = 0
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            path = Path(entry.path)
            try:
                if entry.is_symlink() or is_reparse_point(path):
                    links.append(path)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    dirs.append(path)
                    stack.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return files, dirs, links, total


def unlink_reparse_points(links: list[Path]) -> list[str]:
    """Remove the links themselves; their targets are never touched."""
    problems: list[str] = []
    for link in links:
        try:
            if os.name == "nt":
                # Dangling Windows directory junctions report is_dir() == False, so
                # prefer os.rmdir first and fall back to os.unlink for file symlinks.
                try:
                    os.rmdir(link)
                except OSError:
                    os.unlink(link)
            elif link.is_dir() and not link.is_symlink():
                os.rmdir(link)
            else:
                os.unlink(link)
        except OSError as exc:
            problems.append(f"{link}: {exc}")
    return problems


def create_archive(root: Path, files: list[Path], dirs: list[Path], dest: Path) -> None:
    """Zip `files` plus empty directories. Hidden files are included."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for path in files:
                archive.write(path, path.relative_to(root).as_posix())
            # Preserve empty directories; `writestr` on a trailing-slash name does it.
            for path in dirs:
                try:
                    with os.scandir(path) as it:
                        has_child = any(True for _ in it)
                except OSError:
                    continue
                if not has_child:
                    archive.writestr(path.relative_to(root).as_posix() + "/", b"")
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def verify_archive(dest: Path, expected_files: int, expected_bytes: int) -> list[str]:
    """Confirm the archive is readable and holds exactly what we scanned."""
    problems: list[str] = []
    try:
        with zipfile.ZipFile(dest) as archive:
            payload = [info for info in archive.infolist() if not info.is_dir()]
            if len(payload) != expected_files:
                problems.append(f"archive holds {len(payload)} files, expected {expected_files}")
            actual_bytes = sum(info.file_size for info in payload)
            if actual_bytes != expected_bytes:
                problems.append(f"archive holds {actual_bytes} uncompressed bytes, expected {expected_bytes}")
            corrupt = archive.testzip()
            if corrupt is not None:
                problems.append(f"corrupt entry in archive: {corrupt}")
    except (OSError, zipfile.BadZipFile) as exc:
        problems.append(f"archive unreadable: {exc}")
    return problems


def clear_readonly(paths: list[Path]) -> int:
    """Drop the read-only bit so the delete cannot stall halfway."""
    cleared = 0
    for path in paths:
        try:
            mode = path.stat().st_mode
            if not mode & stat.S_IWRITE:
                path.chmod(mode | stat.S_IWRITE)
                cleared += 1
        except OSError:
            continue
    return cleared


def tracked_files_under(target: Path) -> list[str]:
    """Git-tracked files inside `target`; pruning those would delete repo content."""
    try:
        out = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "--", str(target.relative_to(ROOT))],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError, ValueError):
        return []
    return [line for line in out.splitlines() if line]


def path_key(path: Path) -> str:
    """Case-insensitive identity for Windows path comparison."""
    return os.path.normcase(os.path.normpath(str(path)))


def prune_tree(root: Path, files: list[Path], dirs: list[Path], preserved: set[str]) -> None:
    """Delete `files`/`dirs` except `preserved` keys, then the root if it is empty."""
    for path in files:
        if path_key(path) in preserved:
            continue
        try:
            path.unlink()
        except OSError:
            pass
    # Deepest first, so children are gone before their parent is attempted.
    for path in sorted(dirs, key=lambda item: len(item.parts), reverse=True):
        if any(kept.startswith(path_key(path) + os.sep) for kept in preserved):
            continue
        try:
            os.rmdir(path)
        except OSError:
            pass
    if not preserved:
        try:
            os.rmdir(root)
        except OSError:
            pass


def unexpected_leftovers(root: Path, preserved: set[str]) -> list[Path]:
    """Paths still on disk that are neither preserved nor an ancestor of one."""
    if not root.exists():
        return []
    root_key = path_key(root)
    keep_dirs: set[str] = set()
    for kept in preserved:
        parent = os.path.dirname(kept)
        while parent and parent != root_key and parent.startswith(root_key + os.sep):
            keep_dirs.add(parent)
            parent = os.path.dirname(parent)
    files, dirs, links, _ = scan_tree(root)
    return [p for p in files + dirs + links if path_key(p) not in preserved and path_key(p) not in keep_dirs]


def _find_reparse_ancestor(raw_target: Path, repo_root: Path) -> Path | None:
    """Check `raw_target` and every ancestor segment below `repo_root` for reparse points/symlinks."""
    normalized = Path(os.path.abspath(str(raw_target)))
    root_abs = Path(os.path.abspath(str(repo_root)))
    if normalized.is_symlink() or is_reparse_point(normalized):
        return normalized
    try:
        rel_parts = normalized.relative_to(root_abs).parts
    except ValueError:
        return None
    cur = root_abs
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink() or is_reparse_point(cur):
            return cur
    return None


def resolve_target(raw: str) -> tuple[Path | None, str | None]:
    """Validate the target and return (absolute_path, error)."""
    if not raw or not raw.strip() or "\x00" in raw:
        return None, "invalid target path"
    target = Path(raw)
    if not target.is_absolute():
        target = ROOT / target
    # Check target AND every ancestor segment below ROOT *before* resolving: `resolve()`
    # would silently turn `exports/<junction>/sub` into an external data-root path.
    reparse_hit = _find_reparse_ancestor(target, ROOT)
    if reparse_hit is not None:
        return None, f"target or ancestor is a junction/symlink: {reparse_hit}"
    try:
        target = target.resolve(strict=False)
    except OSError as exc:
        return None, f"cannot resolve {raw}: {exc}"
    if target == ROOT:
        return None, "refusing to prune the repository root"
    if ROOT not in target.parents:
        return None, f"refusing to prune outside the repository: {target}"
    if not target.exists():
        return None, f"target does not exist: {target}"
    if not target.is_dir():
        return None, f"target must be a directory: {target}"
    return target, None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", help="repository-relative (or absolute) tree to archive and delete")
    parser.add_argument("--archive-dir", type=Path, help="where to write the zip; defaults to $REVERSELAB_ARCHIVE_DIR")
    parser.add_argument("--dry-run", action="store_true", help="scan and report only; change nothing")
    parser.add_argument("--archive-only", action="store_true", help="write the archive but keep the source tree")
    parser.add_argument("--allow-tracked", action="store_true", help="permit pruning paths that git tracks")
    parser.add_argument("--allow-any", action="store_true", help="permit pruning outside the local-evidence roots")
    args = parser.parse_args()

    report: dict[str, object] = {"target": args.target, "overall": "FAIL", "failures": [], "actions": []}
    failures: list[str] = report["failures"]  # type: ignore[assignment]
    actions: list[str] = report["actions"]  # type: ignore[assignment]

    target, error = resolve_target(args.target)
    if error or target is None:
        failures.append(error or "invalid target")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1
    rel = target.relative_to(ROOT).as_posix()
    report["resolved"] = str(target)

    top = target.relative_to(ROOT).parts[0]
    if not args.allow_any and top not in DEFAULT_PRUNE_ROOTS:
        failures.append(f"'{top}/' is not a local-evidence root; pass --allow-any to override")

    tracked = tracked_files_under(target)
    preserved: set[str] = set()
    if not args.allow_tracked:
        non_skeleton = [rel for rel in tracked if Path(rel).name not in SKELETON_NAMES]
        if non_skeleton:
            failures.append(
                f"target contains {len(non_skeleton)} git-tracked non-placeholder file(s), "
                f"e.g. {non_skeleton[0]}; pass --allow-tracked to override"
            )
        else:
            preserved = {path_key(ROOT / rel) for rel in tracked}
            if preserved:
                report["preserved"] = sorted(tracked)

    if failures:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1

    files, dirs, links, total_bytes = scan_tree(target)
    report.update(
        {
            "files": len(files),
            "directories": len(dirs),
            "reparse_points": len(links),
            "bytes": total_bytes,
            "megabytes": round(total_bytes / 1024 / 1024, 1),
        }
    )
    actions.append(f"scanned {len(files)} files / {len(dirs)} dirs ({report['megabytes']} MB)")
    if links:
        actions.append(f"will unlink {len(links)} reparse point(s) without following them")
        report["reparse_point_paths"] = [str(p.relative_to(ROOT)) for p in links[:20]]

    if args.dry_run:
        actions.append("dry-run: nothing written or deleted")
        report["overall"] = "PASS"
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    archive_dir = args.archive_dir or os.environ.get("REVERSELAB_ARCHIVE_DIR")
    archive_dir = Path(archive_dir).expanduser() if archive_dir else ROOT / ".work" / "prune-archive"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = archive_dir / f"{rel.replace('/', '-')}-{stamp}.zip"
    report["archive"] = str(dest)

    create_archive(target, files, dirs, dest)
    problems = verify_archive(dest, len(files), total_bytes)
    if problems:
        failures.extend(problems)
        failures.append(f"source kept; inspect/remove the incomplete archive at {dest}")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1
    report["archive_bytes"] = dest.stat().st_size
    actions.append(f"archived and verified {len(files)} files -> {dest} ({round(dest.stat().st_size / 1024 / 1024, 1)} MB)")

    if args.archive_only:
        actions.append("archive-only: source kept")
        report["overall"] = "PASS"
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    unlink_problems = unlink_reparse_points(links)
    if unlink_problems:
        failures.extend(unlink_problems)
        failures.append("source kept; archive is intact")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1

    # Re-scan rather than trusting the pre-unlink inventory: this is the last
    # gate before an irreversible delete, and a followed junction would destroy
    # data outside the repository.
    remaining_links = scan_tree(target)[2]
    if remaining_links:
        failures.append(f"reparse point(s) still present after unlink: {remaining_links[0]}")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1

    report["readonly_cleared"] = clear_readonly(dirs + files)
    prune_tree(target, files, dirs, preserved)
    leftovers = unexpected_leftovers(target, preserved)
    if leftovers:
        failures.append(f"{len(leftovers)} path(s) survived the delete, e.g. {leftovers[0]}")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1
    actions.append(f"deleted {rel}" if not preserved else f"pruned {rel}, kept {len(preserved)} placeholder(s)")
    report["overall"] = "PASS"
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
