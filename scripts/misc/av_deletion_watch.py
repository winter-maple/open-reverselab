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
import os
import tempfile
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from reverselab_core.winlinks import (  # noqa: E402
    is_link_or_junction as _is_link_or_junction,
    safe_exists as _safe_exists,
)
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




def iter_files(base_rel: str, broken_junctions: list[str] | None = None):
    """Yield (rel_path, size, mtime, group).

    `group` is the storage boundary the file belongs to: the deepest junction
    directory at or above it, otherwise the first-level directory below the
    watched root. Grouping by junction boundary (rather than by path depth)
    matches what can actually go offline at once — one junction target.
    """
    base_path = ROOT / base_rel
    if not _safe_exists(base_path):
        if _is_link_or_junction(base_path):
            if broken_junctions is not None:
                broken_junctions.append(base_rel)
        return
    resolved_root = base_path.resolve()
    root_str = str(resolved_root)
    # 监视根本身就是 junction 时，整棵树只有一个存储边界，不再按一级目录拆分。
    root_is_junction = _is_link_or_junction(base_path)
    stack = [(resolved_root, base_rel, {root_str}, base_rel)]
    while stack:
        real_dir, rel_prefix, ancestors, group = stack.pop()
        try:
            with os.scandir(real_dir) as it:
                for entry in it:
                    if entry.name in SKIP_DIR_NAMES:
                        continue
                    item_rel = f"{rel_prefix}/{entry.name}"
                    try:
                        if entry.is_file(follow_symlinks=False):
                            stat = entry.stat()
                            yield item_rel, stat.st_size, int(stat.st_mtime), group
                            continue

                        is_link = _is_link_or_junction(entry)
                        if is_link:
                            child_path = Path(entry.path)
                            if not _safe_exists(child_path):
                                if broken_junctions is not None:
                                    broken_junctions.append(item_rel)
                                continue
                            if child_path.is_dir():
                                if _is_volatile(item_rel):
                                    continue
                                resolved_child = child_path.resolve()
                                canonical = str(resolved_child)
                                if canonical in ancestors:
                                    continue
                                # A junction is its own storage boundary.
                                stack.append((resolved_child, item_rel, ancestors | {canonical}, item_rel))
                            else:
                                stat = entry.stat(follow_symlinks=True)
                                yield item_rel, stat.st_size, int(stat.st_mtime), group
                        else:
                            if entry.is_dir():
                                if _is_volatile(item_rel):
                                    continue
                                # Plain dirs below a plain watched root start a group at depth 1;
                                # deeper plain dirs inherit their ancestor's group.
                                next_group = item_rel if (rel_prefix == base_rel and not root_is_junction) else group
                                stack.append((Path(entry.path), item_rel, ancestors, next_group))
                    except OSError:
                        continue
        except OSError:
            continue


def snapshot(
    broken_junctions: list[str] | None = None,
    groups: dict[str, int] | None = None,
) -> dict[str, dict[str, int]]:
    manifest: dict[str, dict[str, int]] = {}
    for rel in WATCHED_DIRS:
        for item_rel, size, mtime, group in iter_files(rel, broken_junctions=broken_junctions):
            manifest[item_rel] = {"size": size, "mtime": mtime}
            if groups is not None:
                groups[group] = groups.get(group, 0) + 1
    return manifest


_PAYLOAD_CACHE: tuple[tuple[Path, int, int], dict] | None = None


def _load_payload() -> dict:
    """Read and parse the manifest once.

    The manifest is ~74 MB of JSON; `--check` needs `files`, `groups` and
    `group_counts` from it. Parsing it three times cost several seconds.
    """
    global _PAYLOAD_CACHE
    if not MANIFEST.exists():
        _PAYLOAD_CACHE = None
        return {}
    try:
        st = MANIFEST.stat()
        cache_key = (MANIFEST, st.st_mtime_ns, st.st_size)
        if _PAYLOAD_CACHE is not None and _PAYLOAD_CACHE[0] == cache_key:
            return _PAYLOAD_CACHE[1]
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        res = data if isinstance(data, dict) else {}
        _PAYLOAD_CACHE = (cache_key, res)
        return res
    except (OSError, json.JSONDecodeError):
        _PAYLOAD_CACHE = None
        return {}


def load_manifest() -> dict[str, dict[str, int]] | None:
    """返回基线文件表；None 表示**没有基线**（与"基线为空"区分）。

    空 dict 是 falsy，直接用它判断存在性会把"合法但空"的基线当成不存在 ——
    当被监视目录被整体清空时，刷新后的基线正好是空的。
    """
    files = _load_payload().get("files")
    return files if isinstance(files, dict) else None


def load_groups() -> list[str]:
    """基线里记录的存储边界（junction 或 watched root 下的一级目录）。

    旧版本（schema < 3）没有这个字段，返回空列表；调用方会退回按 key
    推导的粗粒度分组，只会让那一次检查退化，不影响基线本身。
    """
    groups = _load_payload().get("groups")
    return [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []


def load_group_counts() -> dict[str, int]:
    """基线里每个存储边界的文件数；旧 manifest 返回空 dict。"""
    counts = _load_payload().get("group_counts")
    if not isinstance(counts, dict):
        return {}
    return {k: v for k, v in counts.items() if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)}


def _groups_from_keys(files: dict[str, dict[str, int]]) -> list[str]:
    """Coarse fallback for manifests written before groups were recorded.

    Two path components, which is a superset of "one directory below a
    watched root" — good enough to keep grouping meaningful for one run.
    """
    out: set[str] = set()
    for key in files:
        parts = key.split("/")
        out.add("/".join(parts[:2]) if len(parts) > 2 else key)
    return sorted(out)


def save_manifest(
    files: dict[str, dict[str, int]],
    groups: list[str] | None = None,
    group_counts: dict[str, int] | None = None,
) -> None:
    global _PAYLOAD_CACHE
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 3,
        "watched": WATCHED_DIRS,
        "volatile": VOLATILE_DIRS,
        "count": len(files),
        "groups": sorted(groups) if groups is not None else _groups_from_keys(files),
        "group_counts": dict(sorted((group_counts or {}).items())),
        "files": files,
    }
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=MANIFEST.parent,
            prefix=".manifest.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(encoded)
            fh.flush()
        os.replace(tmp_path, MANIFEST)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    _PAYLOAD_CACHE = None


def group_of(path: str, groups: set[str] | list[str]) -> str:
    """Longest-prefix match: a nested junction wins over its ancestor group.

    Walks the path's own prefixes from longest to shortest, so the cost is
    O(path depth) per file instead of O(len(groups)).
    """
    pool = groups if isinstance(groups, set) else set(groups)
    parts = path.split("/")
    for i in range(len(parts), 0, -1):
        candidate = "/".join(parts[:i])
        if candidate in pool:
            return candidate
    return parts[0]


def zeroed_groups(
    prev_counts: dict[str, int],
    curr_counts: dict[str, int],
    min_files: int = 5,
) -> list[str]:
    """Groups that had files in the baseline and have none now.

    A group is a storage boundary: a junction target directory or a
    first-level directory of a watched root. It going to zero means that
    boundary is unreachable or was wiped — not a normal single-file loss.

    Both count maps are produced by `snapshot()` during the walk, so this
    comparison is O(groups) and touches no files.

    `min_files` keeps one-file groups from turning every ordinary deletion
    into a hard block: a boundary that only ever held one file cannot be
    distinguished from that file being deleted. Groups below the threshold
    still show up in the global drop-ratio guard.
    """
    return [
        f"{g} ({n} -> 0)"
        for g, n in sorted(prev_counts.items())
        if isinstance(n, int) and not isinstance(n, bool) and n >= min_files and curr_counts.get(g, 0) == 0
    ]

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--snapshot", action="store_true", help="record current state as the baseline")
    group.add_argument("--check", action="store_true", help="compare against the baseline")
    ap.add_argument("--strict", action="store_true", help="exit 1 when files are missing")
    ap.add_argument("--no-update", action="store_true", help="do not refresh the baseline after a check")
    ap.add_argument("--limit", type=int, default=50, help="max missing paths to list (default 50)")
    ap.add_argument("--force", action="store_true", help="force writing snapshot even if broken junctions or empty targets are detected")
    args = ap.parse_args()

    previous: dict[str, dict[str, int]] | None = None
    if args.check:
        previous = load_manifest()
        if previous is None:
            print(json.dumps({
                "overall": "NO-BASELINE",
                "detail": "no manifest yet; run --snapshot first to establish a baseline",
                "manifest": str(MANIFEST.relative_to(ROOT)),
                "current_files": 0,
            }, ensure_ascii=False, indent=2))
            return 0

    broken_junctions: list[str] = []
    current_groups: dict[str, int] = {}
    current = snapshot(broken_junctions=broken_junctions, groups=current_groups)

    if args.snapshot:
        if broken_junctions and not args.force:
            print(json.dumps({
                "action": "snapshot",
                "overall": "SNAPSHOT-ABORTED",
                "error": f"Broken junction(s) detected: {broken_junctions}. Overwriting baseline would drop records for disconnected targets. Use --force to override.",
                "broken_junctions": broken_junctions,
                "current_files": len(current),
            }, ensure_ascii=False, indent=2))
            return 1

        if len(current) == 0 and not args.force:
            previous = load_manifest()
            if previous and len(previous) > 0:
                print(json.dumps({
                    "action": "snapshot",
                    "overall": "SNAPSHOT-ABORTED",
                    "error": "Scan found 0 files while existing baseline has records. Refusing to write empty baseline. Use --force to override.",
                    "current_files": 0,
                }, ensure_ascii=False, indent=2))
                return 1

        # --force 覆盖时把即将丢弃的基线记录数说清楚，避免"确认删除"和
        # "盘没挂上手滑加 --force"两种情况长得一样。
        dropped = 0
        if args.force:
            old = load_manifest() or {}
            dropped = len(set(old) - set(current))
        save_manifest(current, groups=list(current_groups), group_counts=current_groups)
        payload = {
            "action": "snapshot",
            "manifest": str(MANIFEST.relative_to(ROOT)),
            "files": len(current),
            "groups": len(current_groups),
            "watched": WATCHED_DIRS,
        }
        if dropped:
            payload["dropped_from_baseline"] = dropped
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    assert previous is not None

    missing = sorted(set(previous) - set(current))
    added = sorted(set(current) - set(previous))
    # 大小变化不算删除，但同样值得知道（截断/半写）。
    changed = sorted(
        key for key in set(previous) & set(current)
        if not isinstance(previous[key], dict) or previous[key].get("size") != current[key].get("size")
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

    # 分组边界取自"基线里记过的 ∪ 本次扫到的"：目标盘离线时本次扫不到它，
    # 但基线里的边界还在，归零才能被识别出来。两侧计数都在 walk 时统计，
    # 这里只做 O(groups) 的比较。
    stored_counts = load_group_counts()
    if stored_counts:
        prev_counts = stored_counts
    else:
        # 旧 manifest 没有 group_counts：退回按 key 现算一次。
        fallback_pool = set(load_groups()) | set(_groups_from_keys(previous))
        prev_counts = {}
        for p in previous:
            g = group_of(p, fallback_pool)
            prev_counts[g] = prev_counts.get(g, 0) + 1
    empty_subroots = zeroed_groups(prev_counts, current_groups)

    scan_failed = False
    drop_ratio = (len(missing) / len(previous)) if previous else 0.0

    if len(current) == 0 and len(previous) > 0:
        scan_failed = True
        result["overall"] = "SCAN-FAILED"
        result["error"] = (
            "Scan found 0 files while baseline has entries. Watched directories or external "
            "drives appear offline or unreachable. Baseline update aborted to prevent data loss."
        )
    elif broken_junctions:
        scan_failed = True
        result["overall"] = "SCAN-FAILED"
        result["broken_junctions"] = broken_junctions
        result["error"] = (
            f"Broken junction(s) detected: {broken_junctions}. External target drive or directory "
            "may be disconnected. Baseline update aborted to prevent silent record loss."
        )
    elif empty_subroots:
        scan_failed = True
        result["overall"] = "SCAN-FAILED"
        result["empty_subroots"] = empty_subroots
        result["error"] = (
            f"Subroot target(s) completely emptied or unreachable: {empty_subroots}. "
            "Likely a disconnected external mount or broken target directory. Baseline update aborted. "
            "Use --snapshot --force if intentional."
        )
    elif len(previous) >= 10 and drop_ratio > 0.10:
        scan_failed = True
        result["overall"] = "SCAN-FAILED"
        result["error"] = (
            f"Abnormal drop: {len(missing)} of {len(previous)} files missing ({drop_ratio:.1%}, threshold 10%). "
            "Likely an unmounted volume or disconnected junction. Baseline update aborted. "
            "Run with --snapshot if this deletion was intentional."
        )
    if not args.no_update and not scan_failed:
        save_manifest(current, groups=list(current_groups), group_counts=current_groups)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    if scan_failed:
        return 1
    return 1 if (missing and args.strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
