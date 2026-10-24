#!/usr/bin/env python3
"""Manage, verify, and recreate NTFS Junctions for externalized tools and lab data.

The lab externalizes large tool binaries (to a tools root, default `E:\\dev-tools\\re-tools`)
and large/frequently written case and analysis artifacts (to a data root, default `E:\\lab-data`).
This keeps the repository lightweight while maintaining transparent relative path access.

Only the tools skeleton is tracked (`scripts/misc/junctions_manifest.tools.json`): tool names
are public. Data-root entries index private case/export directory names, so they are never
tracked — they are synthesized at runtime from the live `--data-root` tree following the
conventions in DATA_TOP_CONVENTIONS / DATA_ROOT_LINKS. The merged view (skeleton + synthesized
data entries) drives --check/--create and can be snapshotted to the local, git-ignored
`scripts/misc/junctions_manifest.json` with --write-manifest.

Usage:
    python scripts/misc/setup_junctions.py --check
    python scripts/misc/setup_junctions.py --create --tools-root D:\\tools --data-root D:\\lab-data
    python scripts/misc/setup_junctions.py --write-manifest
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _winlinks import is_junction as _is_junction  # noqa: E402
TOOLS_MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.tools.json"
LOCAL_MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.json"

DEFAULT_TOOLS_ROOT = Path(os.environ.get("REVERSELAB_TOOLS_ROOT", r"E:\dev-tools\re-tools"))
DEFAULT_DATA_ROOT = Path(os.environ.get("REVERSELAB_DATA_ROOT", r"E:\lab-data"))

# Junction conventions for the data root, derived from the manifest historically shipped in
# the repo (untracked 2026-10-24 because its data entries indexed private case names).
#   "children" — one junction per child directory: <top>/<child>, or <top>/<category>/<child>
#   "whole"    — a single junction for the directory itself: <top>/<category>
# A top mapped to "children" links its child dirs directly (cases/). Otherwise each category
# dir is looked up in its table; categories missing from the table default to "whole", so a
# new data-root category becomes reachable through one junction instead of being dropped.
# New children of a "children" category are picked up automatically. Missing top dirs are
# skipped. projects/misc is "children" over an empty dir, i.e. intentionally zero entries.
DATA_TOP_CONVENTIONS: dict[str, dict[str, str] | str] = {
    "cases": "children",
    "exports": {
        "android": "children",
        "apk-reverse": "whole",
        "ctf": "whole",
        "ctf-website": "children",
        "drivers": "whole",
        "misc": "children",
    },
    "patches": {"android": "whole"},
    "projects": {
        "android": "children",
        "apk-reverse": "whole",
        "general": "children",
        "redacted-case-5": "whole",
        "misc": "children",
        "windows": "children",
        "redacted-case-3": "whole",
    },
    "samples": {
        "android": "children",
        "redacted-case-4": "whole",
        "ctf": "whole",
        "redacted-case": "whole",
        "redacted-case-3": "whole",
    },
}
# Repo-root junctions to whole data-root top dirs (link name == top dir name). `work` is a
# single root junction covering all of E:\lab-data\work; its children are never linked.
DATA_ROOT_LINKS = ("work",)


def _normalize_path(p: str | Path) -> str:
    s = str(p).replace("\\\\?\\", "").replace("/", "\\").rstrip("\\")
    return s.lower()


def load_skeleton(path: Path = TOOLS_MANIFEST_PATH) -> list[dict[str, str]]:
    """Load junction entries from a manifest file, dropping any data-root entries.

    Data-root entries are synthesized from the live data root (synthesize_data_entries),
    never read from disk, so passing a legacy full manifest here is safe: its data
    entries are ignored and re-derived.
    """
    if not path.is_file():
        raise FileNotFoundError(f"Junctions manifest not found: {path}")
    entries = json.loads(path.read_text(encoding="utf-8"))
    return [entry for entry in entries if entry.get("base") != "data"]


def synthesize_data_entries(data_root: Path) -> list[dict[str, str]]:
    """Derive data-root junction entries from the live data-root tree.

    Follows DATA_TOP_CONVENTIONS (see there for the mode semantics). Files never produce
    entries; missing top dirs are skipped; entries are sorted within each top, tops come
    in DATA_TOP_CONVENTIONS order, and DATA_ROOT_LINKS entries come last.
    """

    def entry(rel: str) -> dict[str, str]:
        return {"link": rel, "base": "data", "target_rel": rel}

    def subdirs(path: Path) -> list[Path]:
        return sorted(child for child in path.iterdir() if child.is_dir())

    entries: list[dict[str, str]] = []
    for top, spec in DATA_TOP_CONVENTIONS.items():
        top_dir = data_root / top
        if not top_dir.is_dir():
            continue
        if spec == "children":
            entries.extend(entry(f"{top}/{child.name}") for child in subdirs(top_dir))
            continue
        for category in subdirs(top_dir):
            rel = f"{top}/{category.name}"
            if spec.get(category.name, "whole") == "children":
                entries.extend(entry(f"{rel}/{child.name}") for child in subdirs(category))
            else:
                entries.append(entry(rel))
    entries.extend(entry(name) for name in DATA_ROOT_LINKS if (data_root / name).is_dir())
    return entries


def build_effective_manifest(
    skeleton: list[dict[str, str]],
    data_root: Path,
) -> list[dict[str, str]]:
    """Merge the tools skeleton with the synthesized data-root entries.

    Convention-top data entries come first, then the skeleton, then repo-root data
    links — matching the historical full-manifest layout so regenerating the local
    snapshot over an existing one produces no spurious diff.
    """
    synthesized = synthesize_data_entries(data_root)
    root_links = set(DATA_ROOT_LINKS)
    top_entries = [item for item in synthesized if item["link"] not in root_links]
    root_entries = [item for item in synthesized if item["link"] in root_links]
    return top_entries + skeleton + root_entries


def write_local_manifest(manifest: list[dict[str, str]], path: Path = LOCAL_MANIFEST_PATH) -> Path:
    """Regenerate the local full-manifest snapshot (git-ignored).

    The snapshot indexes private data-root names; it exists for diffing and for tooling
    that wants the complete junction list without rescanning the data root.
    """
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def check_junctions(
    manifest: list[dict[str, str]],
    tools_root: Path,
    data_root: Path,
) -> dict[str, Any]:
    valid: list[str] = []
    missing_link: list[str] = []
    missing_target: list[str] = []
    wrong_target: list[dict[str, str]] = []

    for item in manifest:
        rel_link = item["link"]
        base = item["base"]
        rel_target = item["target_rel"]

        link_path = ROOT / rel_link
        if base == "tools":
            target_path = tools_root / rel_target
        elif base == "data":
            target_path = data_root / rel_target
        else:
            target_path = ROOT / rel_target

        is_junc = _is_junction(link_path)
        if not link_path.exists() and not link_path.is_symlink():
            if is_junc:
                missing_target.append(rel_link)
                continue
            missing_link.append(rel_link)
            continue

        if not is_junc and not link_path.is_symlink():
            # Exists as a normal directory, not a junction
            wrong_target.append({
                "link": rel_link,
                "expected": str(target_path),
                "actual": "regular_directory",
            })
            continue

        try:
            actual_target = os.readlink(str(link_path))
        except OSError as exc:
            missing_target.append(f"{rel_link} (readlink failed: {exc})")
            continue

        if _normalize_path(actual_target) != _normalize_path(target_path):
            wrong_target.append({
                "link": rel_link,
                "expected": str(target_path),
                "actual": actual_target,
            })
            continue

        if not target_path.exists():
            missing_target.append(f"{rel_link} -> {target_path} (target directory missing)")
            continue

        valid.append(rel_link)

    return {
        "total": len(manifest),
        "valid_count": len(valid),
        "missing_link_count": len(missing_link),
        "missing_target_count": len(missing_target),
        "wrong_target_count": len(wrong_target),
        "valid": valid,
        "missing_link": missing_link,
        "missing_target": missing_target,
        "wrong_target": wrong_target,
    }


def create_junctions(
    manifest: list[dict[str, str]],
    tools_root: Path,
    data_root: Path,
    ensure_target_dirs: bool = True,
) -> dict[str, Any]:
    created: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []

    for item in manifest:
        rel_link = item["link"]
        base = item["base"]
        rel_target = item["target_rel"]

        link_path = ROOT / rel_link
        if base == "tools":
            target_path = tools_root / rel_target
        elif base == "data":
            target_path = data_root / rel_target
        else:
            target_path = ROOT / rel_target

        if link_path.exists() or link_path.is_symlink():
            skipped.append(f"{rel_link} (already exists)")
            continue

        if ensure_target_dirs and not target_path.exists():
            target_path.mkdir(parents=True, exist_ok=True)

        link_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(target_path), str(link_path))
            else:
                os.symlink(str(target_path), str(link_path), target_is_directory=True)
            created.append(f"{rel_link} -> {target_path}")
        except Exception as exc:
            failed.append({
                "link": rel_link,
                "target": str(target_path),
                "error": str(exc),
            })

    return {
        "created_count": len(created),
        "skipped_count": len(skipped),
        "failed_count": len(failed),
        "created": created,
        "skipped": skipped,
        "failed": failed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-root", type=Path, default=DEFAULT_TOOLS_ROOT, help="Base path for external tools")
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT, help="Base path for external lab data")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=TOOLS_MANIFEST_PATH,
        help="Path to the tools skeleton (junctions_manifest.tools.json); legacy full manifests also work, their data entries are re-synthesized",
    )
    parser.add_argument("--check", action="store_true", help="Verify all junction mappings without modifying filesystem")
    parser.add_argument("--create", action="store_true", help="Recreate missing junctions and refresh the local manifest snapshot")
    parser.add_argument("--write-manifest", action="store_true", help="Regenerate the local junctions_manifest.json from the merged view")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = parser.parse_args()

    manifest = build_effective_manifest(load_skeleton(args.manifest), args.data_root)

    if args.create:
        res = create_junctions(manifest, args.tools_root, args.data_root)
        written = write_local_manifest(manifest)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Junctions create finished: created={res['created_count']}, skipped={res['skipped_count']}, failed={res['failed_count']}")
            if res["failed"]:
                for f in res["failed"]:
                    print(f"  [FAIL] {f['link']} -> {f['target']}: {f['error']}")
            print(f"Local manifest written: {written} ({len(manifest)} entries)")
        return 1 if res["failed_count"] > 0 else 0

    if args.write_manifest and not args.check:
        written = write_local_manifest(manifest)
        if args.json:
            print(json.dumps({"manifest": str(written), "entries": len(manifest)}, ensure_ascii=False))
        else:
            print(f"Local manifest written: {written} ({len(manifest)} entries)")
        return 0

    # Default to check
    res = check_junctions(manifest, args.tools_root, args.data_root)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        status = "OK" if (res["missing_link_count"] == 0 and res["missing_target_count"] == 0 and res["wrong_target_count"] == 0) else "ISSUES"
        print(f"Junctions check [{status}]: total={res['total']}, valid={res['valid_count']}, missing_link={res['missing_link_count']}, missing_target={res['missing_target_count']}, wrong_target={res['wrong_target_count']}")
        if res["missing_link"]:
            for item in res["missing_link"][:10]:
                print(f"  [MISSING LINK] {item}")
        if res["missing_target"]:
            for item in res["missing_target"][:10]:
                print(f"  [MISSING TARGET] {item}")
        if res["wrong_target"]:
            for item in res["wrong_target"][:10]:
                print(f"  [WRONG TARGET] {item['link']}: expected {item['expected']}, got {item['actual']}")

    if args.write_manifest:
        written = write_local_manifest(manifest)
        print(f"Local manifest written: {written} ({len(manifest)} entries)")

    return 0 if (res["missing_link_count"] == 0 and res["missing_target_count"] == 0 and res["wrong_target_count"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
