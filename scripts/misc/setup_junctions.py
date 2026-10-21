#!/usr/bin/env python3
"""Manage, verify, and recreate NTFS Junctions for externalized tools and lab data.

The lab externalizes large tool binaries (to a tools root, default `E:\\dev-tools\\re-tools`)
and large/frequently written case and analysis artifacts (to a data root, default `E:\\lab-data`).
This keeps the repository lightweight while maintaining transparent relative path access.

This script reads `scripts/misc/junctions_manifest.json` and can check, verify, or recreate
all junctions on new checkouts or migrated environments.

Usage:
    python scripts/misc/setup_junctions.py --check
    python scripts/misc/setup_junctions.py --create --tools-root D:\\tools --data-root D:\\lab-data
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
MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.json"

DEFAULT_TOOLS_ROOT = Path(os.environ.get("REVERSELAB_TOOLS_ROOT", r"E:\dev-tools\re-tools"))
DEFAULT_DATA_ROOT = Path(os.environ.get("REVERSELAB_DATA_ROOT", r"E:\lab-data"))


def _normalize_path(p: str | Path) -> str:
    s = str(p).replace("\\\\?\\", "").replace("/", "\\").rstrip("\\")
    return s.lower()



def load_manifest(path: Path = MANIFEST_PATH) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Junctions manifest not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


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
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH, help="Path to junctions_manifest.json")
    parser.add_argument("--check", action="store_true", help="Verify all junction mappings without modifying filesystem")
    parser.add_argument("--create", action="store_true", help="Recreate missing junctions based on manifest")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = parser.parse_args()

    manifest = load_manifest(args.manifest)

    if args.create:
        res = create_junctions(manifest, args.tools_root, args.data_root)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Junctions create finished: created={res['created_count']}, skipped={res['skipped_count']}, failed={res['failed_count']}")
            if res["failed"]:
                for f in res["failed"]:
                    print(f"  [FAIL] {f['link']} -> {f['target']}: {f['error']}")
        return 1 if res["failed_count"] > 0 else 0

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

    return 0 if (res["missing_link_count"] == 0 and res["missing_target_count"] == 0 and res["wrong_target_count"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
