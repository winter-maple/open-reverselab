#!/usr/bin/env python3
"""Manage, verify, and recreate NTFS Junctions for externalized tools and lab data.

The lab externalizes large tool binaries (via `REVERSELAB_TOOLS_ROOT` or local config)
and large/frequently written case and analysis artifacts (via `REVERSELAB_DATA_ROOT` or
a sibling `../lab-data` directory). This keeps the repository lightweight while
maintaining transparent relative path access.

Only the tools skeleton is tracked (`scripts/misc/junctions_manifest.tools.json`): tool names
are public. Data-root entries index private case/export directory names, so they are never
tracked — they are synthesized at runtime from the live `--data-root` tree following the
conventions in DATA_TOP_CONVENTIONS / DATA_ROOT_LINKS plus any machine-local overrides in
`.reverselab-local/junction-conventions.json` (git-ignored). The merged view (skeleton +
synthesized data entries) drives --check/--create and can be snapshotted to the local,
git-ignored `scripts/misc/junctions_manifest.json` with --write-manifest.

Usage:
    python scripts/misc/setup_junctions.py --check
    python scripts/misc/setup_junctions.py --create --tools-root <tools-root> --data-root <data-root>
    python scripts/misc/setup_junctions.py --write-manifest
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from reverselab_core.toolchain import discover_data_root  # noqa: E402
from reverselab_core.winlinks import (  # noqa: E402
    has_reparse_ancestor as _has_reparse_ancestor,
    is_junction as _is_junction,
    safe_exists as _safe_exists,
)

TOOLS_MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.tools.json"
LOCAL_MANIFEST_PATH = ROOT / "scripts" / "misc" / "junctions_manifest.json"
LOCAL_CONVENTIONS_PATH = ROOT / ".reverselab-local" / "junction-conventions.json"

# Public junction conventions for the data root.
#   "children" — one junction per child directory: <top>/<child>, or <top>/<category>/<child>
#   "whole"    — a single junction for the directory itself: <top>/<category>
# A top mapped to "children" links its child dirs directly (cases/). Otherwise each category
# dir is looked up in its table; categories missing from the table default to "whole", so
# machine-local custom categories become reachable through one junction automatically without
# listing private category names in tracked source. Optional per-machine overrides live in
# `.reverselab-local/junction-conventions.json` (git-ignored).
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
        "misc": "children",
        "windows": "children",
    },
    "samples": {
        "android": "children",
        "ctf": "whole",
    },
}
# Repo-root junctions to whole data-root top dirs (link name == top dir name). `work` is a
# single root junction covering all of <data-root>/work; its children are never linked.
DATA_ROOT_LINKS = ("work",)


def load_local_conventions(path: Path = LOCAL_CONVENTIONS_PATH) -> dict[str, Any]:
    """Load optional machine-local junction overrides from `.reverselab-local/`."""
    try:
        if not path.is_file():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def effective_data_conventions(
    local_config: dict[str, Any] | None = None,
) -> dict[str, dict[str, str] | str]:
    """Merge public DATA_TOP_CONVENTIONS with optional local overrides."""
    merged: dict[str, dict[str, str] | str] = {
        top: dict(spec) if isinstance(spec, dict) else spec
        for top, spec in DATA_TOP_CONVENTIONS.items()
    }
    cfg = load_local_conventions() if local_config is None else local_config
    overrides = cfg.get("data_top_conventions")
    if isinstance(overrides, dict):
        for top, spec in overrides.items():
            if not isinstance(top, str):
                continue
            if isinstance(spec, str):
                merged[top] = spec
            elif isinstance(spec, dict):
                base = merged.get(top)
                updated = dict(base) if isinstance(base, dict) else {}
                for k, v in spec.items():
                    if isinstance(k, str) and isinstance(v, str):
                        updated[k] = v
                merged[top] = updated
    return merged


def _default_tools_root(local_config: dict[str, Any] | None = None) -> Path:
    env_val = os.environ.get("REVERSELAB_TOOLS_ROOT", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    cfg = load_local_conventions() if local_config is None else local_config
    local_val = str(cfg.get("tools_root") or "").strip()
    if local_val:
        return Path(local_val).expanduser()
    return ROOT.parent / "re-tools"


def _default_data_root(local_config: dict[str, Any] | None = None) -> Path:
    env_val = os.environ.get("REVERSELAB_DATA_ROOT", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    cfg = load_local_conventions() if local_config is None else local_config
    local_val = str(cfg.get("data_root") or "").strip()
    if local_val:
        return Path(local_val).expanduser()
    discovered = discover_data_root(ROOT)
    return discovered if discovered is not None else (ROOT.parent / "lab-data")


DEFAULT_TOOLS_ROOT = _default_tools_root()
DEFAULT_DATA_ROOT = _default_data_root()


def _normalize_path(p: str | Path) -> str:
    s = str(p)
    if s.startswith("\\\\?\\"):
        s = s[4:]
    if os.name == "nt":
        s = s.replace("/", "\\").rstrip("\\").lower()
    else:
        s = s.replace("\\", "/").rstrip("/") or "/"
    return s


def load_skeleton(path: Path = TOOLS_MANIFEST_PATH) -> list[dict[str, str]]:
    """Load junction entries from a manifest file, dropping any data-root entries.

    Data-root entries are synthesized from the live data root (synthesize_data_entries),
    never read from disk, so passing a legacy full manifest here is safe: its data
    entries are ignored and re-derived.
    """
    if not path.is_file():
        raise FileNotFoundError(f"Junctions manifest not found: {path}")
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError(f"Junctions manifest must be a JSON array: {path}")
    return [entry for entry in entries if isinstance(entry, dict) and entry.get("base") != "data"]


def synthesize_data_entries(
    data_root: Path,
    conventions: dict[str, dict[str, str] | str] | None = None,
) -> list[dict[str, str]]:
    """Derive data-root junction entries from the live data-root tree.

    Follows DATA_TOP_CONVENTIONS (merged with optional local overrides). Files never produce
    entries; missing top dirs are skipped; entries are sorted within each top, tops come
    in convention order, and DATA_ROOT_LINKS entries come last.
    """

    def entry(rel: str) -> dict[str, str]:
        return {"link": rel, "base": "data", "target_rel": rel}

    def subdirs(path: Path) -> list[Path]:
        return sorted(child for child in path.iterdir() if child.is_dir())

    active_conventions = effective_data_conventions() if conventions is None else conventions
    entries: list[dict[str, str]] = []
    for top, spec in active_conventions.items():
        top_dir = data_root / top
        if not top_dir.is_dir():
            continue
        if spec == "children":
            entries.extend(entry(f"{top}/{child.name}") for child in subdirs(top_dir))
            continue
        if spec == "whole":
            entries.append(entry(top))
            continue
        if not isinstance(spec, dict):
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


def write_local_manifest(manifest: list[dict[str, str]], path: Path | None = None) -> Path:
    """Regenerate the local full-manifest snapshot (git-ignored).

    The snapshot indexes private data-root names; it exists for diffing and for tooling
    that wants the complete junction list without rescanning the data root.
    """
    target = LOCAL_MANIFEST_PATH if path is None else path
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return target


def _resolve_contained_rel(base_dir: Path, raw_rel: str, label: str) -> Path:
    """Resolve a manifest relative path and ensure it stays strictly inside `base_dir`."""
    cleaned = str(raw_rel or "").strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError(f"invalid {label}: {raw_rel!r}")
    normalized = cleaned.replace("\\", "/")
    rel_path = Path(normalized)
    if rel_path.is_absolute() or rel_path.anchor or ".." in rel_path.parts:
        raise ValueError(f"{label} escapes base directory ({base_dir}): {raw_rel!r}")
    root_norm = Path(os.path.normpath(str(base_dir)))
    candidate = Path(os.path.normpath(str(root_norm / rel_path)))
    if not candidate.is_relative_to(root_norm) or candidate == root_norm:
        raise ValueError(f"{label} escapes base directory ({base_dir}): {raw_rel!r}")
    return candidate


def _resolve_manifest_entry(
    item: dict[str, str],
    tools_root: Path,
    data_root: Path,
) -> tuple[Path, Path]:
    if not isinstance(item, dict):
        raise ValueError(f"junction entry must be an object: {item!r}")
    rel_link = item.get("link")
    base = item.get("base")
    rel_target = item.get("target_rel")
    if not isinstance(rel_link, str) or not isinstance(base, str) or not isinstance(rel_target, str):
        raise ValueError(f"junction entry must define string link, base, and target_rel: {item!r}")
    link_path = _resolve_contained_rel(ROOT, rel_link, "junction link")
    if base == "tools":
        target_base = tools_root
    elif base == "data":
        target_base = data_root
    elif base == "relative":
        target_base = ROOT
    else:
        raise ValueError(f"unsupported junction base: {base!r}")
    target_path = _resolve_contained_rel(target_base, rel_target, "junction target_rel")
    return link_path, target_path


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
        rel_link = str(item.get("link", "")) if isinstance(item, dict) else ""
        try:
            link_path, target_path = _resolve_manifest_entry(item, tools_root, data_root)
        except ValueError as exc:
            wrong_target.append({
                "link": rel_link,
                "expected": "contained relative path",
                "actual": str(exc),
            })
            continue

        is_junc = _is_junction(link_path)
        if not _safe_exists(link_path) and not link_path.is_symlink():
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

        if not _safe_exists(target_path):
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
        rel_link = str(item.get("link", "")) if isinstance(item, dict) else ""
        try:
            link_path, target_path = _resolve_manifest_entry(item, tools_root, data_root)
        except ValueError as exc:
            failed.append({
                "link": rel_link,
                "target": str(item.get("target_rel", "")) if isinstance(item, dict) else "",
                "error": str(exc),
            })
            continue

        if _has_reparse_ancestor(link_path.parent, stop_at=ROOT):
            failed.append({
                "link": rel_link,
                "target": str(target_path),
                "error": f"refusing to create nested junction inside existing reparse point ancestor: {link_path.parent}",
            })
            continue

        if _safe_exists(link_path) or link_path.is_symlink() or _is_junction(link_path):
            skipped.append(f"{rel_link} (already exists)")
            continue

        if ensure_target_dirs and not _safe_exists(target_path):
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

    tools_root = args.tools_root.expanduser().resolve()
    data_root = args.data_root.expanduser().resolve()
    manifest = build_effective_manifest(load_skeleton(args.manifest), data_root)

    if args.create:
        res = create_junctions(manifest, tools_root, data_root)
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
    res = check_junctions(manifest, tools_root, data_root)
    if args.write_manifest:
        written = write_local_manifest(manifest)
        res["manifest_written"] = str(written)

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
            print(f"Local manifest written: {res['manifest_written']} ({len(manifest)} entries)")

    return 0 if (res["missing_link_count"] == 0 and res["missing_target_count"] == 0 and res["wrong_target_count"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
