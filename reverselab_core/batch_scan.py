"""Zero-dependency, junction-safe multi-artifact batch scanner & campaign correlator.

Walks an incident/sample directory without ever penetrating symlinks or Windows NTFS
junctions (via `reverselab_core.winlinks`), runs built-in or plugin zero-dependency
adapters on every supported artifact, extracts unified `reverselab-ioc-v1` payloads,
and cross-correlates shared infrastructure (domains, IPs, URLs, registry keys,
LOLBins, P/Invoke APIs, imphashes, and duplicate hashes) across files.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import defaultdict
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path
from typing import Any

from ._binary import sha256_file
from .ioc import (
    _COMMON_DLLS,
    _is_local_network_indicator,
    extract_iocs_from_adapter_findings,
    merge_ioc_payloads,
)
from .plugins import AdapterPlugin, detect_adapter_for_file, discover_adapter_plugins
from .winlinks import is_link_or_junction, is_reparse_point

SCAN_SCHEMA = "reverselab.batch_scan.v1"

_DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
    }
)
_MAX_FILES_HARD = 500
_MAX_DEPTH_HARD = 12
_MAX_FILE_BYTES_HARD = 256 * 1024 * 1024
_MAX_PAIR_FANOUT = 40
_MAX_RELATED_PAIRS = 200
_MAX_INDICATORS_PER_PAIR = 25


def _md_escape_cell(text: Any) -> str:
    return str(text or "").replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ").strip()


def _md_code(text: Any) -> str:
    cleaned = str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    if "`" not in cleaned:
        return f"`{cleaned}`"
    return f"`` {cleaned.replace('``', '` `')} ``"


def _iter_safe_files(
    root: Path,
    *,
    recursive: bool,
    max_depth: int,
    max_files: int,
    max_file_bytes: int,
) -> tuple[list[tuple[Path, int]], dict[str, int], bool]:
    """Yield `(path, size)` regular files safely without crossing symlinks/NTFS junctions."""
    files: list[tuple[Path, int]] = []
    stats = {
        "skipped_links": 0,
        "skipped_empty": 0,
        "skipped_oversize": 0,
        "skipped_depth": 0,
        "dir_errors": 0,
    }
    truncated = False

    def _walk(directory: Path, depth: int) -> None:
        nonlocal truncated
        if truncated:
            return
        if depth > 0 and (is_link_or_junction(directory) or is_reparse_point(directory)):
            stats["skipped_links"] += 1
            return
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            stats["dir_errors"] += 1
            return

        for entry in entries:
            if truncated:
                return
            if is_link_or_junction(entry) or is_reparse_point(entry):
                stats["skipped_links"] += 1
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue

            if is_dir:
                name_cmp = entry.name.lower() if os.name == "nt" else entry.name
                if name_cmp in _DEFAULT_SKIP_DIRS:
                    continue
                if not recursive or depth >= max_depth:
                    stats["skipped_depth"] += 1
                    continue
                _walk(Path(entry.path), depth + 1)
                continue

            if not is_file:
                continue
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if size <= 0:
                stats["skipped_empty"] += 1
                continue
            if size > max_file_bytes:
                stats["skipped_oversize"] += 1
                continue
            if len(files) >= max_files:
                truncated = True
                return
            files.append((Path(entry.path), size))

    _walk(root, 0)
    return files, stats, truncated


def _artifact_risk_level(adapter_name: str, findings: dict[str, Any], ioc_payload: dict[str, Any]) -> str:
    explicit = str(findings.get("risk_level") or "").strip().lower()
    if explicit in {"low", "medium", "high"}:
        return explicit
    high_tags = {
        "amsi_etw_bypass",
        "memory_injection",
        "reverse_shell",
        "injection",
        "direct_syscall",
        "command_execution",
        "deserialization",
        "jndi_lookup",
    }
    tags = {str(t).lower() for t in (ioc_payload.get("behavior_tags") or [])}
    if tags & high_tags or findings.get("packed_indicators") or findings.get("tls_callbacks"):
        return "high"
    if (
        (ioc_payload.get("counts") or {}).get("total_iocs", 0) > 0
        or findings.get("suspicious_imports")
        or findings.get("dangerous_imports")
        or findings.get("security_findings")
    ):
        return "medium"
    return "low"


def _extract_correlation_keys(
    rel_path: str,
    adapter_name: str,
    findings: dict[str, Any],
    ioc_payload: dict[str, Any],
    *,
    artifact_sha256: str = "",
) -> list[tuple[str, str]]:
    """Return `(category, canonical_value)` tuples eligible for cross-artifact correlation."""
    keys: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(cat: str, val: str) -> None:
        cleaned = val.strip()
        if not cleaned:
            return
        k = (cat, cleaned.lower())
        if k not in seen:
            seen.add(k)
            keys.append((cat, cleaned))

    cats = ioc_payload.get("categories") or {}
    for cat in ("domains", "ipv4s", "urls", "registry_paths"):
        for item in cats.get(cat) or []:
            if isinstance(item, dict) and item.get("value"):
                val = str(item["value"]).strip()
                if cat in {"domains", "ipv4s"} and _is_local_network_indicator(val):
                    continue
                _add(cat, val)
    for lb in ioc_payload.get("lolbins") or []:
        _add("lolbins", str(lb).lower())
    for item in cats.get("file_artifacts") or []:
        if isinstance(item, dict) and item.get("value"):
            fa = str(item["value"]).strip().lower()
            if fa and fa not in _COMMON_DLLS and fa not in {
                "cmd.exe",
                "powershell.exe",
                "pwsh.exe",
                "svchost.exe",
                "explorer.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "mshta.exe",
                "wscript.exe",
                "cscript.exe",
                "certutil.exe",
                "conhost.exe",
                "taskhostw.exe",
            }:
                _add("file_artifacts", fa)
    if findings.get("imphash"):
        _add("imphash", str(findings["imphash"]).lower())
    sha_val = str(findings.get("sha256") or artifact_sha256 or "").strip().lower()
    if sha_val:
        _add("sha256", sha_val)
    if adapter_name == "pe":
        dn = findings.get("dotnet") if isinstance(findings.get("dotnet"), dict) else {}
        for pv in dn.get("pinvoke_imports") or []:
            if isinstance(pv, dict) and pv.get("dll") and pv.get("import_name"):
                _add("pinvokes", f"{pv['dll']}!{pv['import_name']}")
    return keys


def scan_directory(
    directory: str | Path,
    *,
    recursive: bool = True,
    max_files: int = 100,
    max_depth: int = 5,
    max_file_bytes: int = 64 * 1024 * 1024,
    include_entry_points: bool = True,
    campaign_name: str = "",
    allow_root_reparse: bool = False,
) -> dict[str, Any]:
    """Scan a directory with zero-dep native adapters and correlate shared IOCs across files."""
    if isinstance(max_files, bool) or isinstance(max_depth, bool) or isinstance(max_file_bytes, bool):
        raise ValueError("max_files, max_depth, and max_file_bytes must be integers")
    if not isinstance(recursive, bool) or not isinstance(allow_root_reparse, bool):
        raise ValueError("recursive and allow_root_reparse must be booleans")
    raw_dir = Path(directory).expanduser()
    if not allow_root_reparse and (is_link_or_junction(raw_dir) or is_reparse_point(raw_dir)):
        raise ValueError(f"refusing to scan symlink/NTFS junction root directory: {raw_dir}")
    root = raw_dir.resolve()
    if not root.exists():
        raise FileNotFoundError(f"scan directory does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"scan target is not a directory: {root}")

    bounded_files = max(1, min(_MAX_FILES_HARD, int(max_files)))
    bounded_depth = max(0, min(_MAX_DEPTH_HARD, int(max_depth)))
    bounded_bytes = max(1, min(_MAX_FILE_BYTES_HARD, int(max_file_bytes)))

    discovery = discover_adapter_plugins(
        include_builtins=True,
        entry_points_fn=None if include_entry_points else (lambda group="": []),
    )
    plugins: dict[str, AdapterPlugin] = discovery["plugins"]

    candidate_files, walk_stats, truncated = _iter_safe_files(
        root,
        recursive=recursive,
        max_depth=bounded_depth,
        max_files=bounded_files,
        max_file_bytes=bounded_bytes,
    )
    skipped_links = walk_stats["skipped_links"]
    skipped_oversize = walk_stats["skipped_oversize"]
    skipped_empty = walk_stats["skipped_empty"]
    skipped_depth = walk_stats["skipped_depth"]
    dir_errors = walk_stats["dir_errors"]

    artifacts: list[dict[str, Any]] = []
    ioc_payloads: list[dict[str, Any]] = []
    skipped_unsupported = 0
    errors: list[dict[str, str]] = []
    indicator_index: dict[tuple[str, str], dict[str, Any]] = {}

    for fpath, fsize in candidate_files:
        rel = fpath.relative_to(root).as_posix()
        # Re-check TOCTOU reparse swap before opening
        if is_link_or_junction(fpath) or is_reparse_point(fpath):
            skipped_links += 1
            continue
        try:
            adapter = detect_adapter_for_file(fpath, plugins)
        except Exception as exc:
            errors.append({"file": rel, "adapter": "detect", "error": str(exc)})
            continue
        if adapter is None:
            skipped_unsupported += 1
            continue
        try:
            findings = adapter.inspect_fn(fpath)
            sha256_val = str(findings.get("sha256") or "")
            if not sha256_val:
                sha256_val = sha256_file(fpath)
        except Exception as exc:
            errors.append({"file": rel, "adapter": adapter.name, "error": str(exc)})
            continue

        ioc_pl = extract_iocs_from_adapter_findings(adapter.name, findings, sample_name=rel)
        ioc_payloads.append(ioc_pl)
        risk = _artifact_risk_level(adapter.name, findings, ioc_pl)
        unknowns = [u for u in (findings.get("unknowns") or []) if isinstance(u, dict)]

        artifacts.append(
            {
                "file": rel,
                "path": str(fpath),
                "size": fsize,
                "sha256": sha256_val,
                "adapter": adapter.name,
                "format": str(findings.get("format") or findings.get("language") or adapter.name),
                "risk_level": risk,
                "ioc_count": int((ioc_pl.get("counts") or {}).get("total_iocs") or 0),
                "behavior_tags": ioc_pl.get("behavior_tags") or [],
                "unknown_scopes": [str(u.get("scope") or "") for u in unknowns if u.get("scope")],
                "ioc_evidence_id": str(ioc_pl.get("evidence_id") or ""),
            }
        )

        for cat, val in _extract_correlation_keys(rel, adapter.name, findings, ioc_pl, artifact_sha256=sha256_val):
            idx_key = (cat, val.lower())
            entry = indicator_index.setdefault(
                idx_key,
                {"category": cat, "value": val, "files": set()},
            )
            entry["files"].add(rel)

    shared_indicators: list[dict[str, Any]] = []
    pair_links: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    pair_fanout_capped = False

    for entry in indicator_index.values():
        file_list = sorted(entry["files"])
        if len(file_list) < 2:
            continue
        shared_indicators.append(
            {
                "category": entry["category"],
                "value": entry["value"],
                "file_count": len(file_list),
                "files": file_list,
            }
        )
        # Bound pairwise expansion to avoid O(K * N^2) memory blowup on hyper-common indicators
        if len(file_list) > _MAX_PAIR_FANOUT:
            pair_fanout_capped = True
            continue
        pair_item = (str(entry["category"]), str(entry["value"]))
        for fa, fb in combinations(file_list, 2):
            bucket = pair_links[(fa, fb)]
            if len(bucket) < _MAX_INDICATORS_PER_PAIR:
                bucket.append(pair_item)

    shared_indicators.sort(key=lambda item: (-int(item["file_count"]), str(item["category"]), str(item["value"]).lower()))
    all_pairs_sorted = sorted(pair_links.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    related_pairs_total = len(all_pairs_sorted)
    related_pairs = [
        {
            "file_a": fa,
            "file_b": fb,
            "shared_count": len(items),
            "shared_indicators": [
                {"category": c, "value": v} for c, v in sorted(items, key=lambda it: (it[0], it[1].lower()))
            ],
        }
        for (fa, fb), items in all_pairs_sorted[:_MAX_RELATED_PAIRS]
    ]

    resolved_campaign = campaign_name.strip() or root.name or "campaign"
    merged_ioc = merge_ioc_payloads(ioc_payloads, campaign_name=resolved_campaign)

    by_adapter: dict[str, int] = defaultdict(int)
    by_risk: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for art in artifacts:
        by_adapter[str(art["adapter"])] += 1
        r = str(art["risk_level"])
        by_risk[r] = by_risk.get(r, 0) + 1

    unknowns_out: list[dict[str, str]] = []
    if truncated:
        unknowns_out.append(
            {
                "scope": "scan_file_limit",
                "detail": f"Directory exceeded max_files={bounded_files}; additional files were not scanned.",
            }
        )
    if skipped_links > 0:
        unknowns_out.append(
            {
                "scope": "skipped_reparse_points",
                "detail": f"Skipped {skipped_links} symlink(s)/NTFS junction(s) to preserve boundary isolation.",
            }
        )
    if skipped_oversize > 0:
        unknowns_out.append(
            {
                "scope": "skipped_oversize_files",
                "detail": f"Skipped {skipped_oversize} file(s) exceeding max_file_bytes={bounded_bytes}; inspect large dumps/images individually.",
            }
        )
    if skipped_depth > 0:
        unknowns_out.append(
            {
                "scope": "scan_depth_limit",
                "detail": f"Skipped {skipped_depth} subdirectory(ies) beyond max_depth={bounded_depth}.",
            }
        )
    if dir_errors > 0:
        unknowns_out.append(
            {
                "scope": "scan_directory_errors",
                "detail": f"Failed to enumerate {dir_errors} directory(ies) due to OS/permission errors.",
            }
        )
    if pair_fanout_capped or related_pairs_total > _MAX_RELATED_PAIRS:
        unknowns_out.append(
            {
                "scope": "correlation_pairs_truncated",
                "detail": f"Pairwise correlation graph capped at {_MAX_RELATED_PAIRS} pairs (fanout cap={_MAX_PAIR_FANOUT}); see shared_indicators[] for full coverage.",
            }
        )
    if errors:
        unknowns_out.append(
            {
                "scope": "adapter_parse_errors",
                "detail": f"{len(errors)} file(s) failed adapter parsing; review errors[] for malformed or unsupported artifacts.",
            }
        )

    fp_blob = json.dumps(
        {
            "campaign": resolved_campaign,
            "artifacts": [(a["file"], a["sha256"], a["adapter"]) for a in artifacts],
            "shared": [(s["category"], s["value"], s["files"]) for s in shared_indicators[:50]],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8", errors="replace")
    evidence_id = f"ev_scan_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": SCAN_SCHEMA,
        "evidence_id": evidence_id,
        "campaign": resolved_campaign,
        "directory": str(root),
        "generated_at": datetime.now(UTC).isoformat(),
        "counts": {
            "files_seen": len(candidate_files),
            "artifacts_analyzed": len(artifacts),
            "skipped_unsupported": skipped_unsupported,
            "skipped_links": skipped_links,
            "skipped_empty": skipped_empty,
            "skipped_oversize": skipped_oversize,
            "skipped_depth": skipped_depth,
            "dir_errors": dir_errors,
            "errors": len(errors),
            "shared_indicators": len(shared_indicators),
            "related_file_pairs": len(related_pairs),
            "related_file_pairs_total": related_pairs_total,
            "total_merged_iocs": int((merged_ioc.get("counts") or {}).get("total_iocs") or 0),
            "by_risk": by_risk,
            "by_adapter": dict(sorted(by_adapter.items())),
        },
        "artifacts": artifacts,
        "shared_indicators": shared_indicators,
        "related_file_pairs": related_pairs,
        "merged_ioc": merged_ioc,
        "errors": errors,
        "unknowns": unknowns_out,
    }


def render_campaign_markdown(scan_result: dict[str, Any]) -> str:
    """Render a deterministic Markdown triage matrix and cross-artifact IOC correlation report."""
    counts = scan_result.get("counts") or {}
    lines = [
        f"# Campaign Triage & IOC Correlation Report: {_md_code(scan_result.get('campaign', 'campaign'))}",
        "",
        f"- **Evidence ID**: {_md_code(scan_result.get('evidence_id', ''))}",
        f"- **Directory**: {_md_code(scan_result.get('directory', ''))}",
        f"- **Analyzed Artifacts**: {counts.get('artifacts_analyzed', 0)} / {counts.get('files_seen', 0)} seen "
        f"(unsupported={counts.get('skipped_unsupported', 0)}, links_skipped={counts.get('skipped_links', 0)}, "
        f"oversize_skipped={counts.get('skipped_oversize', 0)}, errors={counts.get('errors', 0)})",
        f"- **Risk Breakdown**: high={counts.get('by_risk', {}).get('high', 0)}, "
        f"medium={counts.get('by_risk', {}).get('medium', 0)}, low={counts.get('by_risk', {}).get('low', 0)}",
        f"- **Merged Unique IOCs**: {counts.get('total_merged_iocs', 0)} | "
        f"**Shared Cross-File Indicators**: {counts.get('shared_indicators', 0)}",
        "",
        "## 1. Artifact Triage Matrix",
        "",
        "| File | Adapter | Format | Risk | IOCs | Behaviors | SHA-256 (prefix) |",
        "|---|---|---|---:|---:|---|---|",
    ]
    for art in scan_result.get("artifacts") or []:
        behs = _md_escape_cell(", ".join(str(b) for b in (art.get("behavior_tags") or [])[:4])) or "-"
        sha_short = str(art.get("sha256") or "")[:16] or "-"
        lines.append(
            f"| {_md_code(art['file'])} | {_md_code(art['adapter'])} | {_md_code(art['format'])} | "
            f"**{_md_escape_cell(art['risk_level'])}** | {art['ioc_count']} | {behs} | {_md_code(sha_short)} |"
        )

    shared = scan_result.get("shared_indicators") or []
    lines.extend(["", "## 2. Cross-Artifact Shared Indicators", ""])
    if shared:
        lines.append("| Category | Indicator | Files Count | Matched Files |")
        lines.append("|---|---|---:|---|")
        for item in shared[:50]:
            flist = ", ".join(_md_code(f) for f in item["files"])
            lines.append(
                f"| {_md_code(item['category'])} | {_md_code(item['value'])} | {item['file_count']} | {flist} |"
            )
    else:
        lines.append("_No indicators were shared across multiple artifacts._")

    pairs = scan_result.get("related_file_pairs") or []
    if pairs:
        lines.extend(["", "## 3. Artifact Correlation Graph", ""])
        for pair in pairs[:30]:
            summary = ", ".join(
                f"{_md_escape_cell(it['category'])}:{_md_escape_cell(it['value'])}"
                for it in pair["shared_indicators"][:5]
            )
            lines.append(
                f"- {_md_code(pair['file_a'])} <-> {_md_code(pair['file_b'])} "
                f"({pair['shared_count']} shared: {summary})"
            )

    unknowns = scan_result.get("unknowns") or []
    if unknowns:
        lines.extend(["", "## 4. Static Coverage Gaps (Unknowns)", ""])
        for unk in unknowns:
            lines.append(
                f"- **{_md_escape_cell(unk.get('scope', 'general'))}**: {_md_escape_cell(unk.get('detail', ''))}"
            )

    return "\n".join(lines) + "\n"


__all__ = [
    "SCAN_SCHEMA",
    "render_campaign_markdown",
    "scan_directory",
]
