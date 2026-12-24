#!/usr/bin/env python3
"""
Fingerprint -> CVE -> graph -> multi-CVE chain pipeline.

Input examples:

1) JSON fingerprints
{
  "case": "2026-06-target",
  "fingerprints": [
    {"product": "geoserver", "version": "2.25.1"},
    {"product": "geotools", "version": "31.1"}
  ]
}

2) Plain text
geoserver 2.25.1
geotools 31.1

Outputs:
  reports/ctf-website/cve/<CVE>.json
  reports/ctf-website/cve-graph/...
  reports/ctf-website/cve-chain/...
  reports/ctf-website/fingerprint-cve/<timestamp>.md/json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, UTC
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler,
    validate_http_url,
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class Fingerprint:
    product: str
    version: str = ""
    vendor: str = ""
    evidence: str = ""
    source: str = ""

    @property
    def query(self) -> str:
        parts = [self.vendor, self.product, self.version]
        return " ".join(p for p in parts if p).strip()


MAX_JSON_BYTES = 32 * 1024 * 1024
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
NVD_UNAUTH_DELAY_SEC = 6.1
NVD_AUTH_DELAY_SEC = 0.7
_LAST_NVD_REQUEST_AT: float | None = None


def nvd_rate_limit_delay() -> float:
    return NVD_AUTH_DELAY_SEC if os.environ.get("NVD_API_KEY", "").strip() else NVD_UNAUTH_DELAY_SEC


def reset_nvd_rate_limiter() -> None:
    """Reset the shared cross-stage NVD request timestamp."""
    global _LAST_NVD_REQUEST_AT
    _LAST_NVD_REQUEST_AT = None


def _wait_for_nvd_slot() -> float:
    """Sleep if needed so consecutive NVD requests stay spaced across search and enrichment."""
    if _LAST_NVD_REQUEST_AT is None:
        return 0.0
    remaining = nvd_rate_limit_delay() - (time.monotonic() - _LAST_NVD_REQUEST_AT)
    if remaining > 0:
        time.sleep(remaining)
        return remaining
    return 0.0


def _mark_nvd_request() -> None:
    global _LAST_NVD_REQUEST_AT
    _LAST_NVD_REQUEST_AT = time.monotonic()


def fetch_json(
    url: str,
    timeout: float = 30.0,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    url_err = validate_http_url(url)
    if url_err:
        raise ValueError(url_err)
    headers = {"User-Agent": "ReverseLab-Fingerprint-CVE/1.0"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(SafeRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise ValueError(f"response from {url} exceeded {MAX_JSON_BYTES} bytes")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(parsed, dict):
            raise ValueError(f"expected JSON object from {url}, got {type(parsed).__name__}")
        return parsed


def load_fingerprints(path: Path) -> list[Fingerprint]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        rows = data.get("fingerprints") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            return []
        fps: list[Fingerprint] = []
        for row in rows:
            if isinstance(row, str):
                if row.strip():
                    fps.append(parse_line(row))
            elif isinstance(row, dict):
                product = str(row.get("product") or row.get("name") or "").strip()
                if not product:
                    continue
                fps.append(Fingerprint(
                    product=product,
                    version=str(row.get("version") or "").strip(),
                    vendor=str(row.get("vendor") or "").strip(),
                    evidence=str(row.get("evidence") or "").strip(),
                    source=str(row.get("source") or "").strip(),
                ))
        return fps
    return [parse_line(line) for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def parse_line(line: str) -> Fingerprint:
    line = line.strip()
    # product version [vendor=...] is enough for CTF use.
    parts = re.split(r"\s+", line)
    product = parts[0]
    version = parts[1] if len(parts) > 1 else ""
    return Fingerprint(product=product, version=version, evidence=line, source="text")


def nvd_keyword_search(fp: Fingerprint, limit: int = 20) -> list[dict[str, Any]]:
    query = fp.query
    params = {
        "keywordSearch": query,
        "resultsPerPage": str(limit),
    }
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    extra_headers = {"apiKey": api_key} if api_key else None
    data = fetch_json(url, extra_headers=extra_headers)
    raw_vulns = data.get("vulnerabilities")
    return raw_vulns if isinstance(raw_vulns, list) else []


def best_description(cve_obj: dict[str, Any]) -> str:
    raw_descs = cve_obj.get("descriptions")
    for d in raw_descs if isinstance(raw_descs, list) else []:
        if isinstance(d, dict) and d.get("lang") == "en":
            return str(d.get("value") or "")
    return ""


def version_relevance(fp: Fingerprint, cve_obj: dict[str, Any]) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    text = json.dumps(cve_obj, ensure_ascii=False).lower()
    product = fp.product.lower()
    version = fp.version.lower()
    vendor = fp.vendor.lower()
    if product and product in text:
        score += 25
        reasons.append(f"product:{fp.product}")
    if vendor and vendor in text:
        score += 10
        reasons.append(f"vendor:{fp.vendor}")
    if version and version in text:
        score += 30
        reasons.append(f"version:{fp.version}")
    desc = best_description(cve_obj).lower()
    for word, add in [("remote code execution", 20), ("rce", 15), ("authentication bypass", 14), ("ssrf", 12), ("sql injection", 10), ("path traversal", 10)]:
        if word in desc:
            score += add
            reasons.append(word)
    return score, reasons


def collect_candidate_cves(fps: list[Fingerprint], per_fp_limit: int, min_score: int) -> dict[str, dict[str, Any]]:
    candidates: dict[str, dict[str, Any]] = {}
    for fp in fps:
        print(f"[NVD] keywordSearch={fp.query!r}")
        _wait_for_nvd_slot()
        try:
            vulns = nvd_keyword_search(fp, limit=per_fp_limit)
        except Exception as exc:
            print(f"[WARN] NVD search failed for {fp.query}: {exc}", file=sys.stderr)
            continue
        finally:
            _mark_nvd_request()
        for item in vulns:
            if not isinstance(item, dict):
                continue
            raw_cve = item.get("cve")
            cve_obj = raw_cve if isinstance(raw_cve, dict) else {}
            cve_id = str(cve_obj.get("id") or "").strip().upper()
            if not cve_id or not CVE_ID_RE.fullmatch(cve_id):
                continue
            score, reasons = version_relevance(fp, cve_obj)
            if score < min_score:
                continue
            entry = candidates.setdefault(cve_id, {"cve": cve_id, "score": 0, "fingerprints": [], "reasons": []})
            entry["score"] = max(entry["score"], score)
            entry["fingerprints"].append(fp.__dict__)
            entry["reasons"].extend(reasons)
    for entry in candidates.values():
        entry["reasons"] = sorted(set(entry["reasons"]))
    return dict(sorted(candidates.items(), key=lambda kv: kv[1]["score"], reverse=True))


def run(cmd: list[str], cwd: Path = ROOT) -> None:
    print("[RUN]", " ".join(cmd))
    subprocess.run(cmd, cwd=str(cwd), check=True)


def enrich_cves(candidates: dict[str, dict[str, Any]], out_dir: Path, max_cves: int, no_network: bool = False) -> list[str]:
    max_cves = max(0, max_cves)
    cves = list(candidates.keys())[:max_cves]
    for cve in cves:
        target = out_dir / f"{cve}.json"
        if target.exists():
            print(f"[PRESENT] {target}")
            continue
        if not no_network:
            _wait_for_nvd_slot()
        cmd = [sys.executable, "scripts/ctf-website/cve_lookup.py", cve, "--out", str(out_dir)]
        if no_network:
            cmd.append("--no-network")
        try:
            run(cmd)
        finally:
            if not no_network:
                _mark_nvd_request()
    return cves


def _md_cell(value: Any) -> str:
    return " ".join(str(value if value is not None else "").replace("\r", "\n").split()).replace("|", "\\|")


def render_pipeline_md(fps: list[Fingerprint], candidates: dict[str, dict[str, Any]], outputs: dict[str, str]) -> str:
    lines: list[str] = []
    lines.append("# Fingerprint to Multi-CVE Chain Pipeline")
    lines.append("")
    lines.append(f"- Generated: `{datetime.now(UTC).isoformat()}`")
    lines.append("")
    lines.append("## Fingerprints")
    lines.append("")
    lines.append("| Product | Version | Vendor | Evidence |")
    lines.append("|---|---|---|---|")
    for fp in fps:
        lines.append(
            f"| {_md_cell(fp.product)} | {_md_cell(fp.version)} | {_md_cell(fp.vendor)} | {_md_cell(fp.evidence)} |"
        )
    lines.append("")
    lines.append("## Candidate CVEs")
    lines.append("")
    lines.append("| CVE | Score | Reasons |")
    lines.append("|---|---:|---|")
    for cve, entry in candidates.items():
        lines.append(f"| {_md_cell(cve)} | {entry['score']} | {_md_cell(', '.join(entry['reasons']))} |")
    lines.append("")
    lines.append("## Outputs")
    lines.append("")
    for k, v in outputs.items():
        lines.append(f"- {k}: `{v}`")
    lines.append("")
    lines.append("## Next")
    lines.append("")
    lines.append("- Review CVE affected ranges against target fingerprint evidence.")
    lines.append("- Open the generated CVE graph and chain plan.")
    lines.append("- Validate primitives in chain order, not by CVSS order.")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run fingerprint -> CVE -> graph -> multi-CVE chain pipeline.")
    ap.add_argument("--fingerprints", required=True, help="JSON or text file containing product/version fingerprints.")
    ap.add_argument("--cve-out", default="reports/ctf-website/cve")
    ap.add_argument("--graph-out", default="reports/ctf-website/cve-graph")
    ap.add_argument("--chain-out", default="reports/ctf-website/cve-chain")
    ap.add_argument("--pipeline-out", default="reports/ctf-website/fingerprint-cve")
    ap.add_argument("--per-fingerprint-limit", type=int, default=20)
    ap.add_argument("--max-cves", type=int, default=12)
    ap.add_argument("--min-score", type=int, default=20)
    ap.add_argument("--no-network", action="store_true")
    args = ap.parse_args()
    if args.per_fingerprint_limit <= 0:
        ap.error("--per-fingerprint-limit must be >= 1")
    if args.max_cves < 0:
        ap.error("--max-cves must be >= 0")

    fps = load_fingerprints(Path(args.fingerprints))
    if not fps:
        raise SystemExit("no fingerprints found")

    cve_out = Path(args.cve_out)
    if args.no_network:
        print("[OFFLINE] --no-network enabled; loading cached CVEs from", cve_out)
        candidates: dict[str, dict[str, Any]] = {}
        if cve_out.is_dir():
            for path in sorted(cve_out.glob("CVE-*.json")):
                cid = path.stem.upper()
                if CVE_ID_RE.fullmatch(cid):
                    candidates[cid] = {"cve": cid, "score": args.min_score, "fingerprints": [], "reasons": ["cached"]}
    else:
        candidates = collect_candidate_cves(fps, args.per_fingerprint_limit, args.min_score)
    if not candidates:
        raise SystemExit("no candidate CVEs found; lower --min-score or improve fingerprints")

    cves = enrich_cves(candidates, cve_out, max_cves=args.max_cves, no_network=args.no_network)

    graph_out = Path(args.graph_out)
    chain_out = Path(args.chain_out)
    run([sys.executable, "scripts/ctf-website/cve_graph.py", "--from-dir", str(cve_out), "--out", str(graph_out)])
    run([sys.executable, "scripts/ctf-website/cve_chain_planner.py", "--from-dir", str(cve_out), "--out", str(chain_out)])

    pipeline_out = Path(args.pipeline_out)
    pipeline_out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = pipeline_out / f"fingerprint_cve_{stamp}.json"
    md_path = pipeline_out / f"fingerprint_cve_{stamp}.md"
    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "fingerprints": [fp.__dict__ for fp in fps],
        "candidate_cves": list(candidates.values()),
        "enriched_cves": cves,
        "outputs": {"cve_out": str(cve_out), "graph_out": str(graph_out), "chain_out": str(chain_out)},
    }
    for target, content in (
        (json_path, json.dumps(payload, ensure_ascii=False, indent=2)),
        (md_path, render_pipeline_md(fps, candidates, {"json": str(json_path), "cve_out": str(cve_out), "graph_out": str(graph_out), "chain_out": str(chain_out)})),
    ):
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    print(f"[OK] pipeline JSON: {json_path}")
    print(f"[OK] pipeline MD:   {md_path}")
    print(f"[OK] enriched CVEs: {len(cves)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
