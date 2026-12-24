#!/usr/bin/env python3
"""
CTF-friendly CVE enrichment helper.

Queries:
- NVD CVE API 2.0
- FIRST EPSS API
- CISA KEV data mirror on GitHub

Usage:
  python scripts/ctf-website/cve_lookup.py CVE-2024-36401 --out reports/ctf-website/cve
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler,
    validate_http_url,
)


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_GITHUB_RAW = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

MAX_JSON_BYTES = 32 * 1024 * 1024
# NVD API 2.0 rate limits: 5 req / 30s unauthenticated, 50 req / 30s with API key.
NVD_UNAUTH_DELAY_SEC = 6.1
NVD_AUTH_DELAY_SEC = 0.7
DEFAULT_KEV_CACHE_TTL_SEC = 6 * 3600


def nvd_rate_limit_delay() -> float:
    return NVD_AUTH_DELAY_SEC if os.environ.get("NVD_API_KEY", "").strip() else NVD_UNAUTH_DELAY_SEC


def fetch_json(
    url: str,
    timeout: float = 20.0,
    extra_headers: dict[str, str] | None = None,
) -> dict:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    url_err = validate_http_url(url)
    if url_err:
        raise ValueError(url_err)
    headers = {"User-Agent": "ReverseLab-CTF-CVE/1.0"}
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


def nvd_lookup(cve_id: str) -> dict:
    url = f"{NVD_URL}?{urllib.parse.urlencode({'cveIds': cve_id})}"
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    extra_headers = {"apiKey": api_key} if api_key else None
    return fetch_json(url, extra_headers=extra_headers)


def epss_lookup(cve_id: str) -> dict:
    url = f"{EPSS_URL}?{urllib.parse.urlencode({'cve': cve_id})}"
    return fetch_json(url)


def load_kev_catalog(
    cache_path: Path | None = None,
    cache_ttl: float = DEFAULT_KEV_CACHE_TTL_SEC,
) -> dict:
    if cache_path is not None and cache_ttl > 0 and cache_path.is_file():
        try:
            age = time.time() - cache_path.stat().st_mtime
            # Allow modest negative clock skew (e.g. Windows NTFS timestamp
            # granularity vs time.time() tick) while rejecting far-future mtimes.
            if -60.0 <= age <= cache_ttl:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and isinstance(cached.get("vulnerabilities"), list):
                    return cached
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    data = fetch_json(KEV_GITHUB_RAW)
    if cache_path is not None and cache_ttl > 0 and isinstance(data, dict):
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_path.with_name(
                f".{cache_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
            )
            try:
                tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, cache_path)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
        except OSError:
            pass
    return data


def kev_lookup(
    cve_id: str,
    *,
    cache_path: Path | None = None,
    cache_ttl: float = DEFAULT_KEV_CACHE_TTL_SEC,
) -> dict:
    data = load_kev_catalog(cache_path=cache_path, cache_ttl=cache_ttl)
    raw_vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    vulns = raw_vulns if isinstance(raw_vulns, list) else []
    matches = [
        v
        for v in vulns
        if isinstance(v, dict) and str(v.get("cveID") or "").upper() == cve_id.upper()
    ]
    return {
        "catalogVersion": data.get("catalogVersion") if isinstance(data, dict) else None,
        "dateReleased": data.get("dateReleased") if isinstance(data, dict) else None,
        "count": len(matches),
        "matches": matches,
    }


def summarize(cve_id: str, nvd: dict, epss: dict, kev: dict) -> dict:
    nvd_dict = nvd if isinstance(nvd, dict) else {}
    epss_dict = epss if isinstance(epss, dict) else {}
    kev_dict = kev if isinstance(kev, dict) else {}
    vuln = None
    raw_vulns = nvd_dict.get("vulnerabilities")
    vulns = raw_vulns if isinstance(raw_vulns, list) else []
    if vulns and isinstance(vulns[0], dict):
        raw_cve = vulns[0].get("cve")
        vuln = raw_cve if isinstance(raw_cve, dict) else None

    descriptions = []
    metrics = {}
    weaknesses = []
    refs = []
    published = last_modified = status = None
    if vuln:
        published = vuln.get("published")
        last_modified = vuln.get("lastModified")
        status = vuln.get("vulnStatus")
        raw_descs = vuln.get("descriptions")
        descriptions = [
            d
            for d in (raw_descs if isinstance(raw_descs, list) else [])
            if isinstance(d, dict) and d.get("lang") == "en"
        ]
        metrics = vuln.get("metrics") if isinstance(vuln.get("metrics"), dict) else {}
        weaknesses = vuln.get("weaknesses") if isinstance(vuln.get("weaknesses"), list) else []
        raw_refs = vuln.get("references")
        if isinstance(raw_refs, dict):
            ref_data = raw_refs.get("referenceData")
            refs = ref_data if isinstance(ref_data, list) else []
        elif isinstance(raw_refs, list):
            refs = raw_refs
        else:
            refs = []

    raw_epss_rows = epss_dict.get("data")
    epss_rows = raw_epss_rows if isinstance(raw_epss_rows, list) else []
    epss_top = epss_rows[0] if epss_rows and isinstance(epss_rows[0], dict) else {}

    return {
        "cve": cve_id,
        "published": published,
        "lastModified": last_modified,
        "status": status,
        "description": descriptions[0].get("value") if descriptions else "",
        "cvss": metrics,
        "weaknesses": weaknesses,
        "references": refs[:20],
        "epss": epss_top,
        "kev": kev_dict,
        "triage": {
            "isKev": bool(kev_dict.get("count")),
            "epss": epss_top.get("epss"),
            "percentile": epss_top.get("percentile"),
            "referenceCount": len(refs),
        },
    }


def write_report(out_dir: Path, cve_id: str, summary: dict, raw: dict) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = cve_id.upper()
    json_path = out_dir / f"{slug}.json"
    md_path = out_dir / f"{slug}.md"
    json_tmp = json_path.with_name(f".{json_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        json_tmp.write_text(json.dumps({"summary": summary, "raw": raw}, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(json_tmp, json_path)
    except BaseException:
        json_tmp.unlink(missing_ok=True)
        raise

    lines = [
        f"# CVE Enrichment: {slug}",
        "",
        f"- Published: {summary.get('published')}",
        f"- Last Modified: {summary.get('lastModified')}",
        f"- NVD Status: {summary.get('status')}",
        f"- EPSS: {summary.get('triage', {}).get('epss')}",
        f"- EPSS Percentile: {summary.get('triage', {}).get('percentile')}",
        f"- In CISA KEV: {summary.get('triage', {}).get('isKev')}",
        "",
        "## Description",
        "",
        summary.get("description") or "",
        "",
        "## Exploit-Oriented Triage",
        "",
        "- Is there public PoC/reference code?",
        "- Is the product/version fingerprintable from challenge artifacts?",
        "- Is exploitation unauthenticated or auth-gated?",
        "- Is a file read/RCE/SSRF/deserialization primitive implied?",
        "- Can the CVE be adapted safely to the sandbox target?",
        "",
        "## References",
        "",
    ]
    for ref in summary.get("references", [])[:15]:
        if isinstance(ref, dict):
            lines.append(f"- {ref.get('url')}")
        else:
            lines.append(f"- {ref}")
    md_tmp = md_path.with_name(f".{md_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        md_tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(md_tmp, md_path)
    except BaseException:
        md_tmp.unlink(missing_ok=True)
        raise
    return {"json": str(json_path), "markdown": str(md_path)}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("cve")
    parser.add_argument("--out", default="reports/ctf-website/cve")
    parser.add_argument("--no-network", action="store_true", help="Create an empty scaffold without querying APIs")
    parser.add_argument("--kev-cache", default="", help="Optional path for local CISA KEV cache JSON")
    parser.add_argument(
        "--kev-ttl",
        type=float,
        default=DEFAULT_KEV_CACHE_TTL_SEC,
        help="CISA KEV cache TTL in seconds (0 disables caching)",
    )
    args = parser.parse_args(argv)

    cve_id = args.cve.upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise SystemExit(f"invalid CVE id: {args.cve}")

    out_dir = Path(args.out)
    if args.no_network:
        raw = {"nvd": {}, "epss": {}, "kev": {}}
        summary = summarize(cve_id, {}, {}, {})
    else:
        kev_cache_path = Path(args.kev_cache) if args.kev_cache else (out_dir / ".kev_cache.json")
        nvd = nvd_lookup(cve_id)
        epss = epss_lookup(cve_id)
        kev = kev_lookup(cve_id, cache_path=kev_cache_path, cache_ttl=args.kev_ttl)
        raw = {"nvd": nvd, "epss": epss, "kev": kev}
        summary = summarize(cve_id, nvd, epss, kev)

    written = write_report(out_dir, cve_id, summary, raw)
    print(json.dumps({"summary": summary, "written": written}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
