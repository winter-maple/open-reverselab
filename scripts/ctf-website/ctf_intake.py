#!/usr/bin/env python3
"""
AI-oriented Web CTF intake.

Creates a challenge directory set and an ai_manifest.json that captures target,
routes, scripts, forms, headers, hypotheses, next actions, and evidence slots.
"""

from __future__ import annotations

import argparse
import html.parser
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import (  # noqa: E402
    SafeRedirectHandler,
    validate_http_url,
)
from reverselab_core.manifest import (  # noqa: E402
    allowed_manifest_roots,
    build_base_manifest,
    save_manifest,
)


class LinkParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._current_form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k.lower(): v for k, v in attrs}
        if tag == "a" and data.get("href"):
            self.links.append(data["href"] or "")
        elif tag == "script" and data.get("src"):
            self.scripts.append(data["src"] or "")
        elif tag == "form":
            self._current_form = {"action": data.get("action", ""), "method": data.get("method", "GET"), "inputs": []}
            self.forms.append(self._current_form)
        elif tag in {"input", "textarea", "select"} and self._current_form is not None:
            self._current_form["inputs"].append({"name": data.get("name", ""), "type": data.get("type", tag)})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current_form = None


_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    if not slug:
        raise ValueError("invalid name")
    if slug.upper() in _WINDOWS_RESERVED_DEVICE_NAMES:
        return f"case-{slug}"
    return slug


def _is_same_origin(base_url: str, candidate_url: str) -> bool:
    cand_split = urllib.parse.urlsplit(candidate_url)
    if cand_split.scheme and cand_split.scheme.lower() not in {"http", "https"}:
        return False
    if not cand_split.netloc:
        return True
    if not base_url:
        return False
    base_split = urllib.parse.urlsplit(base_url)
    if not base_split.netloc:
        return False
    base_scheme = (base_split.scheme or "http").lower()
    cand_scheme = (cand_split.scheme or base_scheme).lower()
    if cand_scheme != base_scheme:
        return False
    try:
        base_port = base_split.port or (443 if base_scheme == "https" else 80)
        cand_port = cand_split.port or (443 if cand_scheme == "https" else 80)
    except ValueError:
        return False
    base_host = (base_split.hostname or "").lower()
    cand_host = (cand_split.hostname or "").lower()
    return bool(base_host) and base_host == cand_host and base_port == cand_port


class _SameOriginRedirectHandler(SafeRedirectHandler):
    """Follow only same-origin HTTP(S) redirects, resolving relative Location URLs."""

    def __init__(self, origin_url: str) -> None:
        super().__init__()
        self._origin_url = origin_url

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if any(ch in newurl for ch in ("\r", "\n", "\x00")):
            raise urllib.error.URLError("refusing redirect URL containing control characters")
        raw_scheme = urllib.parse.urlsplit(newurl).scheme.lower()
        if raw_scheme:
            if raw_scheme not in {"http", "https"}:
                raise urllib.error.URLError(
                    f"refusing redirect to unsupported scheme: {raw_scheme}"
                )
            raw_err = validate_http_url(newurl)
            if raw_err:
                raise urllib.error.URLError(f"refusing redirect to invalid URL: {raw_err}")
        target = urllib.parse.urljoin(req.full_url, newurl)
        scheme = urllib.parse.urlsplit(target).scheme.lower()
        if scheme not in {"http", "https"}:
            raise urllib.error.URLError(
                f"refusing redirect to unsupported scheme: {scheme or '(none)'}"
            )
        if not _is_same_origin(self._origin_url, target):
            raise urllib.error.URLError(
                f"refusing cross-origin redirect from {self._origin_url} to {target}"
            )
        return super().redirect_request(req, fp, code, msg, headers, target)


def _resolve_allowed_subdir(rel_path: str | Path, subdir_name: str, root: Path) -> Path:
    """Resolve `rel_path` under `<root>/<subdir_name>` and verify it stays strictly under
    `<allowed_root>/<subdir_name>` for some root in `allowed_manifest_roots(root)`.
    """
    text = str(rel_path or "").strip()
    if not text:
        raise ValueError(f"workspace path under {subdir_name}/ must not be empty")
    if "\x00" in text:
        raise ValueError(f"workspace path under {subdir_name}/ must not contain NUL bytes")
    rel = Path(text)
    if rel.is_absolute() or ".." in rel.parts or rel.drive:
        raise ValueError(f"invalid relative path under {subdir_name}/: {rel_path!r}")
    resolved = (root / subdir_name / rel).resolve()
    for allowed_root in allowed_manifest_roots(root):
        allowed_base = allowed_root / subdir_name
        if resolved.is_relative_to(allowed_base) and resolved != allowed_base:
            return resolved
    raise ValueError(f"path escapes allowed {subdir_name}/ roots: {resolved}")


def _resolve_case_dir(raw_case_dir: str, root: Path) -> Path:
    """Resolve --case-dir and enforce that it stays strictly under cases/ within allowed roots."""
    text = str(raw_case_dir or "").strip()
    if not text:
        raise ValueError("case-dir must not be empty")
    if "\x00" in text:
        raise ValueError("case-dir must not contain NUL bytes")
    raw_path = Path(text).expanduser()
    roots = allowed_manifest_roots(root)
    allowed_cases_roots = [allowed_root / "cases" for allowed_root in roots]
    candidates = (
        [raw_path] if raw_path.is_absolute() else [allowed_root / raw_path for allowed_root in roots]
    )
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if any(
            resolved.is_relative_to(cases_root) and resolved != cases_root
            for cases_root in allowed_cases_roots
        ):
            return resolved
    raise ValueError(
        f"--case-dir must be a subdirectory under cases/ within allowed roots: {raw_case_dir!r}"
    )


def fetch(url: str, timeout: float = 10.0) -> dict:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    url_err = validate_http_url(url)
    if url_err:
        raise ValueError(url_err)
    req = urllib.request.Request(url, headers={"User-Agent": "ReverseLab-CTF-Intake/1.0"})
    start = time.time()
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SameOriginRedirectHandler(url),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(1024 * 1024)
            return {
                "url": url,
                "final_url": resp.geturl(),
                "status": resp.status,
                "elapsed_ms": round((time.time() - start) * 1000, 2),
                "headers": dict(resp.headers.items()),
                "body_text": body.decode("utf-8", errors="replace"),
                "body_size": len(body),
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(1024 * 1024)
        finally:
            exc.close()
        return {
            "url": url,
            "final_url": exc.geturl(),
            "status": exc.code,
            "elapsed_ms": round((time.time() - start) * 1000, 2),
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body_text": body.decode("utf-8", errors="replace"),
            "body_size": len(body),
            "http_error": str(exc),
        }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("--url", default="")
    parser.add_argument("--root", default=".")
    parser.add_argument("--board", default="ctf-website")
    parser.add_argument("--case-dir", default="", help="Optional case directory, relative to --root or absolute.")
    parser.add_argument("--case-name", default="", help="Optional exact case name stored in ai_manifest.json.")
    parser.add_argument("--no-date-prefix", action="store_true", help="Use the slug as the case name without YYYY-MM- prefix.")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    board = str(args.board or "").strip()
    if not board or Path(board).is_absolute() or ".." in Path(board).parts:
        raise ValueError(f"invalid --board value: {args.board!r}")
    _resolve_allowed_subdir(board, "samples", root)

    slug = slugify(args.case_name or args.name)
    if args.case_dir:
        case_dir = _resolve_case_dir(args.case_dir, root)
        case_name = slugify(args.case_name or case_dir.name)
        artifact_slug = case_name
    else:
        case_name = slug if args.no_date_prefix else time.strftime("%Y-%m-") + slug
        case_dir = _resolve_allowed_subdir(case_name, "cases", root)
        artifact_slug = slug

    paths = {
        "case": case_dir,
        "samples": _resolve_allowed_subdir(Path(board) / artifact_slug, "samples", root),
        "projects": _resolve_allowed_subdir(Path(board) / artifact_slug, "projects", root),
        "exports": _resolve_allowed_subdir(Path(board) / artifact_slug, "exports", root),
        "patches": _resolve_allowed_subdir(Path(board) / artifact_slug, "patches", root),
        "notes": _resolve_allowed_subdir(Path(board) / artifact_slug, "notes", root),
        "reports": _resolve_allowed_subdir(Path(board) / artifact_slug, "reports", root),
        "scripts": _resolve_allowed_subdir(Path(board) / artifact_slug, "scripts", root),
    }
    roots = allowed_manifest_roots(root)
    for p in paths.values():
        resolved_p = p.resolve()
        if not any(
            resolved_p.is_relative_to(allowed_root) and resolved_p != allowed_root
            for allowed_root in roots
        ):
            raise ValueError(f"path escapes allowed workspace roots: {p}")
    for p in paths.values():
        p.mkdir(parents=True, exist_ok=True)

    baseline = {}
    parsed = {"links": [], "scripts": [], "forms": []}
    error = ""
    if args.url:
        try:
            baseline = fetch(args.url)
            parser_obj = LinkParser()
            parser_obj.feed(baseline.get("body_text", ""))
            base = baseline.get("final_url") or args.url
            parsed = {
                "links": sorted({urllib.parse.urljoin(base, x) for x in parser_obj.links}),
                "scripts": sorted({urllib.parse.urljoin(base, x) for x in parser_obj.scripts}),
                "forms": parser_obj.forms,
            }
        except Exception as exc:
            error = repr(exc)

    manifest = build_base_manifest(
        board=args.board,
        case=case_name,
        name=args.name,
        slug=slug,
        paths={k: str(v) for k, v in paths.items()},
        target={"url": args.url},
        hypotheses=[
            {"id": "H-001", "class": "recon", "claim": "Map hidden routes and APIs", "status": "pending"},
            {"id": "H-002", "class": "auth", "claim": "Inspect session/token trust boundaries", "status": "pending"},
            {"id": "H-003", "class": "injection", "claim": "Probe server-side parsers and template/query contexts", "status": "pending"},
        ],
        next_actions=[
            "Run ctf_toolcheck and note missing tools.",
            "Follow kb/ctf-website/checklists/web-ctf-first-30-min.md.",
            "If JS-heavy, use JSHook to capture fetch/XHR/WebSocket/crypto.",
            "If product/version is fingerprinted, write cases/<case>/fingerprints.json and run fingerprint_cve_pipeline.py for CVE graph/chain candidates.",
        ],
        loop_reason="initial intake",
    )
    manifest["baseline"] = {k: v for k, v in baseline.items() if k != "body_text"}
    manifest["parsed"] = parsed
    manifest["error"] = error

    manifest_path = paths["case"] / "ai_manifest.json"
    save_manifest(manifest_path, manifest)
    (paths["case"] / "README.md").write_text(
        f"# Case: {case_name}\n\n- Board: {args.board}\n- Target: {args.url}\n- AI Manifest: `ai_manifest.json`\n\n## Next\n\n"
        + "\n".join(f"- {x}" for x in manifest["next_actions"])
        + "\n",
        encoding="utf-8",
    )
    if baseline.get("body_text"):
        (paths["exports"] / "baseline_body.html").write_text(baseline["body_text"], encoding="utf-8")
    print(json.dumps({"case": case_name, "manifest": str(manifest_path), "paths": manifest["paths"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
