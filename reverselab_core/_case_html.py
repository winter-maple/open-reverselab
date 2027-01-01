"""Interactive single-file offline HTML Case investigation report renderer.

Produces a zero-dependency, self-contained HTML5 report with:
  - Strict Content-Security-Policy (`default-src 'none'`) and full HTML escaping
  - Anti-hallucination integrity banner & executive KPI cards
  - Clickable evidence-ID jump anchors linking findings/unknowns to provenance rows
  - Client-side live search, source filtering, light/dark theme toggle, and print styles
"""

from __future__ import annotations

import hashlib
import html
import re
from typing import Any

from ._case_report import _valid_id_list

_DOM_ID_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _dom_id(ev_id: str) -> str:
    clean = _DOM_ID_RE.sub("-", ev_id).strip("-")[:48]
    suffix = hashlib.sha256(ev_id.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"ev-{clean or 'unknown'}-{suffix}"


def _render_ev_badges(ev_ids: list[str]) -> str:
    if not ev_ids:
        return '<span class="badge badge-muted">no evidence bound</span>'
    parts = [
        f'<a class="ev-chip" href="#{_esc(_dom_id(eid))}" data-ev-target="{_esc(_dom_id(eid))}">{_esc(eid)}</a>'
        for eid in ev_ids
    ]
    return " ".join(parts)


def render_case_report_html(manifest: dict[str, Any]) -> str:
    """Render an interactive single-file offline HTML investigation report from a case manifest."""
    from .case_ledger import ensure_case_ledger, summarize_case_ledger

    ensure_case_ledger(manifest)
    summary = summarize_case_ledger(manifest)
    counts = summary["counts"]
    violations = summary["invariant_violations"]

    case_name = str(manifest.get("case") or manifest.get("name") or "unnamed-case")
    board = str(manifest.get("board") or "general")
    created_at = str(manifest.get("created_at") or "")
    updated_at = str(manifest.get("updated_at") or created_at)
    loop_status = manifest.get("loop_status") or {}
    status_code = str(loop_status.get("status") or "CONTINUE")
    status_reason = str(loop_status.get("reason") or "")
    target = manifest.get("target") or {}

    evidence_by_id: dict[str, dict[str, Any]] = {}
    sources: set[str] = set()
    for ev in manifest["evidence"]:
        if isinstance(ev, dict):
            ev_id = str(ev.get("evidence_id") or ev.get("id") or "").strip()
            if ev_id:
                evidence_by_id[ev_id] = ev
            src = str(ev.get("source") or "").strip()
            if src:
                sources.add(src)
    registered_ids = set(evidence_by_id)

    confirmed: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    for hyp in manifest["hypotheses"]:
        if not isinstance(hyp, dict):
            unverified.append({"id": "-", "statement": str(hyp), "status": "open", "evidence_ids": []})
            continue
        st = str(hyp.get("status") or "open").lower()
        valid_eids = _valid_id_list(hyp.get("evidence_ids"), registered_ids)
        if st == "confirmed" and valid_eids:
            confirmed.append({**hyp, "evidence_ids": valid_eids})
        elif st == "refuted":
            refuted.append({**hyp, "evidence_ids": valid_eids})
        else:
            entry = {**hyp, "evidence_ids": valid_eids}
            if st == "confirmed" and not valid_eids:
                entry["_quarantined"] = True
            unverified.append(entry)

    open_unknowns: list[dict[str, Any]] = []
    resolved_unknowns: list[dict[str, Any]] = []
    for unk in manifest["unknowns"]:
        if not isinstance(unk, dict):
            open_unknowns.append({"id": "-", "scope": "general", "question": str(unk), "status": "open"})
            continue
        st = str(unk.get("status") or "open").lower()
        valid_eids = _valid_id_list(unk.get("evidence_ids"), registered_ids)
        origin_eids = _valid_id_list(unk.get("origin_evidence_ids"), registered_ids)
        if st == "resolved" and valid_eids and not (origin_eids and set(valid_eids) <= set(origin_eids)):
            resolved_unknowns.append({**unk, "evidence_ids": valid_eids})
        else:
            entry = {**unk, "evidence_ids": valid_eids}
            if st == "resolved":
                entry["status"] = "unverified_resolution"
                entry["_quarantined"] = True
            open_unknowns.append(entry)

    integrity_ok = len(violations) == 0
    integrity_cls = "badge-ok" if integrity_ok else "badge-danger"
    integrity_label = (
        "ANTI-HALLUCINATION VERIFIED (0 violations)"
        if integrity_ok
        else f"INTEGRITY WARNING ({len(violations)} quarantined)"
    )

    target_items = [
        f'<div class="kv-pill"><span class="kv-k">{_esc(k)}</span><code class="kv-v">{_esc(v)}</code></div>'
        for k, v in target.items()
        if v not in ("", None, [], {})
    ]
    target_html = (
        '<div class="kv-grid">' + "".join(target_items) + "</div>"
        if target_items
        else '<p class="muted">No target metadata recorded.</p>'
    )

    # Confirmed findings cards
    if confirmed:
        conf_cards: list[str] = []
        for hyp in confirmed:
            ev_ids = hyp.get("evidence_ids") or []
            conf_pill = (
                f'<span class="badge badge-info">confidence: {_esc(hyp["confidence"])}</span>'
                if hyp.get("confidence")
                else ""
            )
            artifacts_lines = [
                f'<div class="artifact-line">Artifact (<code>{_esc(eid)}</code>): <code>{_esc(evidence_by_id[eid]["artifact_path"])}</code></div>'
                for eid in ev_ids
                if eid in evidence_by_id and evidence_by_id[eid].get("artifact_path")
            ]
            conf_cards.append(
                f'<article class="finding-card searchable" data-search="{_esc(str(hyp.get("id", "")) + " " + str(hyp.get("statement", "")))}">'
                f'<div class="card-head">'
                f'<span class="badge badge-ok">{_esc(hyp.get("id", "-"))}</span>'
                f"{conf_pill}"
                f"</div>"
                f'<p class="claim-text">{_esc(hyp.get("statement", ""))}</p>'
                f'<div class="ev-row">Evidence: {_render_ev_badges(ev_ids)}</div>'
                f'{"".join(artifacts_lines)}'
                f"</article>"
            )
        confirmed_html = "\n".join(conf_cards)
    else:
        confirmed_html = '<p class="muted">No confirmed evidence-backed findings recorded yet.</p>'

    # Unverified / refuted hypotheses
    other_cards: list[str] = []
    for hyp in unverified:
        is_q = bool(hyp.get("_quarantined"))
        tag_cls = "badge-danger" if is_q else "badge-warn"
        tag_txt = "QUARANTINED" if is_q else str(hyp.get("status") or "OPEN").upper()
        other_cards.append(
            f'<article class="finding-card {"card-quarantined" if is_q else ""} searchable" '
            f'data-search="{_esc(str(hyp.get("id", "")) + " " + str(hyp.get("statement", "")))}">'
            f'<div class="card-head"><span class="badge {tag_cls}">{_esc(tag_txt)} {_esc(hyp.get("id", "-"))}</span></div>'
            f'<p class="claim-text">{_esc(hyp.get("statement", ""))}</p>'
            f'<div class="ev-row">{_render_ev_badges(hyp.get("evidence_ids") or [])}</div>'
            f"</article>"
        )
    for hyp in refuted:
        other_cards.append(
            f'<article class="finding-card card-refuted searchable" '
            f'data-search="{_esc(str(hyp.get("id", "")) + " " + str(hyp.get("statement", "")))}">'
            f'<div class="card-head"><span class="badge badge-muted">REFUTED {_esc(hyp.get("id", "-"))}</span></div>'
            f'<p class="claim-text"><s>{_esc(hyp.get("statement", ""))}</s></p>'
            f'<div class="ev-row">{_render_ev_badges(hyp.get("evidence_ids") or [])}</div>'
            f"</article>"
        )
    other_hyp_html = "\n".join(other_cards) if other_cards else '<p class="muted">None.</p>'

    # Unknowns
    unk_open_rows: list[str] = []
    for unk in open_unknowns:
        st = str(unk.get("status") or "open").upper()
        cls = "badge-danger" if unk.get("_quarantined") or st == "BLOCKED" else "badge-warn"
        unk_open_rows.append(
            f'<li class="unk-item searchable" data-search="{_esc(str(unk.get("scope", "")) + " " + str(unk.get("question", "")))}">'
            f'<span class="badge {cls}">{_esc(st)} {_esc(unk.get("id", "-"))}</span> '
            f'<code class="scope-tag">{_esc(unk.get("scope", "general"))}</code> '
            f'<span>{_esc(unk.get("question", ""))}</span>'
            f"</li>"
        )
    unk_res_rows: list[str] = []
    for unk in resolved_unknowns:
        res_html = f'<div class="resolution-note">Resolution: {_esc(unk["resolution"])}</div>' if unk.get("resolution") else ""
        unk_res_rows.append(
            f'<li class="unk-item searchable" data-search="{_esc(str(unk.get("scope", "")) + " " + str(unk.get("question", "")) + " " + str(unk.get("resolution", "")))}">'
            f'<span class="badge badge-ok">RESOLVED {_esc(unk.get("id", "-"))}</span> '
            f'<code class="scope-tag">{_esc(unk.get("scope", "general"))}</code> '
            f'<span>{_esc(unk.get("question", ""))}</span>'
            f"{res_html}"
            f'<div class="ev-row">{_render_ev_badges(unk.get("evidence_ids") or [])}</div>'
            f"</li>"
        )

    unknowns_html = ""
    if unk_open_rows:
        unknowns_html += '<h3>Open / Blocked</h3><ul class="unk-list">' + "".join(unk_open_rows) + "</ul>"
    if unk_res_rows:
        unknowns_html += '<h3>Resolved</h3><ul class="unk-list">' + "".join(unk_res_rows) + "</ul>"
    if not unknowns_html:
        unknowns_html = '<p class="muted">No unknowns recorded.</p>'

    # Evidence provenance table rows
    ev_rows: list[str] = []
    for ev in manifest["evidence"]:
        if not isinstance(ev, dict):
            ev_rows.append(
                f'<tr class="ev-tr searchable" data-source="legacy" data-search="{_esc(ev)}">'
                f"<td><code>-</code></td><td>legacy</td><td>-</td><td>{_esc(ev)}</td><td>-</td></tr>"
            )
            continue
        eid = str(ev.get("evidence_id") or ev.get("id") or "-")
        src = str(ev.get("source") or "-")
        op = str(ev.get("operation") or "-")
        summ = str(ev.get("summary") or ev.get("detail") or "-")
        art = str(ev.get("artifact_path") or "-")
        ev_rows.append(
            f'<tr id="{_esc(_dom_id(eid))}" class="ev-tr searchable" data-source="{_esc(src)}" '
            f'data-search="{_esc(f"{eid} {src} {op} {summ} {art}")}">'
            f'<td><code class="ev-id-cell">{_esc(eid)}</code></td>'
            f'<td><span class="badge badge-info">{_esc(src)}</span></td>'
            f"<td><code>{_esc(op)}</code></td>"
            f"<td>{_esc(summ)}</td>"
            f'<td class="art-cell"><code>{_esc(art)}</code></td>'
            f"</tr>"
        )
    ev_table_html = (
        '<div class="table-wrap"><table class="ev-table"><thead><tr>'
        "<th>Evidence ID</th><th>Source</th><th>Operation</th><th>Summary</th><th>Artifact</th>"
        "</tr></thead><tbody>"
        + "".join(ev_rows)
        + "</tbody></table></div>"
        if ev_rows
        else '<p class="muted">No evidence attached yet.</p>'
    )

    source_options = "".join(
        f'<option value="{_esc(s)}">{_esc(s)}</option>' for s in sorted(sources)
    )

    dead_ends_html = (
        '<ul class="plain-list">'
        + "".join(f"<li>{_esc(item)}</li>" for item in manifest["dead_ends"])
        + "</ul>"
        if manifest["dead_ends"]
        else '<p class="muted">None recorded.</p>'
    )
    next_actions_html = (
        '<ul class="todo-list">'
        + "".join(f'<li><span class="todo-box">&#9744;</span> {_esc(item)}</li>' for item in manifest["next_actions"])
        + "</ul>"
        if manifest["next_actions"]
        else '<p class="muted">None recorded.</p>'
    )

    violation_banner = ""
    if violations:
        v_items = "".join(
            f"<li><code>{_esc(v.get('kind', ''))}</code> <strong>{_esc(v.get('id', ''))}</strong>: {_esc(v.get('reason') or v.get('issue') or '')}</li>"
            for v in violations
        )
        violation_banner = (
            '<section class="alert-banner">'
            "<strong>Anti-Hallucination Guard Quarantined Claims</strong>"
            f"<ul>{v_items}</ul></section>"
        )

    open_unk_count = int(counts["unknowns"]["open"]) + int(counts["unknowns"]["blocked"])

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'">
<title>Open-ReverseLab Case Report: {_esc(case_name)}</title>
<style>
:root {{
  --bg: #0f172a; --surface: #1e293b; --surface-2: #0b1220; --border: #334155;
  --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
  --ok-bg: #064e3b; --ok-fg: #6ee7b7;
  --warn-bg: #78350f; --warn-fg: #fcd34d;
  --danger-bg: #7f1d1d; --danger-fg: #fca5a5;
  --info-bg: #0c4a6e; --info-fg: #7dd3fc;
}}
html[data-theme="light"] {{
  --bg: #f8fafc; --surface: #ffffff; --surface-2: #f1f5f9; --border: #cbd5e1;
  --text: #0f172a; --muted: #475569; --accent: #0284c7;
  --ok-bg: #dcfce7; --ok-fg: #166534;
  --warn-bg: #fef3c7; --warn-fg: #92400e;
  --danger-bg: #fee2e2; --danger-fg: #991b1b;
  --info-bg: #e0f2fe; --info-fg: #075985;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.55;
}}
.wrap {{ max-width: 1180px; margin: 0 auto; padding: 24px 20px 64px; }}
header.top {{
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
  gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 20px;
}}
h1 {{ margin: 0 0 6px; font-size: 1.65rem; letter-spacing: -0.02em; }}
h2 {{ margin: 28px 0 12px; font-size: 1.15rem; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
h3 {{ margin: 14px 0 8px; font-size: 0.98rem; color: var(--muted); }}
.meta-line {{ font-size: 0.88rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
.status-reason {{ margin-top: 6px; }}
.controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
input[type="search"], select, button {{
  background: var(--surface); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 10px; font-size: 0.88rem;
}}
button {{ cursor: pointer; }}
button:hover {{ border-color: var(--accent); }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 18px 0; }}
.kpi {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
}}
.kpi-val {{ font-size: 1.7rem; font-weight: 700; }}
.kpi-lbl {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
.badge {{
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem;
  font-weight: 600; letter-spacing: 0.02em; vertical-align: middle;
}}
.badge-ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
.badge-warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
.badge-danger {{ background: var(--danger-bg); color: var(--danger-fg); }}
.badge-info {{ background: var(--info-bg); color: var(--info-fg); }}
.badge-muted {{ background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }}
.alert-banner {{
  background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg);
  border-radius: 8px; padding: 12px 16px; margin: 16px 0; font-size: 0.9rem;
}}
.kv-grid {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.kv-pill {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
  padding: 5px 10px; font-size: 0.85rem;
}}
.kv-k {{ color: var(--muted); margin-right: 6px; }}
.finding-card {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; margin-bottom: 10px;
}}
.card-quarantined {{ border-left: 4px solid var(--danger-fg); }}
.card-refuted {{ opacity: 0.78; }}
.card-head {{ display: flex; gap: 8px; align-items: center; margin-bottom: 6px; }}
.claim-text {{ margin: 6px 0 8px; }}
.ev-row {{ font-size: 0.84rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
.ev-chip {{
  display: inline-block; background: var(--surface-2); color: var(--accent); border: 1px solid var(--border);
  border-radius: 5px; padding: 1px 7px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 0.8rem; text-decoration: none;
}}
.ev-chip:hover {{ border-color: var(--accent); }}
.artifact-line {{ margin-top: 6px; font-size: 0.82rem; color: var(--muted); word-break: break-all; }}
.unk-list, .plain-list, .todo-list {{ list-style: none; padding: 0; margin: 0 0 12px; }}
.unk-item {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
  padding: 10px 12px; margin-bottom: 8px;
}}
.scope-tag {{ background: var(--surface-2); padding: 1px 6px; border-radius: 4px; font-size: 0.82rem; }}
.resolution-note {{ margin: 6px 0; font-size: 0.88rem; color: var(--ok-fg); }}
.table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); }}
.ev-table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
.ev-table th, .ev-table td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
.ev-table th {{ background: var(--surface-2); color: var(--muted); font-weight: 600; }}
.ev-tr.highlight {{ outline: 2px solid var(--accent); background: rgba(56, 189, 248, 0.12); }}
.art-cell {{ max-width: 300px; word-break: break-all; }}
code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.86em; }}
.muted {{ color: var(--muted); font-style: italic; }}
.two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }}
.panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
.todo-box {{ color: var(--accent); margin-right: 4px; }}
.hidden {{ display: none !important; }}
footer {{ margin-top: 36px; font-size: 0.8rem; color: var(--muted); text-align: center; }}
@media print {{
  html {{ --bg: #fff; --surface: #fff; --surface-2: #f8fafc; --border: #cbd5e1; --text: #0f172a; --muted: #475569; }}
  .controls {{ display: none; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div>
      <h1>Case Report: {_esc(case_name)}</h1>
      <div class="meta-line">
        <span class="badge badge-info">board: {_esc(board)}</span>
        <span class="badge badge-muted">status: {_esc(status_code)}</span>
        <span class="badge {integrity_cls}">{_esc(integrity_label)}</span>
        <span>Updated: <code>{_esc(updated_at)}</code></span>
        <span>Created: <code>{_esc(created_at)}</code></span>
      </div>
      {f'<div class="meta-line status-reason">{_esc(status_reason)}</div>' if status_reason else ''}
    </div>
    <div class="controls">
      <input id="q" type="search" placeholder="Filter findings / evidence..." aria-label="Filter report">
      <select id="srcFilter" aria-label="Filter evidence source">
        <option value="">All sources</option>
        {source_options}
      </select>
      <button id="themeBtn" type="button">Toggle Theme</button>
    </div>
  </header>

  {violation_banner}

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-val">{counts["evidence"]}</div><div class="kpi-lbl">Evidence Entries</div></div>
    <div class="kpi"><div class="kpi-val">{len(confirmed)}</div><div class="kpi-lbl">Confirmed Findings</div></div>
    <div class="kpi"><div class="kpi-val">{open_unk_count}</div><div class="kpi-lbl">Open / Blocked Unknowns</div></div>
    <div class="kpi"><div class="kpi-val">{len(resolved_unknowns)}</div><div class="kpi-lbl">Resolved Unknowns</div></div>
    <div class="kpi"><div class="kpi-val">{len(violations)}</div><div class="kpi-lbl">Integrity Violations</div></div>
  </section>

  <h2>1. Target Metadata</h2>
  {target_html}

  <h2>2. Confirmed Findings (Evidence-Backed)</h2>
  {confirmed_html}

  <h2>3. Unverified Hypotheses &amp; Refuted Claims</h2>
  {other_hyp_html}

  <h2>4. Unknowns &amp; Coverage Gaps</h2>
  {unknowns_html}

  <h2>5. Evidence Provenance Ledger</h2>
  {ev_table_html}

  <h2>6. Dead Ends &amp; Next Actions</h2>
  <div class="two-col">
    <div class="panel"><h3>Dead Ends</h3>{dead_ends_html}</div>
    <div class="panel"><h3>Next Actions</h3>{next_actions_html}</div>
  </div>

  <footer>Generated offline by Open-ReverseLab Case Investigation Ledger (zero external dependencies).</footer>
</div>
<script>
(function() {{
  var q = document.getElementById("q");
  var sf = document.getElementById("srcFilter");
  var btn = document.getElementById("themeBtn");
  function applyFilters() {{
    var term = (q && q.value || "").trim().toLowerCase();
    var src = (sf && sf.value || "").trim();
    document.querySelectorAll(".searchable").forEach(function(el) {{
      var hay = (el.getAttribute("data-search") || "").toLowerCase();
      var esrc = el.getAttribute("data-source");
      var matchTerm = !term || hay.indexOf(term) !== -1;
      var matchSrc = !src || !esrc || esrc === src;
      el.classList.toggle("hidden", !(matchTerm && matchSrc));
    }});
  }}
  if (q) q.addEventListener("input", applyFilters);
  if (sf) sf.addEventListener("change", applyFilters);
  if (btn) btn.addEventListener("click", function() {{
    var cur = document.documentElement.getAttribute("data-theme") || "dark";
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  }});
  document.querySelectorAll(".ev-chip").forEach(function(link) {{
    link.addEventListener("click", function() {{
      var tid = link.getAttribute("data-ev-target");
      document.querySelectorAll(".ev-tr.highlight").forEach(function(r) {{ r.classList.remove("highlight"); }});
      var row = tid && document.getElementById(tid);
      if (row) {{
        row.classList.remove("hidden");
        row.classList.add("highlight");
      }}
    }});
  }});
}})();
</script>
</body>
</html>
"""


__all__ = ["render_case_report_html"]
