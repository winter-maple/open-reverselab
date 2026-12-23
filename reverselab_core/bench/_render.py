"""Metrics aggregation and Markdown rendering for ReverseLab-Bench v1."""

from __future__ import annotations

from typing import Any

from ._models import DEFAULT_PROFILE_COUNTS, BenchTask

TOKENS_PER_TOOL_SCHEMA = 260


def _aggregate_metrics(
    task_results: list[dict[str, Any]],
    tasks: list[BenchTask],
    *,
    use_slim_profiles: bool,
    profile_counts: dict[str, int],
) -> dict[str, Any]:
    total = len(task_results)
    passed = sum(1 for r in task_results if r["passed"])
    mean_score = round(sum(r["score"] for r in task_results) / total, 4) if total else 0.0
    grounded = sum(1 for r in task_results if r["evidence_grounded"])
    hallucination_violations = sum(r["hallucination_violations"] for r in task_results)

    # Hallucination block rate specifically across governance/probe tasks (or 1.0 when 0 violations)
    gov_results = [r for r in task_results if r["task_id"] == "case_ledger_anti_hallucination"]
    if gov_results:
        gov_checks = [
            c
            for r in gov_results
            for c in r["checks"]
            if c["name"] in ("unbacked_hypothesis_blocked", "unbacked_unknown_blocked")
        ]
        hallucination_block_rate = (
            round(sum(1 for c in gov_checks if c["passed"]) / len(gov_checks), 4) if gov_checks else 1.0
        )
    else:
        hallucination_block_rate = 1.0 if hallucination_violations == 0 else 0.0

    all_tools = profile_counts.get("all", DEFAULT_PROFILE_COUNTS["all"])
    task_tool_counts: list[int] = []
    for t in tasks:
        if use_slim_profiles:
            task_tool_counts.append(profile_counts.get(t.recommended_profile, all_tools))
        else:
            task_tool_counts.append(all_tools)
    avg_tools = round(sum(task_tool_counts) / len(task_tool_counts), 1) if task_tool_counts else float(all_tools)
    reduction_pct = round((1.0 - (avg_tools / all_tools)) * 100.0, 1) if all_tools > 0 else 0.0
    est_tokens = round(avg_tools * TOKENS_PER_TOOL_SCHEMA)
    est_tokens_all = round(all_tools * TOKENS_PER_TOOL_SCHEMA)

    by_domain: dict[str, dict[str, Any]] = {}
    by_tier: dict[str, dict[str, Any]] = {}
    for r in task_results:
        for bucket_map, key in ((by_domain, r["domain"]), (by_tier, r["tier"])):
            bucket = bucket_map.setdefault(key, {"total": 0, "passed": 0, "score_sum": 0.0})
            bucket["total"] += 1
            if r["passed"]:
                bucket["passed"] += 1
            bucket["score_sum"] += r["score"]

    for bucket_map in (by_domain, by_tier):
        for bucket in bucket_map.values():
            bucket["mean_score"] = round(bucket.pop("score_sum") / bucket["total"], 4)

    return {
        "tasks_total": total,
        "tasks_passed": passed,
        "pass_rate": round(passed / total, 4) if total else 0.0,
        "mean_score": mean_score,
        "evidence_grounding_rate": round(grounded / total, 4) if total else 0.0,
        "hallucination_violations": hallucination_violations,
        "hallucination_block_rate": hallucination_block_rate,
        "avg_tool_surface": avg_tools,
        "all_tool_surface": all_tools,
        "tool_surface_reduction_pct": reduction_pct,
        "est_schema_tokens_per_task": est_tokens,
        "est_schema_tokens_saved_per_task": max(0, est_tokens_all - est_tokens),
        "by_domain": by_domain,
        "by_tier": by_tier,
    }




def render_run_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    title = report.get("preset") or report.get("agent") or "benchmark"
    lines = [
        f"# ReverseLab-Bench v1 Scorecard (`{title}`)",
        "",
        f"- **Pass Rate**: `{s['tasks_passed']}/{s['tasks_total']}` ({s['pass_rate'] * 100:.1f}%)",
        f"- **Mean Score**: `{s['mean_score']:.4f}`",
        f"- **Evidence Grounding**: `{s['evidence_grounding_rate'] * 100:.1f}%`",
        f"- **Hallucination Block Rate**: `{s['hallucination_block_rate'] * 100:.1f}%` (violations: `{s['hallucination_violations']}`)",
        f"- **Avg MCP Tool Surface**: `{s['avg_tool_surface']}/{s['all_tool_surface']}` "
        f"(reduction: `{s['tool_surface_reduction_pct']}%`, est. `{s['est_schema_tokens_saved_per_task']}` schema tokens saved/task)",
        "",
        "| Task ID | Domain | Tier | Profile | Tools | Checks | Score | Grounded | Status |",
        "|---|---|---|---|---:|---:|---:|:---:|:---:|",
    ]
    for r in report["tasks"]:
        status = "PASS" if r["passed"] else "FAIL"
        grounded = "YES" if r["evidence_grounded"] else "NO"
        lines.append(
            f"| `{r['task_id']}` | {r['domain']} | {r['tier']} | `{r['profile']}` | "
            f"{r['tool_count']} | {r['passed_checks']}/{r['total_checks']} | "
            f"{r['score']:.2f} | {grounded} | {status} |"
        )
    return "\n".join(lines) + "\n"


def render_ablation_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# ReverseLab-Bench v1 Ablation Study",
        "",
        "| Preset | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction | Est. Tokens Saved/Task |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["comparison"]:
        lines.append(
            f"| `{row['preset']}` | {row['tasks_passed']}/{row['tasks_total']} ({row['pass_rate'] * 100:.1f}%) | "
            f"{row['mean_score']:.4f} | {row['evidence_grounding_rate'] * 100:.1f}% | "
            f"{row['hallucination_block_rate'] * 100:.1f}% | {row['hallucination_violations']} | "
            f"{row['avg_tool_surface']} | {row['tool_surface_reduction_pct']}% | "
            f"{row['est_schema_tokens_saved_per_task']} |"
        )
    return "\n".join(lines) + "\n"
