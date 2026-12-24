"""ReverseLab-Bench v1 ablation harness, external grader & facade."""

from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._models import DEFAULT_PROFILE_COUNTS, AblationPreset
from ._render import (
    TOKENS_PER_TOOL_SCHEMA,
    _aggregate_metrics,
    render_ablation_markdown,
    render_run_markdown,
)
from ._solvers import (
    _inspect_pe_dotnet_minimal,
    _make_evidence_id,
    _repo_root_default,
    _solve_case_ledger_governance,
    _solve_frida_hmac_trace,
    _solve_reference_task,
    _solve_summary_ioc_yara_sigma,
)
from .tasks import (
    BENCH_SCHEMA,
    grade_task_answer,
    materialize_benchmark_workspace,
    select_tasks,
)


ABLATION_PRESETS: dict[str, AblationPreset] = {
    "full_reverselab": AblationPreset(
        name="full_reverselab",
        description="Full Open-ReverseLab stack: slim MCP profiles + KB router + zero-dep native adapters + Case Ledger anti-hallucination guard",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_native_adapters": AblationPreset(
        name="no_native_adapters",
        description="Ablation: zero-dependency binary/format adapters disabled (offline clean env without heavy IDA/Ghidra)",
        enable_native_adapters=False,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_kb": AblationPreset(
        name="no_kb",
        description="Ablation: KB attack-network router disabled",
        enable_native_adapters=True,
        enable_kb=False,
        enable_ledger_guard=True,
        use_slim_profiles=True,
    ),
    "no_ledger_guard": AblationPreset(
        name="no_ledger_guard",
        description="Ablation: Case Investigation Ledger anti-hallucination evidence check bypassed",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=False,
        use_slim_profiles=True,
    ),
    "unprofiled_all_tools": AblationPreset(
        name="unprofiled_all_tools",
        description="Ablation: full `all` MCP profile instead of task-matched slim profiles (measures tool-surface token overhead)",
        enable_native_adapters=True,
        enable_kb=True,
        enable_ledger_guard=True,
        use_slim_profiles=False,
    ),
}




def run_benchmark(
    *,
    preset_name: str = "full_reverselab",
    task_ids: list[str] | None = None,
    repo_root: Path | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run ReverseLab-Bench v1 in an isolated sandbox under a chosen ablation preset."""
    if preset_name not in ABLATION_PRESETS:
        valid = ", ".join(ABLATION_PRESETS)
        raise ValueError(f"unknown preset {preset_name!r}; available: {valid}")
    preset = ABLATION_PRESETS[preset_name]
    tasks = select_tasks(task_ids)
    resolved_repo = (repo_root or _repo_root_default()).resolve()
    counts = dict(DEFAULT_PROFILE_COUNTS)
    if profile_counts:
        counts.update(profile_counts)

    t0 = time.perf_counter()
    task_results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="reverselab-bench-") as tmp:
        workspace = Path(tmp)
        materialize_benchmark_workspace(workspace, [t.task_id for t in tasks])
        for task in tasks:
            ts = time.perf_counter()
            submission = _solve_reference_task(task, workspace, resolved_repo, preset)
            graded = grade_task_answer(task, submission)
            graded["elapsed_ms"] = round((time.perf_counter() - ts) * 1000.0, 2)
            graded["profile"] = task.recommended_profile if preset.use_slim_profiles else "all"
            graded["tool_count"] = counts.get(graded["profile"], counts["all"])
            if "ablation_disabled" in submission:
                graded["ablation_disabled"] = submission["ablation_disabled"]
            task_results.append(graded)

    summary = _aggregate_metrics(
        task_results,
        tasks,
        use_slim_profiles=preset.use_slim_profiles,
        profile_counts=counts,
    )
    return {
        "schema": "reverselab.bench.run.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "preset": preset.name,
        "preset_description": preset.description,
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "summary": summary,
        "tasks": task_results,
    }


def run_ablation_suite(
    *,
    preset_names: list[str] | None = None,
    task_ids: list[str] | None = None,
    repo_root: Path | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Execute multiple ablation presets on the exact same task suite and produce a comparative report."""
    names = preset_names or list(ABLATION_PRESETS.keys())
    t0 = time.perf_counter()
    runs: list[dict[str, Any]] = []
    for name in names:
        runs.append(
            run_benchmark(
                preset_name=name,
                task_ids=task_ids,
                repo_root=repo_root,
                profile_counts=profile_counts,
            )
        )

    comparison = [
        {
            "preset": r["preset"],
            "description": r["preset_description"],
            "tasks_passed": r["summary"]["tasks_passed"],
            "tasks_total": r["summary"]["tasks_total"],
            "pass_rate": r["summary"]["pass_rate"],
            "mean_score": r["summary"]["mean_score"],
            "evidence_grounding_rate": r["summary"]["evidence_grounding_rate"],
            "hallucination_block_rate": r["summary"]["hallucination_block_rate"],
            "hallucination_violations": r["summary"]["hallucination_violations"],
            "avg_tool_surface": r["summary"]["avg_tool_surface"],
            "tool_surface_reduction_pct": r["summary"]["tool_surface_reduction_pct"],
            "est_schema_tokens_saved_per_task": r["summary"]["est_schema_tokens_saved_per_task"],
            "duration_seconds": r["duration_seconds"],
        }
        for r in runs
    ]
    return {
        "schema": "reverselab.bench.ablation.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "presets": names,
        "comparison": comparison,
        "runs": runs,
    }


def export_benchmark_pack(output_dir: Path, task_ids: list[str] | None = None) -> dict[str, Any]:
    """Materialize a clean external-agent benchmark workspace (zero ground-truth leakage)."""
    tasks = select_tasks(task_ids)
    written = materialize_benchmark_workspace(output_dir, [t.task_id for t in tasks])

    public_tasks = [t.public_spec() for t in tasks]
    tasks_path = output_dir / "tasks.json"
    tasks_content = (
        json.dumps(
            {
                "schema": BENCH_SCHEMA,
                "generated_at": datetime.now(UTC).isoformat(),
                "task_count": len(public_tasks),
                "tasks": public_tasks,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    template = {
        "schema": "reverselab.bench.submission.v1",
        "agent": "<agent-name-and-model>",
        "profile": "recommended",
        "submissions": {
            t.task_id: {
                "answers": {k: None for k in t.answer_schema},
                "evidence_ids": [],
                "tool_calls": [],
            }
            for t in tasks
        },
    }
    template_path = output_dir / "submission_template.json"
    template_content = json.dumps(template, ensure_ascii=False, indent=2) + "\n"
    for target, content in ((tasks_path, tasks_content), (template_path, template_content)):
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    return {
        "output_dir": str(output_dir.resolve()),
        "tasks_file": str(tasks_path.resolve()),
        "submission_template": str(template_path.resolve()),
        "task_count": len(tasks),
        "artifact_count": len(written),
    }


def grade_submissions(
    submissions_payload: dict[str, Any],
    *,
    task_ids: list[str] | None = None,
    profile_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Objectively grade an external agent's structured submissions against ReverseLab-Bench v1."""
    if not isinstance(submissions_payload, dict):
        raise ValueError("submissions_payload must be a JSON object")
    tasks = select_tasks(task_ids)
    raw_map = submissions_payload.get("submissions")
    if not isinstance(raw_map, dict):
        raw_map = submissions_payload
    agent_name = str(submissions_payload.get("agent") or "external-agent")
    use_slim = str(submissions_payload.get("profile") or "recommended").lower() != "all"

    counts = dict(DEFAULT_PROFILE_COUNTS)
    if profile_counts:
        counts.update(profile_counts)

    task_results: list[dict[str, Any]] = []
    for task in tasks:
        entry = raw_map.get(task.task_id)
        sub = entry if isinstance(entry, dict) else {"answers": {}, "evidence_ids": []}
        graded = grade_task_answer(task, sub)
        graded["profile"] = task.recommended_profile if use_slim else "all"
        graded["tool_count"] = counts.get(graded["profile"], counts["all"])
        task_results.append(graded)

    summary = _aggregate_metrics(
        task_results,
        tasks,
        use_slim_profiles=use_slim,
        profile_counts=counts,
    )
    return {
        "schema": "reverselab.bench.grade.v1",
        "bench_schema": BENCH_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(),
        "agent": agent_name,
        "summary": summary,
        "tasks": task_results,
    }




__all__ = [
    "ABLATION_PRESETS",
    "AblationPreset",
    "DEFAULT_PROFILE_COUNTS",
    "TOKENS_PER_TOOL_SCHEMA",
    "_aggregate_metrics",
    "_inspect_pe_dotnet_minimal",
    "_make_evidence_id",
    "_repo_root_default",
    "_solve_case_ledger_governance",
    "_solve_frida_hmac_trace",
    "_solve_reference_task",
    "_solve_summary_ioc_yara_sigma",
    "export_benchmark_pack",
    "grade_submissions",
    "render_ablation_markdown",
    "render_run_markdown",
    "run_ablation_suite",
    "run_benchmark",
]
