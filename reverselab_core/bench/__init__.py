"""ReverseLab-Bench v1: offline deterministic reverse-engineering benchmark & ablation harness."""

from __future__ import annotations

from .runner import (
    ABLATION_PRESETS,
    DEFAULT_PROFILE_COUNTS,
    TOKENS_PER_TOOL_SCHEMA,
    AblationPreset,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)
from .tasks import (
    BENCH_SCHEMA,
    BENCH_TASK_MAP,
    BENCH_TASKS,
    BenchTask,
    grade_task_answer,
    materialize_benchmark_workspace,
    select_tasks,
)

__all__ = [
    "ABLATION_PRESETS",
    "AblationPreset",
    "BENCH_SCHEMA",
    "BENCH_TASK_MAP",
    "BENCH_TASKS",
    "BenchTask",
    "DEFAULT_PROFILE_COUNTS",
    "TOKENS_PER_TOOL_SCHEMA",
    "export_benchmark_pack",
    "grade_submissions",
    "grade_task_answer",
    "materialize_benchmark_workspace",
    "render_ablation_markdown",
    "render_run_markdown",
    "run_ablation_suite",
    "run_benchmark",
    "select_tasks",
]
