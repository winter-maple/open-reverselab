#!/usr/bin/env python3
"""CLI runner for ReverseLab-Bench v1 (offline synthetic RE benchmark & ablation harness).

Usage examples:
  python scripts/misc/run_bench.py                      # Run full_reverselab (18 tasks)
  python scripts/misc/run_bench.py --ablation           # Run 5-preset ablation comparison
  python scripts/misc/run_bench.py --export-tasks out/  # Materialize agent-facing task pack
  python scripts/misc/run_bench.py --grade subs.json    # Grade external agent submissions
  python scripts/misc/run_bench.py --list-tasks         # List all 18 benchmark tasks
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.bench import (  # noqa: E402
    ABLATION_PRESETS,
    BENCH_TASKS,
    DEFAULT_PROFILE_COUNTS,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)


def _discover_live_profile_counts() -> dict[str, int]:
    """Query live MCP profile counts if ReverseLabToolsMCP is importable; else fallback."""
    try:
        from reverselab_mcp.registry import profile_summary

        ps = profile_summary()
        profiles = ps.get("profiles") or {}
        counts = {
            name: int(meta["tool_count"])
            for name, meta in profiles.items()
            if isinstance(meta, dict) and "tool_count" in meta
        }
        if counts.get("all"):
            return counts
    except Exception:
        pass
    return dict(DEFAULT_PROFILE_COUNTS)


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _parse_csv(raw: str) -> list[str] | None:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    return items or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list-tasks", action="store_true", help="list all benchmark tasks and exit")
    parser.add_argument("--ablation", action="store_true", help="run the 5-preset ablation comparison suite")
    parser.add_argument(
        "--preset",
        default="full_reverselab",
        choices=sorted(ABLATION_PRESETS.keys()),
        help="ablation preset for single run (default: full_reverselab)",
    )
    parser.add_argument("--presets", default="", help="comma-separated presets for --ablation")
    parser.add_argument("--tasks", default="", help="comma-separated task IDs to run/export/grade")
    parser.add_argument("--export-tasks", type=Path, default=None, help="materialize agent-facing task pack into dir")
    parser.add_argument("--grade", type=Path, default=None, help="grade an external agent submissions JSON file")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON to stdout")
    parser.add_argument("--write-report", type=Path, default=None, help="write JSON report to path")
    parser.add_argument("--write-markdown", type=Path, default=None, help="write Markdown report to path")
    args = parser.parse_args(argv)

    task_ids = _parse_csv(args.tasks)

    if args.list_tasks:
        payload = [t.public_spec() for t in BENCH_TASKS]
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            for i, t in enumerate(BENCH_TASKS, 1):
                print(f"{i:2d}. {t.task_id:32s} [{t.domain:10s} | {t.tier} | profile={t.recommended_profile}] {t.title}")
        return 0

    if args.export_tasks is not None:
        meta = export_benchmark_pack(args.export_tasks, task_ids=task_ids)
        if args.json:
            print(json.dumps(meta, ensure_ascii=False, indent=2))
        else:
            print(
                f"Exported {meta['task_count']} tasks ({meta['artifact_count']} artifacts) to {meta['output_dir']}\n"
                f"  tasks:    {meta['tasks_file']}\n"
                f"  template: {meta['submission_template']}"
            )
        return 0

    profile_counts = _discover_live_profile_counts()

    if args.grade is not None:
        try:
            raw_sub = json.loads(args.grade.read_text(encoding="utf-8"))
            report = grade_submissions(raw_sub, task_ids=task_ids, profile_counts=profile_counts)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        md = render_run_markdown(report)
        exit_code = 0 if report["summary"]["pass_rate"] == 1.0 else 1
    elif args.ablation:
        preset_list = _parse_csv(args.presets)
        report = run_ablation_suite(
            preset_names=preset_list,
            task_ids=task_ids,
            repo_root=ROOT,
            profile_counts=profile_counts,
        )
        md = render_ablation_markdown(report)
        full_rows = [r for r in report["comparison"] if r["preset"] == "full_reverselab"]
        exit_code = 0 if (not full_rows or full_rows[0]["pass_rate"] == 1.0) else 1
    else:
        report = run_benchmark(
            preset_name=args.preset,
            task_ids=task_ids,
            repo_root=ROOT,
            profile_counts=profile_counts,
        )
        md = render_run_markdown(report)
        exit_code = 0 if report["summary"]["pass_rate"] == 1.0 else 1

    if args.write_report is not None:
        _atomic_write_text(args.write_report, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    if args.write_markdown is not None:
        _atomic_write_text(args.write_markdown, md)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(md, end="")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
