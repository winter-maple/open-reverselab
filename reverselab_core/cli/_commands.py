"""Subcommand handlers for the `open-reverselab` zero-clone CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..bench import (
    BENCH_TASKS,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)
from ..case_ledger import (
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
)
from ..manifest import build_base_manifest, load_manifest, save_manifest
from ..plugins import (
    discover_adapter_plugins,
    discover_mcp_tool_plugins,
    inspect_with_adapter,
)
from ..re_loop import run_autonomous_re_loop
from ..summary_diff import diff_static_summaries
from ..workspace import has_workspace_markers


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        result = inspect_with_adapter(
            args.path,
            adapter_name=args.adapter,
            include_entry_points=not args.no_plugins,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        _print_json(result)
        return 0

    print(f"Adapter: {result['adapter']} ({result['source']}, version={result['version']})")
    print(f"Target:  {result['path']}")
    findings = result["findings"]
    if isinstance(findings, dict):
        for key in ("sha256", "arch", "bits", "bundle_type", "is_electron", "is_go"):
            if key in findings:
                print(f"  {key}: {findings[key]}")
        if isinstance(findings.get("checksec"), dict):
            print(f"  checksec: {findings['checksec']}")
        if isinstance(findings.get("manifest"), dict) and findings["manifest"].get("package"):
            print(f"  package: {findings['manifest']['package']}")
        unknowns = findings.get("unknowns")
        if isinstance(unknowns, list) and unknowns:
            print(f"  unknowns: {len(unknowns)}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    before_path = Path(args.before).expanduser().resolve()
    after_path = Path(args.after).expanduser().resolve()
    if not before_path.is_file() or not after_path.is_file():
        print("error: both before and after summary JSON files must exist", file=sys.stderr)
        return 2
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))
    diff = diff_static_summaries(before, after, max_items=args.max_items)
    if args.json:
        _print_json(diff)
        return 0

    counts = diff["counts"]
    print(
        f"Static Summary Diff: +{counts['added_functions']} added, "
        f"-{counts['removed_functions']} removed, "
        f"~{counts['modified_functions']} modified, "
        f"={counts['unchanged_functions']} unchanged"
    )
    for mod in (diff.get("modified_functions") or [])[:10]:
        print(f"  [score={mod['score']}] {mod['name']} ({', '.join(mod.get('reasons') or [])})")
    return 0


def _cmd_plugins(args: argparse.Namespace) -> int:
    adapters = discover_adapter_plugins()
    mcp_plugins = discover_mcp_tool_plugins()
    payload = {
        "api_version": adapters["api_version"],
        "adapters": adapters["loaded"],
        "adapter_errors": adapters["errors"],
        "mcp_tools": [
            {k: v for k, v in item.items() if k != "entry_point"}
            for item in mcp_plugins["plugins"]
        ],
        "mcp_tool_errors": mcp_plugins["errors"],
    }
    if args.json:
        _print_json(payload)
        return 0

    print(f"Open-ReverseLab Plugin Registry (API v{payload['api_version']})")
    print(f"\nAdapters ({len(payload['adapters'])}):")
    for item in payload["adapters"]:
        fmts = ", ".join(item["formats"]) or "(magic)"
        print(f"  - {item['name']:16s} [{item['source']}] formats={fmts} — {item['description']}")
    if payload["adapter_errors"]:
        print(f"\nAdapter load errors ({len(payload['adapter_errors'])}):")
        for err in payload["adapter_errors"]:
            print(f"  ! {err['entry_point']}: {err['error']}")
    print(f"\nOpt-in MCP Tool Plugins ({len(payload['mcp_tools'])}):")
    if not payload["mcp_tools"]:
        print("  (none installed; register under [project.entry-points.'reverselab.mcp_tools'])")
    else:
        for item in payload["mcp_tools"]:
            print(f"  - {item['name']:16s} -> {item['value']} ({item['distribution']} {item['version']})")
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    task_ids = [t.strip() for t in args.tasks.split(",") if t.strip()] or None
    if args.list_tasks:
        if args.json:
            _print_json([t.public_spec() for t in BENCH_TASKS])
        else:
            for i, t in enumerate(BENCH_TASKS, 1):
                print(f"{i:2d}. {t.task_id:32s} [{t.domain:10s} | {t.tier}] {t.title}")
        return 0

    if args.export_tasks is not None:
        meta = export_benchmark_pack(Path(args.export_tasks), task_ids=task_ids)
        if args.json:
            _print_json(meta)
        else:
            print(f"Exported {meta['task_count']} tasks to {meta['output_dir']}")
        return 0

    if args.grade is not None:
        payload = json.loads(Path(args.grade).read_text(encoding="utf-8"))
        report = grade_submissions(payload, task_ids=task_ids)
        if args.json:
            _print_json(report)
        else:
            print(render_run_markdown(report), end="")
        return 0 if report["summary"]["pass_rate"] == 1.0 else 1

    if args.ablation:
        report = run_ablation_suite(task_ids=task_ids)
        if args.json:
            _print_json(report)
        else:
            print(render_ablation_markdown(report), end="")
        full_rows = [r for r in report["comparison"] if r["preset"] == "full_reverselab"]
        return 0 if (not full_rows or full_rows[0]["pass_rate"] == 1.0) else 1

    report = run_benchmark(preset_name=args.preset, task_ids=task_ids)
    if args.json:
        _print_json(report)
    else:
        print(render_run_markdown(report), end="")
    return 0 if report["summary"]["pass_rate"] == 1.0 else 1


def _cmd_case(args: argparse.Namespace) -> int:
    try:
        slug = normalize_case_slug(args.slug)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    root = Path(args.root).expanduser().resolve()
    manifest_path = root / "cases" / slug / "ai_manifest.json"
    if not manifest_path.is_file():
        if not args.create:
            print(f"error: case manifest not found: {manifest_path} (pass --create to initialize)", file=sys.stderr)
            return 2
        manifest = build_base_manifest(
            board=args.board,
            case=slug,
            name=slug,
            slug=slug,
            paths={"case_dir": f"cases/{slug}", "manifest": f"cases/{slug}/ai_manifest.json"},
            target={"sample": args.target},
        )
        save_manifest(manifest_path, manifest)
    else:
        manifest = load_manifest(manifest_path)
        ensure_case_ledger(manifest)

    if args.report:
        print(render_case_report(manifest), end="")
        return 0
    summary = summarize_case_ledger(manifest)
    if args.json:
        _print_json({"manifest_path": str(manifest_path), **summary})
    else:
        print(f"Case: {slug} ({manifest_path})")
        print(f"  counts: {summary['counts']}")
    return 0


def _cmd_auto(args: argparse.Namespace) -> int:
    adapters = [a.strip() for a in args.adapters.split(",") if a.strip()] or None
    try:
        result = run_autonomous_re_loop(
            args.path,
            workspace_root=Path(args.root).expanduser().resolve(),
            case_slug=args.case,
            adapters=adapters,
            write_report=not args.no_report,
            include_entry_points=not args.no_plugins,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        _print_json(result)
        return 0

    print(f"Autonomous RE Loop [{result['status']}] case={result['case']} board={result['board']}")
    print(f"  Target:   {result['target']}")
    print(f"  Adapters: {', '.join(r['adapter'] + ':' + r['status'] for r in result['adapter_runs'])}")
    print(f"  Evidence: {len(result['evidence_ids'])} attached | KB hits: {len(result['kb_hits'])}")
    print(f"  Manifest: {result['manifest_path']}")
    if result["report_path"]:
        print(f"  Report:   {result['report_path']}")
    if result["next_actions"]:
        print("  Next Actions:")
        for act in result["next_actions"][:6]:
            print(f"    - {act}")
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    """Delegate to packaged `reverselab_mcp.server`."""
    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.root:
            os.environ["REVERSELAB_ROOT"] = str(Path(args.root).expanduser().resolve())
        elif args.list_profiles and not prior_env_root:
            if not has_workspace_markers(Path.cwd().resolve()) and not any(
                has_workspace_markers(p) for p in Path(__file__).resolve().parents
            ):
                temp_ctx = tempfile.TemporaryDirectory(prefix="reverselab-profiles-")
                os.environ["REVERSELAB_ROOT"] = temp_ctx.name

        try:
            from reverselab_mcp import server as mcp_server
        except ImportError as exc:
            print(
                "MCP server dependencies are not installed in this environment.\n"
                "Install with the `mcp` extra or run from the ReverseLabToolsMCP uv project:\n"
                "  uvx --from 'open-reverselab[mcp]' open-reverselab mcp --profile core\n"
                f"Details: {exc}",
                file=sys.stderr,
            )
            return 2

        forwarded: list[str] = []
        if args.profile:
            forwarded.extend(["--profile", args.profile])
        if args.list_profiles:
            forwarded.append("--list-profiles")
        if args.enable_plugins:
            forwarded.append("--enable-plugins")
        try:
            mcp_server.main(forwarded)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 0
        except ImportError as exc:
            print(
                "MCP server runtime dependencies are missing (install the `mcp` extra):\n"
                "  uvx --from 'open-reverselab[mcp]' open-reverselab mcp --profile core\n"
                f"Details: {exc}",
                file=sys.stderr,
            )
            return 2
        return 0
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
        if args.root or temp_ctx is not None:
            if prior_env_root is None:
                os.environ.pop("REVERSELAB_ROOT", None)
            else:
                os.environ["REVERSELAB_ROOT"] = prior_env_root


def _cmd_profile(args: argparse.Namespace) -> int:
    """List or persist the active local MCP tool profile under `.reverselab-local/mcp-profile`."""
    from reverselab_mcp.profiles import VALID_PROFILES, normalize_profile

    root = Path(args.root).expanduser().resolve()
    profile_file = root / ".reverselab-local" / "mcp-profile"

    if args.set_profile:
        canonical = normalize_profile(args.set_profile)
        if canonical != "all" and canonical not in VALID_PROFILES:
            valid_list = ", ".join([*sorted(VALID_PROFILES), "all"])
            print(f"error: unknown profile {args.set_profile!r}; valid: {valid_list}", file=sys.stderr)
            return 2
        profile_file.parent.mkdir(parents=True, exist_ok=True)
        profile_file.write_text(canonical + "\n", encoding="utf-8")
        payload = {"active_profile": canonical, "profile_file": str(profile_file), "updated": True}
        if args.json:
            _print_json(payload)
        else:
            print(f"Set MCP profile to {canonical} ({profile_file})")
        return 0

    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.root and args.root != ".":
            os.environ["REVERSELAB_ROOT"] = str(root)
        elif not prior_env_root and not has_workspace_markers(Path.cwd().resolve()):
            temp_ctx = tempfile.TemporaryDirectory(prefix="reverselab-profiles-")
            os.environ["REVERSELAB_ROOT"] = temp_ctx.name

        from reverselab_mcp.registry import profile_summary

        summary = profile_summary()
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
        if (args.root and args.root != ".") or temp_ctx is not None:
            if prior_env_root is None:
                os.environ.pop("REVERSELAB_ROOT", None)
            else:
                os.environ["REVERSELAB_ROOT"] = prior_env_root

    if args.json:
        _print_json(summary)
        return 0
    print(f"Active MCP Profile: {summary['active_profile']} ({summary['active_tool_count']}/{summary['total_tool_count']} tools)")
    for name, meta in summary["profiles"].items():
        print(f"  - {name:12s} {meta['tool_count']:3d} tools (-{meta['reduction_pct']:4.1f}%) — {meta['description']}")
    return 0
