"""Zero-clone CLI entrypoint for `open-reverselab` (`uvx open-reverselab ...`).

Provides instant access to built-in and `entry_points`-discovered format adapters,
static summary diffing, Case Investigation Ledger management, ReverseLab-Bench v1,
and optional MCP server launch without cloning the full repository.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from .bench import (
    ABLATION_PRESETS,
    BENCH_TASKS,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)
from .case_ledger import (
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
)
from .manifest import build_base_manifest, load_manifest, save_manifest
from .plugins import (
    discover_adapter_plugins,
    discover_mcp_tool_plugins,
    inspect_with_adapter,
)
from .re_loop import run_autonomous_re_loop
from .summary_diff import diff_static_summaries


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


def _has_workspace_markers(start: Path) -> bool:
    return any((p / "AGENTS.md").exists() and (p / ".mcp.json").exists() for p in (start, *start.parents))


def _cmd_mcp(args: argparse.Namespace) -> int:
    """Delegate to packaged `reverselab_mcp.server` (with source-checkout fallback)."""
    repo_mcp_dir = Path(__file__).resolve().parents[1] / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP"
    if repo_mcp_dir.is_dir() and str(repo_mcp_dir) not in sys.path:
        sys.path.insert(0, str(repo_mcp_dir))

    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.root:
            os.environ["REVERSELAB_ROOT"] = str(Path(args.root).expanduser().resolve())
        elif args.list_profiles and not prior_env_root:
            if not _has_workspace_markers(Path.cwd().resolve()) and not _has_workspace_markers(Path(__file__).resolve().parent):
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="open-reverselab",
        description="Open-ReverseLab zero-clone CLI: native binary adapters, static diff, bench, case ledger & MCP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="inspect APK/ELF/PE/Mach-O/Rust/Firmware/Python/Electron/Go or plugin-supported binary")
    p_ins.add_argument("path", help="path to binary/archive")
    p_ins.add_argument("--adapter", default="", help="explicit adapter name (auto-detected if omitted)")
    p_ins.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters")
    p_ins.add_argument("--json", action="store_true", help="emit JSON output")
    p_ins.set_defaults(func=_cmd_inspect)

    p_diff = sub.add_parser("diff", help="diff two isomorphic IDA/Ghidra static summary JSON files")
    p_diff.add_argument("before", help="baseline static summary JSON")
    p_diff.add_argument("after", help="updated/patched static summary JSON")
    p_diff.add_argument("--max-items", type=int, default=100, help="maximum entries per category")
    p_diff.add_argument("--json", action="store_true", help="emit JSON output")
    p_diff.set_defaults(func=_cmd_diff)

    p_plg = sub.add_parser("plugins", help="list built-in and entry_points-discovered plugins")
    p_plg.add_argument("--json", action="store_true", help="emit JSON output")
    p_plg.set_defaults(func=_cmd_plugins)

    p_bench = sub.add_parser("bench", help="run ReverseLab-Bench v1 offline synthetic RE benchmark")
    p_bench.add_argument("--ablation", action="store_true", help="run all 5 ablation presets")
    p_bench.add_argument("--preset", default="full_reverselab", choices=sorted(ABLATION_PRESETS.keys()))
    p_bench.add_argument("--tasks", default="", help="comma-separated task IDs")
    p_bench.add_argument("--list-tasks", action="store_true", help="list benchmark tasks")
    p_bench.add_argument("--export-tasks", default=None, help="export clean agent-facing benchmark pack")
    p_bench.add_argument("--grade", default=None, help="grade an external agent submissions JSON file")
    p_bench.add_argument("--json", action="store_true", help="emit JSON output")
    p_bench.set_defaults(func=_cmd_bench)

    p_case = sub.add_parser("case", help="inspect, initialize, or render a Case Investigation Ledger")
    p_case.add_argument("slug", help="case slug (e.g. demo-case)")
    p_case.add_argument("--root", default=".", help="workspace root containing cases/")
    p_case.add_argument("--board", default="general", help="board name when creating a new case")
    p_case.add_argument("--target", default="", help="target sample label when creating a new case")
    p_case.add_argument("--create", action="store_true", help="create case manifest if missing")
    p_case.add_argument("--report", action="store_true", help="render Markdown provenance report")
    p_case.add_argument("--json", action="store_true", help="emit JSON output")
    p_case.set_defaults(func=_cmd_case)

    p_auto = sub.add_parser("auto", help="run zero-dependency Autonomous RE Loop on any binary/archive/firmware")
    p_auto.add_argument("path", help="path to sample binary/APK/IPA/Mach-O/ELF/PE/ASAR/firmware")
    p_auto.add_argument("--case", default="", help="explicit case slug (auto-derived from filename if omitted)")
    p_auto.add_argument("--root", default=".", help="workspace root for cases/ and reports/")
    p_auto.add_argument("--adapters", default="", help="optional comma-separated adapter override")
    p_auto.add_argument("--no-report", action="store_true", help="skip writing Markdown provenance report")
    p_auto.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters")
    p_auto.add_argument("--json", action="store_true", help="emit JSON output")
    p_auto.set_defaults(func=_cmd_auto)

    p_mcp = sub.add_parser("mcp", help="start reverse_lab_tools MCP server (requires mcp extra)")
    p_mcp.add_argument("--root", default="", help="workspace root for REVERSELAB_ROOT allowlist")
    p_mcp.add_argument("--profile", default=None, help="MCP tool profile (core, pe, android, ctf, general, all)")
    p_mcp.add_argument("--list-profiles", action="store_true", help="list MCP profiles as JSON and exit")
    p_mcp.add_argument("--enable-plugins", action="store_true", help="load opt-in reverselab.mcp_tools plugins")
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
