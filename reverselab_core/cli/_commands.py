"""Subcommand handlers for the `open-reverselab` zero-clone CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import uuid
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
from ..boards import KB_BOARDS, resolve_kb_board, resolve_kb_board_dirs
from ..case_ledger import (
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from ..kb_search import search_board_dir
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
        for key in (
            "format",
            "file_size",
            "sha256",
            "arch",
            "bits",
            "bundle_type",
            "is_pe",
            "is_rust",
            "is_electron",
            "is_go",
            "is_wasm",
            "is_pcap",
            "is_dex",
            "is_java",
            "is_spring_boot",
            "is_java_agent",
            "is_delivery_artifact",
            "risk_level",
            "has_macros",
            "lolbins",
            "main_class",
            "start_class",
            "spring_boot_version",
            "class_count",
            "sink_categories",
            "size",
            "architecture",
            "compiler_version",
            "module_path",
            "rustc_version",
            "rustc_commit",
            "strip_posture",
            "crate_count",
            "packet_count",
            "export_count",
            "overall_entropy",
            "signature_count",
            "target_type",
            "ipc_channel_count",
        ):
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
    try:
        before = json.loads(before_path.read_text(encoding="utf-8"))
        after = json.loads(after_path.read_text(encoding="utf-8"))
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("summary JSON root must be an object")
        diff = diff_static_summaries(before, after, max_items=args.max_items)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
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
        print(f"  [score={mod.get('relevance_score', 0)}] {mod['name']} ({', '.join(mod.get('reasons') or [])})")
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
        try:
            meta = export_benchmark_pack(Path(args.export_tasks), task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(meta)
        else:
            print(f"Exported {meta['task_count']} tasks to {meta['output_dir']}")
        return 0

    if args.grade is not None:
        try:
            payload = json.loads(Path(args.grade).read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("grade submission JSON root must be an object")
            report = grade_submissions(payload, task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(report)
        else:
            print(render_run_markdown(report), end="")
        return 0 if report["summary"]["pass_rate"] == 1.0 else 1

    if args.ablation:
        try:
            report = run_ablation_suite(task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(report)
        else:
            print(render_ablation_markdown(report), end="")
        full_rows = [r for r in report["comparison"] if r["preset"] == "full_reverselab"]
        return 0 if (not full_rows or full_rows[0]["pass_rate"] == 1.0) else 1

    try:
        report = run_benchmark(preset_name=args.preset, task_ids=task_ids)
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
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
        try:
            manifest = load_manifest(manifest_path)
            ensure_case_ledger(manifest)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    mutated = False
    mutation_detail: dict[str, Any] = {}
    attach_ev = str(getattr(args, "attach_evidence", "") or "").strip()
    if attach_ev:
        try:
            ev_res = attach_evidence(
                manifest,
                evidence_id=attach_ev,
                summary=str(getattr(args, "summary", "") or ""),
                operation=str(getattr(args, "operation", "") or "cli_attach"),
                source=str(getattr(args, "source", "") or "manual"),
                artifact_path=str(getattr(args, "artifact_path", "") or ""),
                target=str(getattr(args, "target", "") or ""),
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        mutated = True
        mutation_detail["attached_evidence"] = ev_res

    add_claim = bool(getattr(args, "add_claim", False))
    update_claim_id = str(getattr(args, "update_claim", "") or "").strip()
    if add_claim or update_claim_id:
        raw_ev_ids = str(getattr(args, "evidence_ids", "") or "")
        ev_id_list = [x.strip() for x in raw_ev_ids.split(",") if x.strip()]
        claim_kind = str(getattr(args, "kind", "") or "").strip().lower()
        if not claim_kind:
            if update_claim_id:
                in_unknowns = any(
                    isinstance(item, dict) and str(item.get("id", "")).strip() == update_claim_id
                    for item in (manifest.get("unknowns") or [])
                )
                in_hyps = any(
                    isinstance(item, dict) and str(item.get("id", "")).strip() == update_claim_id
                    for item in (manifest.get("hypotheses") or [])
                )
                if in_unknowns and not in_hyps:
                    claim_kind = "unknown"
                elif update_claim_id.lower().startswith("unk_"):
                    claim_kind = "unknown"
                else:
                    claim_kind = "hypothesis"
            else:
                claim_kind = "hypothesis"
        try:
            claim_res = upsert_claim(
                manifest,
                kind=claim_kind,
                action="update" if update_claim_id else "add",
                claim_id=update_claim_id,
                text=str(getattr(args, "text", "") or ""),
                scope=str(getattr(args, "scope", "") or ""),
                resolution=str(getattr(args, "resolution", "") or ""),
                status=str(getattr(args, "status", "") or ""),
                evidence_ids=ev_id_list or None,
                confidence=str(getattr(args, "confidence", "") or ""),
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        mutated = True
        mutation_detail["claim"] = claim_res
        if isinstance(claim_res.get("entry"), dict) and claim_res["entry"].get("id"):
            mutation_detail["claim_id"] = str(claim_res["entry"]["id"])

    if mutated:
        save_manifest(manifest_path, manifest)

    if args.report:
        print(render_case_report(manifest), end="")
        return 0
    summary = summarize_case_ledger(manifest)
    if args.json:
        _print_json({"manifest_path": str(manifest_path), **summary, **mutation_detail})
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
            include_findings=bool(getattr(args, "include_findings", False)),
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
        tmp = profile_file.with_name(f".{profile_file.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_text(canonical + "\n", encoding="utf-8")
            os.replace(tmp, profile_file)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        payload = {"active_profile": canonical, "profile_file": str(profile_file), "updated": True}
        if args.json:
            _print_json(payload)
        else:
            print(f"Set MCP profile to {canonical} ({profile_file})")
        return 0

    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        explicit_profile: str | None = None
        if args.root and args.root != ".":
            os.environ["REVERSELAB_ROOT"] = str(root)
            if not os.environ.get("REVERSELAB_MCP_PROFILE", "").strip():
                if profile_file.is_file():
                    explicit_profile = profile_file.read_text(encoding="utf-8", errors="replace").strip() or "all"
                else:
                    explicit_profile = "all"
        elif not prior_env_root and not has_workspace_markers(Path.cwd().resolve()):
            temp_ctx = tempfile.TemporaryDirectory(prefix="reverselab-profiles-")
            os.environ["REVERSELAB_ROOT"] = temp_ctx.name

        from reverselab_mcp.registry import profile_summary

        summary = profile_summary(profile=explicit_profile)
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


def _cmd_kb(args: argparse.Namespace) -> int:
    """Search KB attack-network indices (repo or bundled fallback) or list available boards."""
    root = Path(args.root).expanduser().resolve() if args.root else None
    board_dirs = resolve_kb_board_dirs(root)

    if args.list_boards:
        boards_info = []
        for board in KB_BOARDS:
            tech_dir = board_dirs.get(board)
            index_path = (tech_dir / "kb-index.json") if tech_dir is not None else None
            boards_info.append(
                {
                    "board": board,
                    "path": str(tech_dir) if tech_dir is not None else "",
                    "source": "bundled" if (tech_dir is not None and "_bundled_kb" in tech_dir.parts) else "repo",
                    "index_exists": bool(index_path and index_path.is_file()),
                }
            )
        if args.json:
            _print_json({"boards": boards_info})
        else:
            print(f"KB Boards ({len(boards_info)}):")
            for item in boards_info:
                status = "OK" if item["index_exists"] else "MISSING"
                print(f"  - {item['board']:14s} [{item['source']:7s} | {status}] {item['path']}")
        return 0

    query = (args.query or "").strip()
    if not query:
        print("error: query is required (or pass --list-boards)", file=sys.stderr)
        return 2

    board_filter = ""
    if args.board:
        try:
            resolved = resolve_kb_board(args.board)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not resolved or resolved not in KB_BOARDS:
            print(
                f"error: unknown KB board {args.board!r}; valid: {', '.join(KB_BOARDS)}",
                file=sys.stderr,
            )
            return 2
        board_filter = resolved
        target_boards = (resolved,)
    else:
        target_boards = KB_BOARDS

    all_hits: list[dict[str, Any]] = []
    for board in target_boards:
        tech_dir = board_dirs.get(board)
        if tech_dir is None or not tech_dir.is_dir():
            continue
        hits, _err = search_board_dir(query, board, tech_dir)
        for hit in hits:
            all_hits.append({**hit, "board": board})

    all_hits.sort(
        key=lambda item: (
            -int(item.get("score") or 0),
            -int(item.get("priority") or 0),
            item["board"],
            str(item.get("id") or ""),
        )
    )
    limit = max(1, int(args.limit))
    selected = all_hits[:limit]

    if args.json:
        _print_json(
            {
                "query": query,
                "board": board_filter or "all",
                "hit_count": len(selected),
                "hits": selected,
            }
        )
        return 0

    print(f"KB Search: {query!r} (board={board_filter or 'all'}, hits={len(selected)})")
    for hit in selected:
        files = ", ".join(str(f) for f in (hit.get("files") or [])[:2])
        print(f"  - [{int(hit.get('score') or 0):3d}] {hit['board']}/{hit.get('id', '')} {files}".rstrip())
    return 0
