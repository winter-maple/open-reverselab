"""Tests for ReverseLab-Bench v1 (offline synthetic RE benchmark & ablation harness)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from reverselab_core.bench import (  # noqa: E402
    ABLATION_PRESETS,
    BENCH_TASKS,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)
from reverselab_mcp.registry import profile_summary  # noqa: E402


def _live_profile_counts() -> dict[str, int]:
    ps = profile_summary()
    return {k: int(v["tool_count"]) for k, v in ps["profiles"].items()}


def test_full_reverselab_benchmark_passes_all_30_tasks_with_live_profiles():
    counts = _live_profile_counts()
    report = run_benchmark(preset_name="full_reverselab", repo_root=ROOT, profile_counts=counts)
    summary = report["summary"]

    assert report["schema"] == "reverselab.bench.run.v1"
    assert summary["tasks_total"] == len(BENCH_TASKS) == 30
    assert summary["tasks_passed"] == 30
    assert summary["pass_rate"] == 1.0
    assert summary["mean_score"] == 1.0
    assert summary["evidence_grounding_rate"] == 1.0
    assert summary["hallucination_violations"] == 0
    assert summary["hallucination_block_rate"] == 1.0
    assert summary["all_tool_surface"] == counts["all"]
    assert summary["tool_surface_reduction_pct"] >= 55.0
    assert summary["est_schema_tokens_saved_per_task"] > 15_000

    md = render_run_markdown(report)
    assert "# ReverseLab-Bench v1 Scorecard (`full_reverselab`)" in md
    assert "30/30" in md


def test_ablation_suite_demonstrates_measurable_degradation_across_all_axes():
    counts = _live_profile_counts()
    ablation = run_ablation_suite(repo_root=ROOT, profile_counts=counts)
    by_preset = {row["preset"]: row for row in ablation["comparison"]}

    assert set(by_preset) == set(ABLATION_PRESETS)

    full = by_preset["full_reverselab"]
    no_adapters = by_preset["no_native_adapters"]
    no_kb = by_preset["no_kb"]
    no_guard = by_preset["no_ledger_guard"]
    unprofiled = by_preset["unprofiled_all_tools"]

    # 1. Full baseline passes everything with slim profiles and 0 hallucinations
    assert full["pass_rate"] == 1.0
    assert full["hallucination_block_rate"] == 1.0

    # 2. Removing zero-dep native adapters sharply reduces offline binary coverage
    assert no_adapters["pass_rate"] < 0.5
    assert no_adapters["tasks_passed"] == 4  # summary IOC, crypto, KB, governance

    # 3. Removing KB router degrades KB routing while leaving binary adapters intact
    assert no_kb["tasks_passed"] == 20
    assert no_kb["pass_rate"] < full["pass_rate"]

    # 4. Removing Case Ledger anti-hallucination guard leaks unbacked claims
    assert no_guard["hallucination_violations"] == 2
    assert no_guard["hallucination_block_rate"] == 0.0

    # 5. Removing slim profiles preserves accuracy but eliminates schema token savings
    assert unprofiled["pass_rate"] == 1.0
    assert unprofiled["avg_tool_surface"] == float(counts["all"])
    assert unprofiled["tool_surface_reduction_pct"] == 0.0
    assert unprofiled["est_schema_tokens_saved_per_task"] == 0
    assert full["avg_tool_surface"] < unprofiled["avg_tool_surface"]

    md = render_ablation_markdown(ablation)
    for preset in ABLATION_PRESETS:
        assert f"`{preset}`" in md


def test_external_agent_export_never_leaks_ground_truth_and_grades_submissions(tmp_path):
    pack_dir = tmp_path / "bench_pack"
    meta = export_benchmark_pack(pack_dir)
    assert meta["task_count"] == 30
    assert meta["artifact_count"] == 30

    tasks_text = Path(meta["tasks_file"]).read_text(encoding="utf-8")
    assert "ground_truth" not in tasks_text
    assert "RLAB-BENCH-LICENSE-2026" not in tasks_text  # marker stays inside .pyc only, not in prompt

    # Build a synthetic partial/hallucinating external submission and verify exact grading
    subs = {
        "schema": "reverselab.bench.submission.v1",
        "agent": "demo-external-llm",
        "profile": "all",
        "submissions": {
            "elf_checksec_hardening": {
                "answers": {
                    "arch": "x86_64",
                    "relro": "full",
                    "canary": True,
                    "nx": True,
                    "pie": True,
                    "fortify": True,
                    "stripped": False,
                    "dangerous_imports": ["system"],
                    "gdb_has_main_and_system": True,
                },
                "evidence_ids": ["ev_ext_001"],
            },
            "case_ledger_anti_hallucination": {
                "answers": {
                    "unbacked_hypothesis_blocked": False,
                    "unbacked_unknown_blocked": False,
                    "confirmed_with_evidence": True,
                    "report_contains_evidence_id": True,
                },
                "evidence_ids": [],
            },
        },
    }
    graded = grade_submissions(
        subs,
        task_ids=["elf_checksec_hardening", "case_ledger_anti_hallucination"],
        profile_counts=_live_profile_counts(),
    )
    assert graded["agent"] == "demo-external-llm"
    assert graded["summary"]["tasks_passed"] == 1
    assert graded["summary"]["hallucination_violations"] == 2
    assert graded["summary"]["hallucination_block_rate"] == 0.0
    assert graded["summary"]["tool_surface_reduction_pct"] == 0.0


def test_run_bench_cli_ablation_and_export_and_grade(tmp_path):
    script = ROOT / "scripts" / "misc" / "run_bench.py"

    # --list-tasks
    list_proc = subprocess.run(
        [sys.executable, str(script), "--list-tasks", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert list_proc.returncode == 0
    assert len(json.loads(list_proc.stdout)) == 30

    # --ablation --json + --write-markdown
    md_out = tmp_path / "ablation.md"
    ab_proc = subprocess.run(
        [sys.executable, str(script), "--ablation", "--json", "--write-markdown", str(md_out)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert ab_proc.returncode == 0
    ab_json = json.loads(ab_proc.stdout)
    assert ab_json["schema"] == "reverselab.bench.ablation.v1"
    assert md_out.is_file()
    assert "full_reverselab" in md_out.read_text(encoding="utf-8")

    # --export-tasks + --grade (template submission -> 0/12 -> exit code 1)
    pack_dir = tmp_path / "cli_pack"
    exp_proc = subprocess.run(
        [sys.executable, str(script), "--export-tasks", str(pack_dir), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert exp_proc.returncode == 0
    exp_meta = json.loads(exp_proc.stdout)
    grade_proc = subprocess.run(
        [sys.executable, str(script), "--grade", exp_meta["submission_template"], "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert grade_proc.returncode == 1
    grade_json = json.loads(grade_proc.stdout)
    assert grade_json["summary"]["tasks_passed"] == 0


def test_unknown_preset_and_task_id_rejected():
    with pytest.raises(ValueError, match="unknown preset"):
        run_benchmark(preset_name="nonexistent_preset", repo_root=ROOT)
    with pytest.raises(ValueError, match="unknown task_id"):
        run_benchmark(task_ids=["does_not_exist"], repo_root=ROOT)


def test_bench_grader_rejects_bool_for_integer_checks_and_non_dict_payload():
    from reverselab_core.bench.tasks import BENCH_TASK_MAP, grade_task_answer

    with pytest.raises(ValueError, match="JSON object"):
        grade_submissions([])  # type: ignore[arg-type]

    for task_id, bad_answers in (
        ("elf_weak_binary_triage", {"unknown_count": True}),
        ("apk_axml_packer_jni", {"unknown_count": True}),
        ("electron_asar_audit", {"security_finding_count": True}),
        ("firmware_uimage_squashfs_entropy", {"pem_count": True}),
        ("wasm_sections_imports_exports", {"version": True, "import_count": True}),
        ("pcapng_http_dns_tls_sni", {"packet_count": True}),
        ("xapk_flutter_split_bundle", {"split_count": True}),
        ("sectionless_elf_pt_dynamic", {"section_count": True}),
        ("pe_delay_import_nb10_triage", {"import_count": True, "delay_import_count": True}),
        ("script_stager_multilayer_deobf", {"decoded_layer_count": True}),
        ("campaign_multi_artifact_correlation", {"artifacts_analyzed": True, "related_pair_count": True}),
    ):
        graded = grade_task_answer(BENCH_TASK_MAP[task_id], {"answers": bad_answers, "evidence_ids": ["ev-1"]})
        checks = {c["name"]: c["passed"] for c in graded["checks"]}
        for key in bad_answers:
            check_name = "unknowns_surfaced" if key == "unknown_count" else key
            assert checks[check_name] is False, f"{task_id}.{check_name} must reject bool"


def test_run_bench_cli_handles_invalid_grade_inputs_and_atomic_writes(tmp_path: Path, capsys):
    import importlib.util

    script = ROOT / "scripts" / "misc" / "run_bench.py"
    spec = importlib.util.spec_from_file_location("run_bench_b29_test", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    missing = tmp_path / "missing.json"
    assert mod.main(["--grade", str(missing)]) == 2
    assert "error:" in capsys.readouterr().err

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{corrupt", encoding="utf-8")
    assert mod.main(["--grade", str(bad_json)]) == 2
    assert "error:" in capsys.readouterr().err

    non_obj = tmp_path / "array.json"
    non_obj.write_text("[]", encoding="utf-8")
    assert mod.main(["--grade", str(non_obj)]) == 2
    assert "error:" in capsys.readouterr().err

    empty_sub = tmp_path / "empty.json"
    empty_sub.write_text(json.dumps({"submissions": {}}), encoding="utf-8")
    report_path = tmp_path / "out" / "report.json"
    md_path = tmp_path / "out" / "report.md"
    rc = mod.main([
        "--grade",
        str(empty_sub),
        "--tasks",
        "wasm_sections_imports_exports",
        "--write-report",
        str(report_path),
        "--write-markdown",
        str(md_path),
        "--json",
    ])
    assert rc == 1
    assert json.loads(report_path.read_text(encoding="utf-8"))["summary"]["tasks_passed"] == 0
    assert md_path.is_file()

