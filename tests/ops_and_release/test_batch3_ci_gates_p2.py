"""Regression tests for Batch 3D (CI, Config, Audit Scripts & Test Quality P2)."""

from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path

import pytest
import yaml
from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]


def _load_kb_doc_audit():
    return load_script_module("scripts/misc/kb_doc_audit.py", "kb_doc_audit_b3_test")


def _load_check_doc_counts():
    return load_script_module("scripts/misc/check_doc_counts.py", "check_doc_counts_b3_test")


def _load_prepush_check():
    return load_script_module("scripts/misc/prepush_check.py", "prepush_check_b3_test")


# ── 1. PULL_REQUEST_TEMPLATE.md pyrefly command matches CI ──


def test_pr_template_pyrefly_command_matches_ci() -> None:
    tpl = (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
    assert "cd tools/skills/mcp/ReverseLabToolsMCP && uv run --locked pyrefly check" in tpl
    assert "cd tools/skills/mcp/ExaPoolMCP && uv run --locked pyrefly check" in tpl
    assert "pyrefly check tools/skills/mcp/ReverseLabToolsMCP" not in tpl


# ── 2. deploy-site.yml PR check verifies GitHub Pages sub-path + verify-links ──


def test_deploy_site_pr_job_verifies_subpath_and_root_links() -> None:
    deploy = yaml.safe_load((ROOT / ".github" / "workflows" / "deploy-site.yml").read_text(encoding="utf-8"))
    cf_steps = deploy["jobs"]["cloudflare-pages"]["steps"]

    subpath_idx: int | None = None
    root_idx: int | None = None
    deploy_idx: int | None = None
    for idx, step in enumerate(cf_steps):
        env = step.get("env") or {}
        run_cmd = str(step.get("run", ""))
        if env.get("VITEPRESS_BASE") == "/open-reverselab/" and "npm run build" in run_cmd:
            assert "verify-links" in run_cmd, "sub-path build step must run verify-links"
            subpath_idx = idx
        elif "VITEPRESS_BASE" not in env and "npm run build" in run_cmd:
            assert "verify-links" in run_cmd, "root build step must run verify-links"
            root_idx = idx
        if "wrangler-action" in str(step.get("uses", "")):
            deploy_idx = idx

    assert subpath_idx is not None, "cloudflare-pages job must verify VITEPRESS_BASE=/open-reverselab/ on PRs"
    assert root_idx is not None, "cloudflare-pages job must still build root base"
    assert deploy_idx is not None
    # Sub-path build must run BEFORE root build so site/.vitepress/dist stays root-based for Cloudflare Pages deploy
    assert subpath_idx < root_idx < deploy_idx


# ── 3. ExaPoolMCP wired into pyrefly across CI & prepush_check ──


def test_exapool_pyrefly_wired_across_workflows_and_prepush(monkeypatch: pytest.MonkeyPatch) -> None:
    release_check = yaml.safe_load((ROOT / ".github" / "workflows" / "release-check.yml").read_text(encoding="utf-8"))
    win_steps = release_check["jobs"]["windows-smoke"]["steps"]
    assert any(
        step.get("working-directory") == "tools/skills/mcp/ExaPoolMCP"
        and "uv run --locked pyrefly check" in str(step.get("run", ""))
        for step in win_steps
    ), "windows-smoke must run uv run --locked pyrefly check in ExaPoolMCP"

    linux_runs = "\n".join(str(s.get("run", "")) for s in release_check["jobs"]["linux-smoke"]["steps"])
    assert "(cd tools/skills/mcp/ExaPoolMCP && uv run --locked pyrefly check)" in linux_runs

    release_wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    verify_runs = "\n".join(str(s.get("run", "")) for s in release_wf["jobs"]["verify"]["steps"])
    assert "(cd tools/skills/mcp/ExaPoolMCP && uv run --locked pyrefly check)" in verify_runs

    prepush = _load_prepush_check()
    monkeypatch.setattr(prepush.shutil, "which", lambda exe: exe)
    checks = {name: (cmd, cwd) for name, cmd, cwd, _timeout in prepush.build_checks(skip_site=True)}
    assert "exapool pyrefly" in checks
    cmd, cwd = checks["exapool pyrefly"]
    assert cmd == ["uv", "run", "--locked", "pyrefly", "check"]
    assert Path(cwd) == ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP"


# ── 4. kb_doc_audit.py fails closed when reverselab_mcp cannot be loaded ──


def test_kb_doc_audit_fails_closed_when_mcp_import_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    audit_mod = _load_kb_doc_audit()

    # 1. _load_registered_mcp_tools itself must raise rather than silently returning frozenset()
    monkeypatch.setattr(audit_mod, "MCP_PKG_ROOT", tmp_path / "missing_mcp")
    with pytest.raises(FileNotFoundError):
        audit_mod._load_registered_mcp_tools()

    # 2. main() fails closed (exit 1 + mcp-registry-unavailable) without --allow-missing-mcp
    monkeypatch.setattr(audit_mod, "technique_files", lambda: [])
    monkeypatch.setattr(audit_mod, "attack_network_files", lambda: [])
    monkeypatch.setattr(
        audit_mod,
        "_load_registered_mcp_tools",
        lambda: (_ for _ in ()).throw(ImportError("simulated broken reverselab_mcp")),
    )

    rc = audit_mod.main([])
    captured = capsys.readouterr()
    assert rc == 1, captured.out
    payload = json.loads(captured.out)
    assert payload["failed"] == 1
    assert payload["failure_counts"].get("mcp-registry-unavailable") == 1
    assert "--allow-missing-mcp" in captured.err

    # 3. Explicit --allow-missing-mcp opts out cleanly
    rc_opt_out = audit_mod.main(["--allow-missing-mcp"])
    captured_opt_out = capsys.readouterr()
    assert rc_opt_out == 0, captured_opt_out.out
    payload_opt_out = json.loads(captured_opt_out.out)
    assert payload_opt_out["failed"] == 0


# ── 5. check_doc_counts.py 0-match guard + ISSUE_TEMPLATE/en-index/AI-USAGE coverage ──


def test_check_doc_counts_zero_match_guard_on_config_mts_and_new_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checker = _load_check_doc_counts()
    monkeypatch.setattr(checker, "ROOT", tmp_path)

    # Create minimal doc files with matching counts, EXCEPT config.mts has NO matching patterns
    files = {
        "site/index.md": "204 篇文章\n",
        "site/en/index.md": (
            "204 articles\n"
            "204 executable knowledge-base articles\n"
        ),
        "site/faq.md": "**204 篇深度技术文章**\n",
        "site/en/faq.md": "**204 in-depth technical articles**\n",
        "site/.vitepress/config.mts": "export default { title: 'no count here' }\n",
        ".github/ISSUE_TEMPLATE/config.yml": "about: Browse all 204 KB articles, 124 MCP tools, and setup guides.\n",
        "README.md": "**204 articles**\n204 articles, 5 boards\n",
        "README.zh.md": "**204 篇文章**\n204 篇文章，5 大板块\n",
        "USAGE.md": "`kb/` | 204 篇可执行知识库\n",
        "PRODUCT.md": "204 篇可执行知识库文章\n204 篇文章的可发现性\n",
    }
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    counts = {
        "articles": 204,
        "registry_tools": 38,
        "mcp_tools": 124,
        "profiles": {"core": 10, "ctf": 22, "all": 124},
        "per_board": {
            "ctf-website": {"categories": 25, "articles": 118},
            "apk-reverse": {"categories": 8, "articles": 24},
            "pe-reverse": {"categories": 10, "articles": 32},
            "general": {"categories": 11, "articles": 26},
            "windows": {"categories": 0, "articles": 4},
        },
    }

    failures: list[str] = []
    checker.check_global_article_counts(counts, failures)
    assert any(
        "site/.vitepress/config.mts" in f and "no claim matched" in f and "篇可执行知识库" in f
        for f in failures
    ), failures
    assert any(
        "site/.vitepress/config.mts" in f and "no claim matched" in f and "executable knowledge-base articles" in f
        for f in failures
    ), failures

    # Drift in ISSUE_TEMPLATE/config.yml, site/en/index.md:15, and AI-USAGE.md:11 must all be caught
    (tmp_path / "site" / ".vitepress" / "config.mts").write_text(
        "204 篇可执行知识库\n204 executable knowledge-base articles\n", encoding="utf-8"
    )
    (tmp_path / ".github" / "ISSUE_TEMPLATE" / "config.yml").write_text(
        "about: Browse all 199 KB articles, 120 MCP tools, and setup guides.\n", encoding="utf-8"
    )
    (tmp_path / "site" / "en" / "index.md").write_text(
        "204 articles\n199 executable knowledge-base articles\n", encoding="utf-8"
    )
    (tmp_path / "site" / "mcp-tools.md").write_text(
        "MCP 服务器另注册 124 个\n38 个受管外部工具\n", encoding="utf-8"
    )
    (tmp_path / "site" / "en" / "mcp-tools.md").write_text(
        "registers a separate set of 124 reverse_lab_tools\n38 managed external tools\n", encoding="utf-8"
    )
    (tmp_path / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP").mkdir(parents=True, exist_ok=True)
    (tmp_path / "tools" / "skills" / "mcp" / "ReverseLabToolsMCP" / "README.md").write_text(
        "`@_tool()` 共 124 个\n", encoding="utf-8"
    )
    (tmp_path / "docs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "docs" / "mcp-metadata-layer.md").write_text("的 124 个工具原本只广告\n", encoding="utf-8")
    (tmp_path / "AI-USAGE.md").write_text(
        "全部 124 个工具\n- `core`（9）/ `ctf`（22）/ `all`（120）。\n", encoding="utf-8"
    )
    (tmp_path / "scripts" / "misc").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "misc" / "gen_social_preview.py").write_text(
        "· 124 个 MCP 工具\n· 204 篇文章 ·\n", encoding="utf-8"
    )

    art_failures: list[str] = []
    checker.check_global_article_counts(counts, art_failures)
    assert any(".github/ISSUE_TEMPLATE/config.yml" in f and "199" in f for f in art_failures), art_failures
    assert any("site/en/index.md" in f and "199" in f for f in art_failures), art_failures

    tool_failures: list[str] = []
    checker.check_tool_counts(counts, tool_failures)
    assert any(".github/ISSUE_TEMPLATE/config.yml" in f and "120" in f for f in tool_failures), tool_failures
    assert any("AI-USAGE.md" in f and "120" in f for f in tool_failures), tool_failures
    assert any("AI-USAGE.md" in f and "core" in f and "9" in f for f in tool_failures), tool_failures

    # --fix must repair all three files cleanly
    modified = checker.fix_doc_counts(counts)
    assert ".github/ISSUE_TEMPLATE/config.yml" in modified
    assert "site/en/index.md" in modified
    assert "AI-USAGE.md" in modified

    recheck_art: list[str] = []
    recheck_tools: list[str] = []
    checker.check_global_article_counts(counts, recheck_art)
    checker.check_tool_counts(counts, recheck_tools)
    assert recheck_art == [], recheck_art
    assert recheck_tools == [], recheck_tools


# ── 6. .gitignore tmp/* preserves !tmp/.gitkeep & dependabot monitors root pyproject.toml ──


def test_gitignore_honors_tmp_gitkeep_and_ignores_tmp_files() -> None:
    lines = [ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert "tmp/" not in lines, ".gitignore must use `tmp/*`, not `tmp/`, so `!tmp/.gitkeep` works"
    assert "tmp/*" in lines
    assert "!tmp/.gitkeep" in lines

    gitkeep_proc = subprocess.run(
        ["git", "-C", str(ROOT), "check-ignore", "--no-index", "-v", "tmp/.gitkeep"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert "!tmp/.gitkeep" in gitkeep_proc.stdout, gitkeep_proc.stdout

    scratch_proc = subprocess.run(
        ["git", "-C", str(ROOT), "check-ignore", "--no-index", "-v", "tmp/scratch.txt"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert scratch_proc.returncode == 0 and "tmp/*" in scratch_proc.stdout, scratch_proc.stdout


def test_dependabot_monitors_root_pyproject_toml() -> None:
    dependabot = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {(u["package-ecosystem"], u["directory"]) for u in dependabot["updates"]}
    assert ("pip", "/") in ecosystems, f"dependabot missing root pyproject.toml monitoring: {ecosystems}"


# ── 7. Guard against skip-disguising bare `return` in cleaned test modules ──


def test_cleaned_test_modules_have_no_bare_return_skips() -> None:
    cleaned_files = (
        "tests/ops_and_release/test_av_deletion_watch.py",
        "tests/ops_and_release/test_install_git_hooks.py",
        "tests/mcp_server/test_mcp_path_boundaries.py",
        "tests/core/test_p1_path_junction_security.py",
        "tests/core/test_winlinks.py",
        "tests/ops_and_release/test_workspace_audit.py",
    )
    offenders: list[str] = []
    for rel in cleaned_files:
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test_"):
                continue
            # Inspect direct statements inside the test function (excluding nested helper defs)
            stack = list(node.body)
            while stack:
                stmt = stack.pop()
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(stmt, ast.Return) and stmt.value is None:
                    offenders.append(f"{rel}:{stmt.lineno} ({node.name})")
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.stmt):
                        stack.append(child)
    assert offenders == [], f"bare `return` disguising skip found in test functions: {offenders}"
