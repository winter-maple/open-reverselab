#!/usr/bin/env python3
"""Portable, no-popup health check for a ReverseLab checkout."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import warnings
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from reverselab_core.winlinks import is_junction as _is_junction  # noqa: E402
REQUIRED_DIRS = [
    "boards", "cases", "exports", "kb", "logs", "notes", "patches",
    "projects", "reports", "samples", "scripts", "templates", "tools", "tmp",
]
CORE_FILES = [
    "AGENTS.md", "AI-USAGE.md", ".mcp.json",
    "tools/ai-tool-registry.json", "tools/ai-tool-playbook.json",
    "scripts/misc/ai_context.py", "scripts/misc/ai_tool.py",
    "tools/skills/mcp/ReverseLabToolsMCP/pyproject.toml",
]
# tools/ 下默认是第三方工具安装（ghidra、Il2CppDumper、exploitdb 等），其中
# Ghidra Jython 脚本使用合法 Python 2 语法，不属于仓库代码，不做 Python 3 检查；
# 按版本号枚举安装目录（如 ghidra_12.1.2_PUBLIC）会随本机安装漂移失效。
# 仓库自有代码目录除外。
TOOLS_REPO_CODE_DIRS = {
    Path("tools/bin"),
    Path("tools/skills"),
    Path("tools/mitmproxy_capture"),
    Path("tools/proxy_pool"),
    Path("tools/proxy-pipeline"),
}
# Gitignored scratch is not repo code: work/ holds local RE output (decompiled
# Py2 fixtures, third-party clones), samples/ holds arbitrary study material
# (vendored repos, unpacked firmware, Py2 samples), and .worktrees/ is a
# checkout of ignored paths. All legitimately contain non-Python-3 sources.
# 此前只排除了单个目录，导致 samples/ 中 vendored 的 Python 2 样本脚本
# 让本地 healthcheck 长期 FAIL，而 CI 干净检出没有 samples/ 所以永远绿 ——
# 本地门禁比 CI 严且假红，是最容易被学会无视的那种告警。
GITIGNORED_SCRATCH_DIRS = {
    Path("work"),
    Path("samples"),
    Path(".worktrees"),
}


# uv 用 pyvenv.cfg 判断一个目录是不是 venv。文件一旦丢失，`uv run` 会静默
# 回退到裸解释器，MCP server 启动即 ModuleNotFoundError，而 `uv sync` 仍报
# "up to date"（它只校验 site-packages 里的 dist-info）—— 两个入口都不报警。
MCP_VENV = Path("tools/skills/mcp/ReverseLabToolsMCP/.venv")


def check_mcp_venv() -> list[str]:
    venv = ROOT / MCP_VENV
    if not venv.is_dir():
        # 没建 venv 是合法状态：首次运行前 / 用 --project 之外的解释器跑
        return []
    missing: list[str] = []
    if not (venv / "pyvenv.cfg").exists():
        missing.append("pyvenv.cfg")
    has_mcp = (venv / "Lib" / "site-packages" / "mcp").exists() or any(
        venv.glob("lib/python*/site-packages/mcp")
    )
    if not has_mcp:
        missing.append("Lib/site-packages/mcp" if os.name == "nt" else "lib/python*/site-packages/mcp")
    if not missing:
        return []
    return [
        f"broken MCP venv: {MCP_VENV} is missing {', '.join(missing)} "
        f"(uv falls back to a bare interpreter and reverse_lab_tools fails to start). "
        f"Fix: rename .venv aside, then `uv sync --project tools/skills/mcp/ReverseLabToolsMCP`."
    ]


def _is_under(rel_path: Path, root: Path) -> bool:
    return rel_path == root or root in rel_path.parents


def should_compile_python_file(rel_path: Path) -> bool:
    parts = set(rel_path.parts)
    if parts & {".git", ".venv", "venv", "node_modules"}:
        return False
    if any(_is_under(rel_path, root) for root in GITIGNORED_SCRATCH_DIRS):
        return False
    if rel_path.parts and rel_path.parts[0] == "tools":
        return any(_is_under(rel_path, root) for root in TOOLS_REPO_CODE_DIRS)
    return True




def _should_descend(rel_dir: Path) -> bool:
    if any(_is_under(rel_dir, scratch) for scratch in GITIGNORED_SCRATCH_DIRS):
        return False
    if rel_dir.parts and rel_dir.parts[0] == "tools":
        if rel_dir == Path("tools"):
            return True
        return any(
            _is_under(rel_dir, repo_dir) or _is_under(repo_dir, rel_dir)
            for repo_dir in TOOLS_REPO_CODE_DIRS
        )
    return True


def iter_python_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for d in dirnames:
            if d in {".git", ".venv", "venv", "node_modules"}:
                continue
            full_child = current / d
            if _is_junction(str(full_child)):
                continue
            rel_child = full_child.relative_to(root)
            if not _should_descend(rel_child):
                continue
            kept.append(d)
        dirnames[:] = kept
        for f in filenames:
            if f.endswith(".py"):
                yield current / f


def compile_python_file(path: Path) -> None:
    source = path.read_bytes()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        compile(source, str(path), "exec")


def skip_worktree_drift() -> list[str]:
    """List local-only edits hidden by `git update-index --skip-worktree`.

    Such files differ from the index while `git status` stays clean, so a
    `git checkout` / `reset --hard` can discard them without warning. This is a
    local advisory only: a fresh clone has no skip-worktree bits, so CI and
    other checkouts are unaffected.
    """
    try:
        listed = subprocess.check_output(
            ["git", "-c", "core.quotePath=false", "-C", str(ROOT), "ls-files", "-v"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        ).splitlines()
    except Exception:
        return []
    drifted: list[str] = []
    for line in listed:
        if not line.startswith("S "):
            continue
        rel = line[2:].strip()
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            indexed = subprocess.check_output(
                ["git", "-C", str(ROOT), "show", f":{rel}"],
                encoding="utf-8",
                errors="replace",
            )
        except Exception:
            continue
        # core.autocrlf can rewrite line endings on checkout; compare normalized.
        worktree = path.read_text(encoding="utf-8", errors="replace")
        if worktree.replace("\r\n", "\n") != indexed.replace("\r\n", "\n"):
            drifted.append(rel)
    return drifted


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict-tools", action="store_true", help="also require every registry tool")
    args = ap.parse_args()
    failures: list[str] = []
    advisories: list[str] = []

    for rel in REQUIRED_DIRS:
        if not (ROOT / rel).is_dir():
            failures.append(f"missing directory: {rel}/")
    for rel in CORE_FILES:
        if not (ROOT / rel).is_file():
            failures.append(f"missing core file: {rel}")

    for path in iter_python_files(ROOT):
        rel_path = path.relative_to(ROOT)
        if not should_compile_python_file(rel_path):
            continue
        try:
            compile_python_file(path)
        except Exception as exc:
            failures.append(f"python syntax: {rel_path}: {exc}")

    for rel in [".mcp.json", "tools/ai-tool-registry.json", "tools/ai-tool-playbook.json"]:
        try:
            parsed = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        except Exception as exc:
            failures.append(f"json parse: {rel}: {exc}")
        else:
            if not isinstance(parsed, dict):
                failures.append(f"json root must be object: {rel}")

    tool_result = None
    if args.strict_tools:
        tool_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/misc/ai_toolcheck.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        tool_result = tool_proc.returncode
        if tool_result:
            failures.append(f"strict tool availability check failed (exit={tool_result})")

    drifted = skip_worktree_drift()
    if drifted:
        advisories.append(
            "local-only edits hidden by skip-worktree (git never reports them; "
            "back up before checkout/reset): " + ", ".join(drifted)
        )

    failures.extend(check_mcp_venv())

    # AV 实时扫描删的是 gitignored 目录，git 不会报删除 —— 只在这里出声。
    # 没有基线时不自动建立（快照要遍历 36 万文件，不该塞进每次健康检查）。
    av_watch = ROOT / "scripts" / "misc" / "av_deletion_watch.py"
    if av_watch.is_file():
        try:
            proc = subprocess.run(
                [sys.executable, str(av_watch), "--check", "--no-update", "--limit", "10"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=900,
            )
            report = json.loads(proc.stdout)
            if isinstance(report, dict):
                if report.get("overall") == "SCAN-FAILED":
                    advisories.append(
                        f"AV deletion watch scan failed: {report.get('error', 'target unreachable')}. "
                        "Junctions or external storage may be offline."
                    )
                elif report.get("missing_count"):
                    advisories.append(
                        f"{report['missing_count']} file(s) disappeared from gitignored dirs "
                        f"(AV real-time scan is the known cause; git will not report these). "
                        f"Run scripts/misc/av_deletion_watch.py --check for the list."
                    )
        except Exception:
            # 健康检查不该因为这个可选检查而失败
            pass
    payload = {
        "root": str(ROOT),
        "overall": "PASS" if not failures else "FAIL",
        "strict_tools": args.strict_tools,
        "failures": failures,
        "advisories": advisories,
        "note": "External GUI/CLI tools are optional unless --strict-tools is used.",
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
