#!/usr/bin/env python3
"""扫描仓库内 tracked markdown 文件的相对链接与锚点，找出死链并返回非零退出码。

只检查相对路径链接与同/跨文件标题锚点；外部 URL、协议相对链接和 VitePress 站内根路径跳过。
默认仅扫描 `git ls-files` 跟踪的 `.md` 文件（不穿透 NTFS Junction，也不误扫本地私有目录）；
在无 `.git` 的导出目录中退回到显式过滤、禁止穿透符号链接/Junction 的目录遍历。
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.winlinks import is_link_or_junction  # noqa: E402

SKIP_DIRS = frozenset({
    ".git",
    ".agents",
    ".claude",
    ".codex",
    ".pytest_cache",
    ".reasonix",
    ".reverselab-local",
    ".ruff_cache",
    ".serena",
    ".tmp",
    ".venv",
    ".worktrees",
    "__pycache__",
    "_archive",
    "cases",
    "dist",
    "exports",
    "lab",
    "logs",
    "node_modules",
    "notes",
    "patches",
    "projects",
    "reports",
    "samples",
    "src_ctf",
    "tmp",
    "work",
})

# 仓库内非源码工具目录（可能含大量外部二进制/上游快照）在非 git 遍历时跳过，仅保留 tools/skills
SKIP_TOOLS_SUBDIRS_EXCEPT = frozenset({"skills"})


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def tracked_files(root: Path = ROOT) -> set[str] | None:
    """返回 git tracked 文件相对路径集合；非 git 仓库根目录或调用失败返回 None。"""
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "-c", "core.quotePath=false", "ls-files"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return {p.replace("/", os.sep) for p in out.splitlines() if p}


def _safe_walk_files(root: Path) -> set[str]:
    """无 git 时的安全遍历：跳过私有/缓存目录并拒绝穿透符号链接与 NTFS Junction。"""
    collected: set[str] = set()
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(root_resolved)
        pruned: list[str] = []
        for name in dirnames:
            if name in SKIP_DIRS:
                continue
            if rel_dir.parts == ("tools",) and name not in SKIP_TOOLS_SUBDIRS_EXCEPT:
                continue
            child = current / name
            if is_link_or_junction(child):
                continue
            pruned.append(name)
        dirnames[:] = sorted(pruned)
        for fname in filenames:
            fpath = current / fname
            if is_link_or_junction(fpath):
                continue
            collected.add(str(fpath.relative_to(root_resolved)))
    return collected


def discover_files(root: Path = ROOT) -> set[str]:
    tracked = tracked_files(root)
    if tracked is not None:
        return tracked
    return _safe_walk_files(root)


def strip_code(text: str) -> str:
    """移除 fenced code block 和 inline code，避免正则/代码被误判为链接。"""
    text = re.sub(r"```.*?```", "\n", text, flags=re.S)
    text = re.sub(r"~~~.*?~~~", "\n", text, flags=re.S)
    text = re.sub(r"`[^`]*`", "`code`", text)
    return text


def github_slug(header: str) -> str:
    """近似 GitHub 锚点 slug：小写、去标点（保留连字符/空格/下划线/冒号/点）、空格转连字符。"""
    h = header.strip()
    h = re.sub(r"<[^>]+>", "", h)
    h = re.sub(r"`([^`]*)`", r"\1", h)
    h = re.sub(r"^#+\s*", "", h)
    h = h.lower()
    h = re.sub(r"[^\w\s\-:.]", "", h, flags=re.UNICODE)
    h = re.sub(r"\s+", " ", h)
    h = h.replace(" ", "-")
    h = h.strip("-")
    return h


def _extract_anchors(stripped_text: str) -> set[str]:
    anchors = {
        github_slug(line)
        for line in stripped_text.splitlines()
        if line.strip().startswith("#")
    }
    for m in re.finditer(r"""<a\b[^>]*\b(?:id|name)=["']([^"']+)["']""", stripped_text, re.I):
        anchors.add(m.group(1).strip().lower())
    return anchors


def collect_links(
    md_path: Path,
    files: set[str],
    dead: list[tuple[Path, str, str]],
    *,
    root: Path = ROOT,
    files_lower: set[str] | None = None,
) -> None:
    text = strip_code(md_path.read_text(encoding="utf-8", errors="replace"))
    inline = re.findall(r"\[[^\]]*\]\(([^)]+)\)", text)
    refdef = re.findall(r"^\[[^\]]+\]:\s*(\S+)", text, re.MULTILINE)
    links = inline + refdef
    base_dir = md_path.parent
    lower_index = files_lower if files_lower is not None else {f.lower() for f in files}
    is_site_doc = "site" in md_path.relative_to(root).parts[:1]

    for raw in links:
        url = raw.strip().strip("<>")
        if not url:
            continue
        if re.match(r"^(https?|ftp|mailto|tel|file|data|javascript):", url, re.I):
            continue
        if url.startswith("//") or url.startswith("#"):
            continue
        if is_site_doc and url.startswith("/"):
            continue  # VitePress 站内路由由 `vitepress build` 校验
        target = url.split("#")[0].split("?")[0].strip()
        if not target:
            continue
        if " " in target and "(" not in target:
            target = target.split()[0]
        resolved = os.path.normpath(os.path.join(str(base_dir), target.replace("/", os.sep)))
        rel = os.path.relpath(resolved, str(root))
        exists = (
            rel in files
            or rel.lower() in lower_index
            or os.path.isdir(resolved)
            or (os.path.exists(resolved) and os.path.isfile(resolved))
        )
        if not exists:
            dead.append((md_path, raw, target))


def collect_anchors(
    md_path: Path,
    files: set[str],
    dead: list[tuple[Path, str, str]],
    *,
    root: Path = ROOT,
    files_lower: set[str] | None = None,
) -> None:
    text = strip_code(md_path.read_text(encoding="utf-8", errors="replace"))
    base_dir = md_path.parent
    lower_index = files_lower if files_lower is not None else {f.lower() for f in files}
    own_anchors = _extract_anchors(text)

    for m in re.finditer(r"\[[^\]]*\]\(#([^)\s]+)\)", text):
        anchor = m.group(1)
        if anchor not in own_anchors and anchor.lower() not in own_anchors:
            dead.append((md_path, f"#{anchor}", f"<same-file> 缺少标题锚点 #{anchor}"))

    for m in re.finditer(r"\[[^\]]*\]\(([^)\s]+\.md)#([^)\s]+)\)", text):
        target, anchor = m.group(1), m.group(2)
        if re.match(r"^(https?|ftp):", target, re.I):
            continue
        resolved = os.path.normpath(os.path.join(str(base_dir), target.replace("/", os.sep)))
        rel = os.path.relpath(resolved, str(root))
        if rel not in files and rel.lower() not in lower_index:
            continue
        tpath = Path(resolved)
        if not tpath.exists():
            continue
        ttext = strip_code(tpath.read_text(encoding="utf-8", errors="replace"))
        target_anchors = _extract_anchors(ttext)
        if anchor not in target_anchors and anchor.lower() not in target_anchors:
            dead.append((md_path, f"{target}#{anchor}", f"{target} 缺少标题锚点 #{anchor}"))


def collect_refs(md_path: Path, files: set[str], dead: list[tuple[Path, str, str]]) -> None:
    """检查 [text][ref] 是否在文件内有 [ref]: 定义。"""
    del files
    text = strip_code(md_path.read_text(encoding="utf-8", errors="replace"))
    defined = set(re.findall(r"^\[([^\]]+)\]:\s*\S+", text, re.MULTILINE))
    used = set(re.findall(r"\[[^\]]*\]\[([^\]]+)\]", text))
    for ref in sorted(used - defined):
        dead.append((md_path, f"[ref:{ref}]", f"引用式链接未定义 [{ref}]"))


def scan_markdown_links(
    root: Path = ROOT,
    targets: list[str] | None = None,
) -> tuple[list[Path], list[tuple[Path, str, str]]]:
    files = discover_files(root)
    files_lower = {f.lower() for f in files}
    md_files = sorted(
        root / f
        for f in files
        if f.lower().endswith(".md") and not f.startswith(".git")
    )
    if targets:
        norm_targets = [p.strip().replace("/", os.sep) for p in targets if p.strip()]
        md_files = [
            f
            for f in md_files
            if any(
                str(f.relative_to(root)).startswith(t) or str(f).startswith(t)
                for t in norm_targets
            )
        ]

    dead: list[tuple[Path, str, str]] = []
    for f in md_files:
        if not f.exists():
            continue
        collect_links(f, files, dead, root=root, files_lower=files_lower)
        collect_anchors(f, files, dead, root=root, files_lower=files_lower)
        collect_refs(f, files, dead)
    return md_files, dead


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    targets = list(sys.argv[1:] if argv is None else argv)
    md_files, dead = scan_markdown_links(ROOT, targets)
    print(f"扫描 {len(md_files)} 个 markdown 文件，发现 {len(dead)} 个死链")
    if dead:
        print()
        for md, raw, target in dead:
            rel = os.path.relpath(md, ROOT).replace(os.sep, "/")
            print(f"{rel}  ->  [{raw}]  (解析目标: {target})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
