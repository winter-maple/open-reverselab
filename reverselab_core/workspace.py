"""Single source of truth for ReverseLab workspace root discovery and directory layout."""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


def has_workspace_markers(candidate: Path) -> bool:
    """Return True when `candidate` looks like a ReverseLab checkout root."""
    return (candidate / "AGENTS.md").exists() and (candidate / ".mcp.json").exists()


def is_linked_worktree(root: Path) -> bool:
    """Return True when `root` is a linked git worktree (`.git` is a file, not a directory)."""
    return (root / ".git").is_file()


def discover_workspace_root(
    *,
    env_var: str = "REVERSELAB_ROOT",
    search_starts: Iterable[Path] = (),
    structural_fallback: Path | None = None,
) -> tuple[Path, bool]:
    """Locate the ReverseLab workspace root fail-closed.

    Returns ``(root_path, overridden_by_env)``.
    Raises ``RuntimeError`` when no ancestor contains both ``AGENTS.md`` and ``.mcp.json``
    and the optional ``structural_fallback`` lacks ``.mcp.json``.
    """
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return Path(env_val).expanduser().resolve(), True

    starts: list[Path] = [Path(s).resolve() for s in search_starts]
    for start in starts:
        for parent in (start, *start.parents):
            if has_workspace_markers(parent):
                return parent, False

    cwd = Path.cwd().resolve()
    for parent in (cwd, *cwd.parents):
        if has_workspace_markers(parent):
            return parent, False

    if structural_fallback is not None:
        fallback = structural_fallback.resolve()
        if (fallback / ".mcp.json").exists():
            return fallback, False

    searched_desc = ", ".join(str(s) for s in (*starts, cwd))
    fallback_desc = str(structural_fallback.resolve()) if structural_fallback is not None else "<none>"
    raise RuntimeError(
        "cannot locate the ReverseLab workspace root: no ancestor of "
        f"{searched_desc} contains both AGENTS.md and .mcp.json, and the "
        f"structural fallback {fallback_desc} has no .mcp.json. "
        f"Refusing to start with an unbounded file whitelist — set the "
        f"{env_var} environment variable (or pass --root) to the workspace root instead."
    )


@dataclass(frozen=True)
class WorkspacePaths:
    """Pure-Path directory layout derived from a workspace root (zero disk scans)."""

    root: Path
    tools_dir: Path
    tools_common_dir: Path
    tools_windows_dir: Path
    tools_android_dir: Path
    standalone_rizin_root: Path
    die_root: Path
    procmon_root: Path
    exports_root: Path
    exports_triage_dir: Path
    audit_dir: Path
    audit_log: Path
    ghidra_exports_dir: Path
    ghidra_projects_dir: Path
    ghidra_script_dir: Path
    patches_dir: Path
    projects_dir: Path
    reports_dir: Path
    samples_dir: Path
    sample_quarantine_dir: Path
    procmon_exports_dir: Path
    ioc_exports_dir: Path
    yara_exports_dir: Path
    sigma_exports_dir: Path
    android_exports_dir: Path
    debug_scripts_dir: Path
    procmon_filters_dir: Path
    scripts_dir: Path
    notes_dir: Path

    @classmethod
    def from_root(cls, root: Path) -> WorkspacePaths:
        resolved = root.resolve()
        tools_dir = resolved / "tools"
        tools_windows_dir = tools_dir / "windows"
        exports_root = resolved / "exports"
        audit_dir = exports_root / "misc" / "audit"
        projects_dir = resolved / "projects"
        scripts_dir = resolved / "scripts"
        samples_dir = resolved / "samples"
        return cls(
            root=resolved,
            tools_dir=tools_dir,
            tools_common_dir=tools_dir / "common",
            tools_windows_dir=tools_windows_dir,
            tools_android_dir=tools_dir / "android",
            standalone_rizin_root=tools_windows_dir / "rizin",
            die_root=tools_windows_dir / "die",
            procmon_root=tools_windows_dir / "ProcessMonitor",
            exports_root=exports_root,
            exports_triage_dir=exports_root / "windows" / "triage",
            audit_dir=audit_dir,
            audit_log=audit_dir / "reverse_lab_tools_audit.jsonl",
            ghidra_exports_dir=exports_root / "windows" / "ghidra",
            ghidra_projects_dir=projects_dir / "windows" / "ghidra-headless",
            ghidra_script_dir=scripts_dir / "_shared" / "ghidra",
            patches_dir=resolved / "patches",
            projects_dir=projects_dir,
            reports_dir=resolved / "reports",
            samples_dir=samples_dir,
            sample_quarantine_dir=samples_dir / "_quarantine",
            procmon_exports_dir=exports_root / "windows" / "procmon",
            ioc_exports_dir=exports_root / "windows" / "iocs",
            yara_exports_dir=exports_root / "windows" / "yara",
            sigma_exports_dir=exports_root / "windows" / "sigma",
            android_exports_dir=exports_root / "android",
            debug_scripts_dir=scripts_dir / "windows" / "debug",
            procmon_filters_dir=scripts_dir / "windows" / "procmon",
            scripts_dir=scripts_dir,
            notes_dir=resolved / "notes",
        )

    @property
    def generated_roots(self) -> list[Path]:
        return [
            self.exports_root,
            self.patches_dir,
            self.projects_dir,
            self.reports_dir,
        ]
