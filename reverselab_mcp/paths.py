from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from reverselab_core.winlinks import is_link_or_junction, safe_exists, safe_is_file

from .config import ALLOWED_ROOTS, AUDIT_DIR, AUDIT_LOG, DATA_ROOT, GENERATED_ROOTS, GHIDRA_EXPORTS_DIR, PATCHES_DIR, REVERSE_ROOT
from .errors import ToolError


def anchor_path(raw: str | Path) -> Path:
    """Expand `~` and anchor relative paths to `REVERSE_ROOT` instead of `os.getcwd()`."""
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = REVERSE_ROOT / candidate
    return candidate


def is_junction_path(path: Path) -> bool:
    """Return True if `path` itself is an NTFS junction or directory symlink."""
    return is_link_or_junction(path)


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        pass
    if DATA_ROOT is not None and safe_exists(DATA_ROOT):
        try:
            rel_to_repo = root.resolve().relative_to(REVERSE_ROOT.resolve())
            data_equiv = (DATA_ROOT / rel_to_repo).resolve()
            try:
                path.relative_to(data_equiv)
                return True
            except ValueError:
                path.resolve().relative_to(data_equiv)
                return True
        except (ValueError, OSError, RuntimeError):
            pass
    return False


def _safe_resolve(path: Path, *, strict: bool, label: str, display: str | Path | None = None) -> Path:
    """Resolve `path`, wrapping missing/permission/symlink-loop/OS/NUL failures as ToolError."""
    shown = path if display is None else display
    if "\x00" in str(path):
        raise ToolError(f"invalid {label} path containing NUL byte: {shown!r}")
    try:
        return path.resolve(strict=strict)
    except FileNotFoundError as exc:
        raise ToolError(f"{label} does not exist: {shown}") from exc
    except (PermissionError, RuntimeError, OSError, ValueError) as exc:
        raise ToolError(f"cannot resolve {label} path {shown}: {exc}") from exc


_PROTECTED_LEDGER_SUBDIRS: tuple[tuple[str, ...], ...] = (
    ("exports", "misc", "audit"),
    ("exports", "evidence"),
)


def check_not_protected_ledger_or_audit(resolved: Path, action: str) -> None:
    """Refuse mutating/deleting/forging protected audit logs or evidence ledger artifacts."""
    from .audit import audit_log_path
    from .evidence_ledger import EVIDENCE_DIR

    try:
        target = resolved.resolve()
    except (OSError, RuntimeError, ValueError):
        target = resolved

    roots: list[Path] = []
    for root in (REVERSE_ROOT, DATA_ROOT):
        if root is None:
            continue
        try:
            r = root.resolve()
        except (OSError, RuntimeError, ValueError):
            r = root
        if r not in roots:
            roots.append(r)

    protected_paths: list[Path] = [AUDIT_DIR, AUDIT_LOG, audit_log_path(), EVIDENCE_DIR]
    for root in roots:
        for rel_parts in _PROTECTED_LEDGER_SUBDIRS:
            protected_paths.append(root.joinpath(*rel_parts))

    for protected in protected_paths:
        try:
            prot_resolved = protected.resolve()
        except (OSError, RuntimeError, ValueError):
            prot_resolved = protected
        try:
            if target == prot_resolved or target.is_relative_to(prot_resolved):
                raise ToolError(
                    f"refusing to {action} protected audit/evidence path: {resolved}"
                )
            if action in {"delete", "move", "overwrite"} and prot_resolved.is_relative_to(target):
                raise ToolError(
                    f"refusing to {action} directory containing protected audit/evidence path "
                    f"({prot_resolved.name}): {resolved}"
                )
        except ValueError:
            continue


def validate_export_schema(
    data: dict[str, Any],
    accepted: frozenset[str],
    label: str,
    source: Any,
) -> str:
    """Fail-closed validation of optional `export_schema` field on versioned JSON artifacts.

    Only an *absent* key maps to `"legacy"`. Any present non-string, blank, or
    unrecognized value raises `ToolError`.
    """
    if "export_schema" not in data:
        return "legacy"
    raw = data.get("export_schema")
    if not isinstance(raw, str) or not raw.strip():
        raise ToolError(
            f"unknown {label} export schema {raw!r} in {source}; "
            f"must be a non-empty string in {sorted(accepted)}"
        )
    schema = raw.strip()
    if schema not in accepted:
        raise ToolError(
            f"unknown {label} export schema {schema!r} in {source}; "
            f"expected one of {sorted(accepted)}"
        )
    return schema


def _check_under_roots(resolved: Path, roots: list[Path], label: str) -> None:
    allowed = any(is_relative_to(resolved, root.resolve()) for root in roots)
    if not allowed:
        allowed_text = ", ".join(str(root) for root in roots)
        raise ToolError(f"{label} is outside allowed roots: {resolved}; allowed roots: {allowed_text}")


_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
)


def ensure_child_path(root: Path, *parts: str, label: str) -> Path:
    """Join untrusted path segments under root, rejecting escapes.

    `root / ".." / ".." / "evil"` resolves outside the tree but looks innocuous
    at the call site. Slugging the segment is not enough on its own — the caller
    may legitimately pass a value that slugs to something else — so this checks
    the resolved result against the root and refuses anything that climbed out.
    """
    for part in parts:
        if (
            not part
            or part != part.strip()
            or "/" in part
            or "\\" in part
            or "\x00" in part
            or ":" in part
            or part in {".", ".."}
        ):
            raise ToolError(f"{label} contains an invalid path segment: {part!r}")
        if part.split(".", 1)[0].lower() in _WINDOWS_RESERVED_NAMES:
            raise ToolError(f"{label} uses a reserved device name: {part!r}")
    candidate = _safe_resolve(root.joinpath(*parts), strict=False, label=label)
    if not is_relative_to(candidate, root.resolve()):
        raise ToolError(f"{label} escapes its root: {candidate}; root: {root}")
    return candidate


def _resolve_existing(path: str | Path, label: str) -> Path:
    """resolve(strict=True) but report a missing/unresolvable path as ToolError.

    The raw FileNotFoundError/PermissionError/RuntimeError escapes the documented
    ToolError contract; callers that catch ToolError (and tests) would miss it.
    """
    anchored = anchor_path(path)
    return _safe_resolve(anchored, strict=True, label=label, display=path)


def resolve_file(path: str) -> Path:
    if not path:
        raise ToolError("file path is required")

    preliminary = _safe_resolve(anchor_path(path), strict=False, label="file", display=path)
    _check_under_roots(preliminary, ALLOWED_ROOTS, "path")

    resolved = _resolve_existing(path, "file")
    _check_under_roots(resolved, ALLOWED_ROOTS, "path")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")

    return resolved


def resolve_target(path: str) -> Path:
    if not path:
        raise ToolError("target path is required")
    preliminary = _safe_resolve(anchor_path(path), strict=False, label="target", display=path)
    _check_under_roots(preliminary, ALLOWED_ROOTS, "path")

    resolved = _resolve_existing(path, "target")
    _check_under_roots(resolved, ALLOWED_ROOTS, "path")
    return resolved


def check_tool(path: Path, name: str) -> None:
    if not safe_exists(path):
        raise ToolError(f"{name} not found: {path}")


def ensure_under(path: Path, roots: list[Path], label: str) -> Path:
    resolved = _safe_resolve(anchor_path(path), strict=False, label=label, display=path)
    _check_under_roots(resolved, roots, label)
    return resolved


def resolve_patch_output(path: str) -> Path:
    if not path:
        raise ToolError("output path is required")
    resolved = _safe_resolve(anchor_path(path), strict=False, label="patch output", display=path)
    if not is_relative_to(resolved, PATCHES_DIR.resolve()):
        raise ToolError(f"patch output path is outside patches directory: {resolved}")
    if is_root_itself(resolved, [PATCHES_DIR]):
        raise ToolError(f"refusing to write patch output to patches root itself: {resolved}")
    return resolved


def is_root_itself(resolved: Path, roots: list[Path]) -> bool:
    """Return True if `resolved` equals any root or its DATA_ROOT equivalent."""
    try:
        rev_resolved = REVERSE_ROOT.resolve()
    except (OSError, RuntimeError):
        rev_resolved = REVERSE_ROOT
    has_data = DATA_ROOT is not None and safe_exists(DATA_ROOT)
    for root in roots:
        try:
            root_resolved = root.resolve()
        except (OSError, RuntimeError):
            continue
        if resolved == root_resolved:
            return True
        if has_data and DATA_ROOT is not None:
            try:
                rel_to_repo = root_resolved.relative_to(rev_resolved)
                if resolved == (DATA_ROOT / rel_to_repo).resolve():
                    return True
            except (ValueError, OSError, RuntimeError):
                pass
    return False


def resolve_existing_under(path: str | Path, roots: list[Path], label: str) -> Path:
    """Validate root boundary first (no existence oracle), then resolve(strict=True) as ToolError."""
    preliminary = _safe_resolve(anchor_path(path), strict=False, label=label, display=path)
    _check_under_roots(preliminary, roots, label)
    resolved = _resolve_existing(path, label)
    _check_under_roots(resolved, roots, label)
    return resolved


def resolve_generated_artifact(path: str) -> Path:
    if not path:
        raise ToolError("artifact path is required")
    preliminary = _safe_resolve(anchor_path(path), strict=False, label="artifact", display=path)
    _check_under_roots(preliminary, GENERATED_ROOTS, "artifact path")
    resolved = _resolve_existing(path, "artifact")
    _check_under_roots(resolved, GENERATED_ROOTS, "artifact path")
    if is_root_itself(resolved, GENERATED_ROOTS):
        raise ToolError(f"refusing to operate on generated root itself: {resolved}")
    return resolved


def _collect_summary_candidates(ghidra_dir: Path, ida_dir: Path) -> list[tuple[int, Path]]:
    discovered: list[tuple[int, Path]] = []
    for directory, pattern in (
        (ghidra_dir, "*-ghidra-summary.json"),
        (ida_dir, "*-ida-summary.json"),
    ):
        if not safe_exists(directory):
            continue
        try:
            matches = list(directory.glob(pattern))
        except OSError:
            continue
        for item in matches:
            try:
                st = item.stat()
            except OSError:
                continue
            discovered.append((st.st_mtime_ns, item))
    discovered.sort(key=lambda pair: (pair[0], pair[1].name), reverse=True)
    return discovered


def resolve_summary(summary_path: str = "") -> Path:
    from .static_config import IDA_EXPORTS_DIR

    allowed_summary_roots = [GHIDRA_EXPORTS_DIR.resolve(), IDA_EXPORTS_DIR.resolve()]
    if summary_path:
        preliminary = _safe_resolve(anchor_path(summary_path), strict=False, label="summary", display=summary_path)
        if not any(is_relative_to(preliminary, root) for root in allowed_summary_roots):
            raise ToolError(
                f"summary path is outside exports\\windows\\ghidra or exports\\windows\\ida: {preliminary}"
            )
        resolved = _resolve_existing(summary_path, "summary")
    else:
        candidates = _collect_summary_candidates(GHIDRA_EXPORTS_DIR, IDA_EXPORTS_DIR)
        resolved_candidate: Path | None = None
        for _mtime_ns, candidate in candidates:
            try:
                resolved_candidate = candidate.resolve(strict=True)
                break
            except OSError:
                continue
        if resolved_candidate is None:
            raise ToolError(f"no static summary found under: {GHIDRA_EXPORTS_DIR} or {IDA_EXPORTS_DIR}")
        resolved = resolved_candidate

    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".json":
        raise ToolError(f"not a JSON summary: {resolved}")
    if not any(is_relative_to(resolved, root) for root in allowed_summary_roots):
        raise ToolError(
            f"summary path is outside exports\\windows\\ghidra or exports\\windows\\ida: {resolved}"
        )
    return resolved


def resolve_executable(raw: str) -> str | None:
    """Resolve an explicit executable path or command name safely without triggering junction errors."""
    candidate = raw.strip()
    if not candidate:
        return None
    expanded = Path(candidate).expanduser()
    if expanded.is_absolute() or "/" in candidate or "\\" in candidate:
        if safe_is_file(expanded):
            return str(expanded)
        found = shutil.which(str(expanded))
        return found if found and safe_is_file(Path(found)) else None
    found = shutil.which(candidate)
    return found if found and safe_is_file(Path(found)) else None
