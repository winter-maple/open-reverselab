from __future__ import annotations

from pathlib import Path

from .config import ALLOWED_ROOTS, DATA_ROOT, GENERATED_ROOTS, GHIDRA_EXPORTS_DIR, PATCHES_DIR, REVERSE_ROOT
from .errors import ToolError


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        pass
    if DATA_ROOT is not None and DATA_ROOT.exists():
        try:
            rel_to_repo = root.resolve().relative_to(REVERSE_ROOT.resolve())
            data_equiv = (DATA_ROOT / rel_to_repo).resolve()
            try:
                path.relative_to(data_equiv)
                return True
            except ValueError:
                path.resolve().relative_to(data_equiv)
                return True
        except ValueError:
            pass
    return False


def ensure_child_path(root: Path, *parts: str, label: str) -> Path:
    """Join untrusted path segments under root, rejecting escapes.

    `root / ".." / ".." / "evil"` resolves outside the tree but looks innocuous
    at the call site. Slugging the segment is not enough on its own — the caller
    may legitimately pass a value that slugs to something else — so this checks
    the resolved result against the root and refuses anything that climbed out.
    """
    for part in parts:
        if not part or part != part.strip() or "/" in part or "\\" in part or part in {".", ".."}:
            raise ToolError(f"{label} contains an invalid path segment: {part!r}")
    candidate = root.joinpath(*parts).resolve()
    if not is_relative_to(candidate, root.resolve()):
        raise ToolError(f"{label} escapes its root: {candidate}; root: {root}")
    return candidate


def _resolve_existing(path: Path, label: str) -> Path:
    """resolve(strict=True) but report a missing path as ToolError.

    The raw FileNotFoundError escapes the documented ToolError contract; callers
    that catch ToolError (and tests) would miss it.
    """
    try:
        return path.expanduser().resolve(strict=True)
    except FileNotFoundError as exc:
        raise ToolError(f"{label} does not exist: {path}") from exc


def resolve_file(path: str) -> Path:
    if not path:
        raise ToolError("file path is required")

    resolved = _resolve_existing(Path(path), "file")
    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")

    allowed = any(is_relative_to(resolved, root.resolve()) for root in ALLOWED_ROOTS)
    if not allowed:
        allowed_text = ", ".join(str(root) for root in ALLOWED_ROOTS)
        raise ToolError(f"path is outside allowed roots: {resolved}; allowed roots: {allowed_text}")

    return resolved
def resolve_target(path: str) -> Path:
    if not path:
        raise ToolError("target path is required")
    resolved = _resolve_existing(Path(path), "target")
    allowed = any(is_relative_to(resolved, root.resolve()) for root in ALLOWED_ROOTS)
    if not allowed:
        allowed_text = ", ".join(str(root) for root in ALLOWED_ROOTS)
        raise ToolError(f"path is outside allowed roots: {resolved}; allowed roots: {allowed_text}")
    return resolved



def check_tool(path: Path, name: str) -> None:
    if not path.exists():
        raise ToolError(f"{name} not found: {path}")


def ensure_under(path: Path, roots: list[Path], label: str) -> Path:
    resolved = path.expanduser().resolve()
    allowed = any(is_relative_to(resolved, root.resolve()) for root in roots)
    if not allowed:
        allowed_text = ", ".join(str(root) for root in roots)
        raise ToolError(f"{label} is outside allowed roots: {resolved}; allowed roots: {allowed_text}")
    return resolved


def resolve_patch_output(path: str) -> Path:
    if not path:
        raise ToolError("output path is required")
    resolved = Path(path).expanduser().resolve()
    if not is_relative_to(resolved, PATCHES_DIR.resolve()):
        raise ToolError(f"patch output path is outside patches directory: {resolved}")
    return resolved


def resolve_generated_artifact(path: str) -> Path:
    if not path:
        raise ToolError("artifact path is required")
    resolved = _resolve_existing(Path(path), "artifact")
    ensure_under(resolved, GENERATED_ROOTS, "artifact path")
    for root in GENERATED_ROOTS:
        if resolved == root.resolve():
            raise ToolError(f"refusing to operate on generated root itself: {resolved}")
    return resolved


def resolve_summary(summary_path: str = "") -> Path:
    if summary_path:
        resolved = _resolve_existing(Path(summary_path), "summary")
    else:
        candidates = sorted(
            GHIDRA_EXPORTS_DIR.glob("*-ghidra-summary.json"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        )
        if not candidates:
            raise ToolError(f"no Ghidra summary found under: {GHIDRA_EXPORTS_DIR}")
        resolved = candidates[0].resolve(strict=True)

    if not resolved.is_file():
        raise ToolError(f"not a file: {resolved}")
    if resolved.suffix.lower() != ".json":
        raise ToolError(f"not a JSON summary: {resolved}")
    if not is_relative_to(resolved, GHIDRA_EXPORTS_DIR.resolve()):
        raise ToolError(f"summary path is outside exports\\windows\\ghidra: {resolved}")
    return resolved
