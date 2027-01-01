"""Unified read-only metadata facade aggregating effects, profiles, annotations, and edges."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..artifact_edges import ARTIFACT_EDGES, ArtifactEdge, edges_from, edges_to
from ..effects import EFFECTS, annotation_flags, effect_flags, registered_tool_defs
from ..profiles import TOOL_PROFILES, VALID_PROFILES, profiles_for


@dataclass(frozen=True)
class ToolMetadata:
    """Aggregated contract metadata for one registered MCP tool."""

    name: str
    effects: frozenset[str]
    annotations: dict[str, bool]
    profiles: frozenset[str]
    consumes: tuple[ArtifactEdge, ...]
    produces: tuple[ArtifactEdge, ...]


def get_tool_metadata(name: str) -> ToolMetadata:
    """Return aggregated metadata for `name`; raises KeyError if undeclared."""
    return ToolMetadata(
        name=name,
        effects=effect_flags(name),
        annotations=annotation_flags(name),
        profiles=profiles_for(name),
        consumes=tuple(edges_to(name)),
        produces=tuple(edges_from(name)),
    )


def list_all_tool_metadata() -> dict[str, ToolMetadata]:
    """Return aggregated metadata keyed by tool name for every tool in `TOOL_PROFILES`."""
    return {name: get_tool_metadata(name) for name in sorted(TOOL_PROFILES)}


def validate_metadata_consistency(tools_dir: Path | None = None) -> dict[str, Any]:
    """Validate 1:1 consistency across `@_tool()` AST defs, EFFECTS, TOOL_PROFILES, and edges."""
    target_dir = tools_dir or (Path(__file__).resolve().parents[1] / "tools")
    tool_defs = registered_tool_defs(target_dir)
    registered = {tool for tool, _mod, _fn, _node in tool_defs}
    params_by_tool: dict[str, set[str]] = {
        tool: {a.arg for a in (*node.args.args, *node.args.kwonlyargs, *node.args.posonlyargs)}
        for tool, _mod, _fn, node in tool_defs
    }
    effect_keys = set(EFFECTS)
    profile_keys = set(TOOL_PROFILES)

    missing_effects = sorted(registered - effect_keys)
    extra_effects = sorted(effect_keys - registered)
    missing_profiles = sorted(registered - profile_keys)
    extra_profiles = sorted(profile_keys - registered)
    invalid_profiles: list[str] = []
    for tool_name, profs in sorted(TOOL_PROFILES.items()):
        if not profs or not (profs <= VALID_PROFILES):
            invalid_profiles.append(f"{tool_name}:{sorted(profs)}")
    dangling_edges: list[str] = []
    dangling_edge_params: list[str] = []
    incompatible_edge_formats: list[str] = []
    for edge in ARTIFACT_EDGES:
        if edge.from_tool not in registered:
            dangling_edges.append(f"from:{edge.from_tool}->{edge.to_tool}")
        if edge.to_tool not in registered:
            dangling_edges.append(f"to:{edge.from_tool}->{edge.to_tool}")
        elif edge.to_param not in params_by_tool.get(edge.to_tool, set()):
            dangling_edge_params.append(f"{edge.from_tool}->{edge.to_tool}.{edge.to_param}")
        if edge.format and edge.accepted_formats and edge.format not in edge.accepted_formats:
            incompatible_edge_formats.append(
                f"{edge.from_tool}->{edge.to_tool}: {edge.format!r} not in {sorted(edge.accepted_formats)}"
            )

    ok = not (
        missing_effects
        or extra_effects
        or missing_profiles
        or extra_profiles
        or invalid_profiles
        or dangling_edges
        or dangling_edge_params
        or incompatible_edge_formats
    )
    return {
        "ok": ok,
        "tool_count": len(registered),
        "missing_effects": missing_effects,
        "extra_effects": extra_effects,
        "missing_profiles": missing_profiles,
        "extra_profiles": extra_profiles,
        "invalid_profiles": invalid_profiles,
        "dangling_edges": dangling_edges,
        "dangling_edge_params": dangling_edge_params,
        "incompatible_edge_formats": incompatible_edge_formats,
    }
