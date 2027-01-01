"""Data models and schema constant for ReverseLab-Bench v1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

BENCH_SCHEMA = "reverselab.bench.v1"

DEFAULT_PROFILE_COUNTS: dict[str, int] = {
    "core": 10,
    "ctf": 29,
    "ops": 30,
    "pe": 60,
    "general": 64,
    "android": 66,
    "pe-full": 73,
    "android-full": 87,
    "all": 144,
}


@dataclass(frozen=True)
class AblationPreset:
    name: str
    description: str
    enable_native_adapters: bool = True
    enable_kb: bool = True
    enable_ledger_guard: bool = True
    use_slim_profiles: bool = True


@dataclass(frozen=True)
class BenchTask:
    task_id: str
    title: str
    domain: str
    tier: str  # L1 | L2 | L3 | L4
    recommended_profile: str  # core | ctf | android | pe | general
    requires_native_adapter: bool
    requires_kb: bool
    requires_ledger_guard: bool
    prompt: str
    artifact_files: tuple[str, ...]
    answer_schema: dict[str, str]
    ground_truth: dict[str, Any]

    def public_spec(self) -> dict[str, Any]:
        """Return agent-facing task spec without leaking ground-truth answers."""
        return {
            "task_id": self.task_id,
            "title": self.title,
            "domain": self.domain,
            "tier": self.tier,
            "recommended_profile": self.recommended_profile,
            "prompt": self.prompt,
            "artifact_files": list(self.artifact_files),
            "answer_schema": dict(self.answer_schema),
        }
