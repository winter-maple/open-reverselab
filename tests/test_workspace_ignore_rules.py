from __future__ import annotations

import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def is_ignored(path: str) -> bool:
    result = subprocess.run(
        ["git", "check-ignore", "--quiet", "--no-index", "--", path],
        cwd=ROOT,
        check=False,
    )
    return result.returncode == 0


def test_nested_generated_readmes_remain_ignored():
    assert is_ignored(
        "exports/apk-reverse/example/unknown/META-INF/README.md"
    )
    assert is_ignored(
        "patches/android/apk-builds/example/unknown/META-INF/README.md"
    )
    assert is_ignored("projects/ctf-website/example/source/README.md")
    assert is_ignored("reports/windows/example/README.md")


def test_public_skeletons_remain_visible_to_git():
    visible = [
        "exports/windows/README.md",
        "exports/_shared/unpack/carved/.gitkeep",
        "patches/android/.gitkeep",
        "projects/ctf-website/.gitkeep",
        "reports/windows/.gitkeep",
        "samples/_quarantine/README.md",
        "tools/android/jadx/README.md",
        "tools/ctf-website/bin/README.md",
    ]

    assert all(not is_ignored(path) for path in visible)


def test_ctf_tool_binaries_are_portably_ignored():
    assert is_ignored("tools/ctf-website/bin/nuclei.exe")
