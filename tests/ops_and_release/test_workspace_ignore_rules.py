from __future__ import annotations

import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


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


def test_mcp_generated_script_outputs_are_ignored():
    """MCP 生成的 x64dbg / Procmon / Frida / 解密复现脚本落在 scripts/ 下，
    内容含样本名与机器绝对路径（public_release_check 会拦），必须忽略；
    只保留 .gitkeep 让骨架可见。"""
    generated = [
        "scripts/windows/debug/sample.exe-x64dbg-breakpoints.txt",
        "scripts/windows/procmon/sample.exe-procmon-filters.csv",
        "scripts/frida/windows/sample.exe-crypto-unpack.js",
        "scripts/crypto_replay/sample_replay.py",
    ]
    assert all(is_ignored(path) for path in generated), [
        p for p in generated if not is_ignored(p)
    ]

    skeletons = [
        "scripts/windows/debug/.gitkeep",
        "scripts/windows/procmon/.gitkeep",
        "scripts/frida/.gitkeep",
        "scripts/crypto_replay/.gitkeep",
    ]
    assert all(not is_ignored(path) for path in skeletons), [
        p for p in skeletons if is_ignored(p)
    ]


def test_proxy_pool_local_files_ignored_and_examples_visible():
    ignored = [
        "tools/proxy_pool/proxies.local.txt",
        "tools/proxy_pool/proxy_sources.json",
        "tools/proxy_pool/pool_state.json",
    ]
    assert all(is_ignored(path) for path in ignored), [
        p for p in ignored if not is_ignored(p)
    ]

    visible = [
        "tools/proxy_pool/proxies.example.txt",
        "tools/proxy_pool/proxy_sources.example.json",
    ]
    assert all(not is_ignored(path) for path in visible), [
        p for p in visible if is_ignored(p)
    ]


def test_sensitive_local_files_and_thirdparty_readmes_are_ignored():
    ignored = [
        "tools/skills/mcp/ExaPoolMCP/keys.json",
        ".venv/pyvenv.cfg",
        ".agents/plugins/local.json",
        "tools/common/thirdparty-tool/README.md",
        "reports/private-target/README.md",
        "samples/thirdparty-repo/README.md",
    ]
    assert all(is_ignored(path) for path in ignored), [
        p for p in ignored if not is_ignored(p)
    ]

    visible = [
        "tools/common/README.md",
        "tools/common/venvs/.gitkeep",
        "samples/_quarantine/README.md",
        "samples/unpacked/README.md",
        "reports/windows/.gitkeep",
    ]
    assert all(not is_ignored(path) for path in visible), [
        p for p in visible if is_ignored(p)
    ]
