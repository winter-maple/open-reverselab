from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import load_script_module


public_release_check = load_script_module("scripts/misc/public_release_check.py", "public_release_check_test")
ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "misc" / "public_release_check.py"


def test_secret_patterns_detect_user_paths_and_tokens():
    samples = {
        "Windows user path": "log=C:" + r"\Users\alice\AppData\Local\tool.log",
        "escaped Windows user path": '"path": "C:' + r"\\Users\\alice\\tool.log" + '"',
        "Unix user path": "/" + "home/alice/.config/tool",
        "GitHub token": "ghp_" + "abcdefghijklmnopqrstuvwxyz123456",
    }

    for label, text in samples.items():
        assert public_release_check.SECRET_PATTERNS[label].search(text)


def test_text_extensions_include_public_config_formats():
    assert ".toml" in public_release_check.TEXT_EXTS
    assert ".yml" in public_release_check.TEXT_EXTS
    assert ".json" in public_release_check.TEXT_EXTS


def test_kb_derived_dumps_are_exempt_from_credential_heuristic():
    # The generated LLM dumps aggregate KB articles verbatim, so they inherit the
    # KB's synthetic credential snippets and must be exempt like kb/ itself.
    assert "docs/llms-full.txt" in public_release_check.KB_DERIVED_FILES
    assert "docs/llms.txt" in public_release_check.KB_DERIVED_FILES


def test_local_evidence_roots_allow_only_public_skeletons():
    allowed = [
        "cases/README.md",
        "cases/AI-USAGE.md",
        "cases/_templates/.gitkeep",
        "notes/windows/README.md",
        "reports/misc/.gitkeep",
    ]
    blocked = [
        "cases/demo/ai_manifest.json",
        "notes/windows/demo.md",
        "reports/windows/demo/final.md",
        "exports/ctf-website/demo/request.txt",
        "logs/mcp_server.log",
    ]

    for rel in allowed:
        assert public_release_check.is_allowed_public_skeleton(public_release_check.Path(rel))
    for rel in blocked:
        assert not public_release_check.is_allowed_public_skeleton(public_release_check.Path(rel))


# ── 后缀白名单盲区（修复前 .html / .bat / 无后缀源码等一律漏扫） ──


def test_previously_blind_extensions_are_now_scanned():
    """实测曾漏掉 115 个文本文件：67 个无后缀 + 11 个 .html + 7 个 .bat ..."""
    for suffix in (".html", ".bat", ".sh", ".css", ".svg", ".vue", ".mjs", ".patch", ".xml"):
        assert suffix in public_release_check.TEXT_EXTS, suffix


def test_sniff_text_accepts_text_and_rejects_binary(tmp_path):
    text_file = tmp_path / "payload"
    text_file.write_bytes(b".MODEL SMALL\n; local build note\n")

    binary_file = tmp_path / "blob"
    binary_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00")

    empty_file = tmp_path / "empty"
    empty_file.write_bytes(b"")

    assert public_release_check.sniff_text(text_file) is True
    assert public_release_check.sniff_text(binary_file) is False
    assert public_release_check.sniff_text(empty_file) is True


def test_gate_scans_extensionless_text_but_skips_binary(tmp_path):
    """端到端：无后缀文本里的用户路径必须被报出，二进制则不该误报。"""
    probe_dir = tmp_path / "pubcheck_probe"
    probe_dir.mkdir()

    # 违规路径在运行时拼接：源码里不能出现连续字面量，否则本测试文件自身
    # 会被门禁判失败（samples 字典里对同类样例也是这么拆的）。
    unix_leak = "/" + "home/alice/private/x.txt"

    leak = probe_dir / "notes"
    leak.write_text("backup at " + unix_leak + "\n", encoding="utf-8")

    blob = probe_dir / "blob"
    blob.write_bytes(b"\x00\x01\x02" + unix_leak.encode() + b"\x00")

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(
        "\n".join(p.relative_to(ROOT).as_posix() for p in (leak, blob)),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(GATE), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )

    assert proc.returncode == 1, proc.stderr
    failures = json.loads(proc.stdout)["failures"]
    joined = "\n".join(failures)
    assert leak.relative_to(ROOT).as_posix().replace("/", "\\") in joined or (
        leak.relative_to(ROOT).as_posix() in joined
    ), failures
    assert blob.relative_to(ROOT).as_posix() not in joined, failures


# ── 凭据赋值启发式：源码 vs 配置文件 ──


def test_code_exts_are_declared():
    for suffix in (".ts", ".tsx", ".vue", ".py", ".js", ".go", ".rs"):
        assert suffix in public_release_check.CODE_EXTS, suffix
    # 配置文件不属于源码：.env 的值通常不带引号，必须继续按裸赋值判定
    for suffix in (".env", ".json", ".yml", ".toml"):
        assert suffix not in public_release_check.CODE_EXTS, suffix


def test_credential_heuristic_splits_code_and_config(tmp_path):
    """源码里 `x = y` 是常态，裸赋值判定必然误报（desktop 的
    `this.apiKey = key;` 就被误判过）；但 .env 的无引号凭据不能漏。
    """
    probe = tmp_path / "cred_probe"
    probe.mkdir()

    benign_code = probe / "service.ts"
    benign_code.write_text("this.apiKey = key;\nconst t = config.token;\n", encoding="utf-8")

    # 硬编码密钥在运行时拼接，避免测试文件自身命中门禁规则
    literal = "sk-" + "abcdefghijklmnopqrstuvwxyz012345"
    leaks_code = probe / "hardcoded.ts"
    leaks_code.write_text('const apiKey = "' + literal + '";\n', encoding="utf-8")

    dotenv = probe / "creds.env"
    dotenv.write_text("API_TOKEN=" + "realsecretvalue123" + "\n", encoding="utf-8")

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(
        "\n".join(p.relative_to(ROOT).as_posix() for p in (benign_code, leaks_code, dotenv)),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(GATE), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    failures = json.loads(proc.stdout)["failures"]

    def flagged(path) -> bool:
        # 失败信息里的相对路径在 Windows 下用反斜杠，统一后再比对
        rel = path.relative_to(ROOT).as_posix()
        return any(rel in f.replace("\\", "/") for f in failures)

    assert not flagged(benign_code), failures
    assert flagged(leaks_code), failures
    assert flagged(dotenv), failures
