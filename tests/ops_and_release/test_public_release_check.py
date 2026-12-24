from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import load_script_module

pytestmark = pytest.mark.slow


public_release_check = load_script_module("scripts/misc/public_release_check.py", "public_release_check_test")
ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "misc" / "public_release_check.py"


def test_secret_patterns_detect_user_paths_and_tokens():
    samples = {
        "Windows user path": "log=C:" + r"\Users\alice\AppData\Local\tool.log",
        "escaped Windows user path": '"path": "C:' + r"\\Users\\alice\\tool.log" + '"',
        "forward-slash Windows user path": "log=C:/" + "Users/alice/tool.log",
        "Unix user path": "/" + "home/alice/.config/tool",
        "GitHub token": "ghp_" + "abcdefghijklmnopqrstuvwxyz123456",
        "GitHub fine-grained token": "github_pat_" + "11ABCDEF0123456789_abcdefghijklmnop",
        "Google API key": "AIza" + "SyA1234567890abcdefghijklmnopqrstuv",
        "Slack token": "xoxb-" + "1234567890-abcdefghij",
        "HuggingFace token": "hf_" + "abcdefghijklmnopqrstuvwxyz123456",
        "private key": "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
    }

    for label, text in samples.items():
        assert public_release_check.SECRET_PATTERNS[label].search(text), label


def test_text_extensions_include_public_config_formats():
    assert ".toml" in public_release_check.TEXT_EXTS
    assert ".yml" in public_release_check.TEXT_EXTS
    assert ".json" in public_release_check.TEXT_EXTS


def test_kb_derived_dumps_are_exempt_from_credential_heuristic():
    # The generated LLM dumps aggregate KB articles verbatim, so they inherit the
    # KB's synthetic credential snippets and must be exempt like kb/ itself.
    assert "site/public/llms-full.txt" in public_release_check.KB_DERIVED_FILES
    assert "site/public/llms.txt" in public_release_check.KB_DERIVED_FILES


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
        "cases/demo/README.md",
        "notes/windows/demo.md",
        "notes/windows/demo/README.md",
        "reports/windows/demo/final.md",
        "reports/private-target/README.md",
        "exports/ctf-website/demo/request.txt",
        "logs/mcp_server.log",
        "work/private/note.txt",
    ]

    for rel in allowed:
        assert public_release_check.is_allowed_public_skeleton(public_release_check.Path(rel))
    for rel in blocked:
        assert not public_release_check.is_allowed_public_skeleton(public_release_check.Path(rel))


# ── junction 清单隐私边界：data 条目（私有 case/export 目录名索引）不得进被跟踪的 scripts/*.json ──


def test_junction_manifest_guard_unit():
    manifest_shape = [
        {"link": "tools/android/jadx", "base": "tools", "target_rel": "android/jadx"},
        {"link": "cases/2026-99-99-private-case", "base": "data", "target_rel": "cases/2026-99-99-private-case"},
    ]
    scripts_probe = public_release_check.ROOT / "scripts" / "_probe_manifest.json"
    assert public_release_check.junction_manifest_failures(scripts_probe, manifest_shape)
    assert public_release_check.junction_manifest_failures(scripts_probe, manifest_shape[:1]) == []
    # dict-shaped json (package.json etc.) and non-scripts paths never fire
    assert public_release_check.junction_manifest_failures(scripts_probe, {"base": "data"}) == []
    elsewhere = public_release_check.ROOT / "exports" / "_probe_manifest.json"
    assert public_release_check.junction_manifest_failures(elsewhere, manifest_shape) == []


def test_gate_blocks_junction_manifest_data_entries(tmp_path):
    """端到端：被扫描清单里出现带 data 条目的 junction manifest 必须让门禁 FAIL。"""
    probe = tmp_path / "scripts" / "misc" / "_gate_probe_manifest.json"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe_payload = json.dumps(
        [
            {"link": "tools/android/jadx", "base": "tools", "target_rel": "android/jadx"},
            {"link": "cases/2026-99-99-private-case-name", "base": "data", "target_rel": "cases/2026-99-99-private-case-name"},
        ],
        ensure_ascii=False,
        indent=2,
    )
    probe.write_text(probe_payload, encoding="utf-8")
    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(probe.relative_to(tmp_path).as_posix() + "\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    assert any("junction manifest data entries" in f for f in failures), failures


def test_gate_allows_tracked_tools_skeleton(tmp_path):
    """工具骨架（无 data 条目）必须能过门禁。"""
    skeleton = ROOT / "scripts" / "misc" / "junctions_manifest.tools.json"
    assert skeleton.is_file()
    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(skeleton.relative_to(ROOT).as_posix() + "\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout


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
        "\n".join(p.relative_to(tmp_path).as_posix() for p in (leak, blob)),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )

    assert proc.returncode == 1, proc.stderr
    failures = json.loads(proc.stdout)["failures"]
    joined = "\n".join(failures).replace("\\", "/")
    assert leak.relative_to(tmp_path).as_posix() in joined, failures
    assert blob.relative_to(tmp_path).as_posix() not in joined, failures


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
        "\n".join(p.relative_to(tmp_path).as_posix() for p in (benign_code, leaks_code, dotenv)),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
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
        rel = path.relative_to(tmp_path).as_posix()
        return any(rel in f.replace("\\", "/") for f in failures)

    assert not flagged(benign_code), failures
    assert flagged(leaks_code), failures
    assert flagged(dotenv), failures


# ── commit email gate ──
#
# 此前只检查"最新一条"提交的邮箱：三个 gmail 提交先后进入 origin/main 时，
# 每次都是"当时最新"被后续提交顶掉后就不再被检查。以下守住扩大后的范围。

def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q")
    _git(path, "config", "user.name", "Tester")
    _git(path, "config", "commit.gpgsign", "false")


def _commit_as(repo: Path, email: str, message: str, filename: str = "f.txt") -> str:
    (repo / filename).write_text(message, encoding="utf-8")
    _git(repo, "add", "-A")
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", f"user.email={email}", "commit", "-q", "-m", message],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def test_unpushed_commits_detects_personal_email(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    _init_repo(repo)
    _commit_as(repo, "someone@gmail.com", "personal")

    monkeypatch.setattr(public_release_check, "ROOT", repo)

    found = public_release_check._unpushed_commits()

    assert any("someone@gmail.com" in email for _, email in found), found


def test_unpushed_commits_ignores_published_history(tmp_path, monkeypatch):
    """已推到远端的提交不属于待推范围，不该被阻断。"""
    repo = tmp_path / "r"
    _init_repo(repo)
    published = _commit_as(repo, "old@gmail.com", "published")
    # 造一个远端引用指向该提交
    _git(repo, "update-ref", "refs/remotes/origin/main", published)

    monkeypatch.setattr(public_release_check, "ROOT", repo)

    found = public_release_check._unpushed_commits()

    assert found == [], found



def test_unpushed_commits_skips_github_web_flow_committer(tmp_path, monkeypatch):
    """GitHub 合并外部 PR 时 committer 为 noreply@github.com，不应因 PR 作者个人邮箱阻断 (#22)。"""
    repo = tmp_path / "r"
    _init_repo(repo)
    (repo / "pr.txt").write_text("pr", encoding="utf-8")
    _git(repo, "add", "-A")
    env = {
        **dict(public_release_check.os.environ),
        "GIT_AUTHOR_NAME": "External Contributor",
        "GIT_AUTHOR_EMAIL": "contributor@gmail.com",
        "GIT_COMMITTER_NAME": "GitHub",
        "GIT_COMMITTER_EMAIL": "noreply@github.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), "commit", "-q", "-m", "Merge PR"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    monkeypatch.setattr(public_release_check, "ROOT", repo)
    assert public_release_check._unpushed_commits() == []

def test_published_personal_emails_are_reported(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    _init_repo(repo)
    published = _commit_as(repo, "old@gmail.com", "published")
    _git(repo, "update-ref", "refs/remotes/origin/main", published)

    monkeypatch.setattr(public_release_check, "ROOT", repo)

    assert "old@gmail.com" in public_release_check._published_personal_emails()


def test_published_noreply_email_is_not_reported(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    _init_repo(repo)
    published = _commit_as(repo, "123+user@users.noreply.github.com", "ok")
    _git(repo, "update-ref", "refs/remotes/origin/main", published)

    monkeypatch.setattr(public_release_check, "ROOT", repo)

    assert public_release_check._published_personal_emails() == []


# ── 私有 case 名门禁：cases/ 子目录名（完整 + 去日期前缀裸形式）不得进被跟踪文件 ──


def _case_manifest_repo(tmp_path, manifest_entries: list[dict] | None):
    """搭一个带本机 junctions_manifest.json 与被跟踪探针文件的假 ROOT。"""
    root = tmp_path / "root"
    (root / "scripts" / "misc").mkdir(parents=True)
    if manifest_entries is not None:
        (root / "scripts" / "misc" / "junctions_manifest.json").write_text(
            json.dumps(manifest_entries, ensure_ascii=False), encoding="utf-8"
        )
    (root / "notes").mkdir()
    probe = root / "notes" / "probe.md"
    return root, probe


def test_case_name_guard_fails_on_full_child_name(tmp_path, monkeypatch):
    """(a) 假本机清单 + 被跟踪文件携带完整 case 子目录名 → 必须报。"""
    child = "2026-99-01-private-smoke-case-name"
    root, probe = _case_manifest_repo(
        tmp_path,
        [{"link": f"cases/{child}", "base": "data", "target_rel": f"cases/{child}"}],
    )
    probe.write_text(f"see cases/{child}/scripts for details\n", encoding="utf-8")
    monkeypatch.setattr(public_release_check, "ROOT", root)

    failures = public_release_check.private_case_name_failures([probe])

    assert failures, "full case child name must be reported"
    assert any(child in f and "private case name" in f for f in failures), failures


def test_case_name_guard_skips_when_manifest_absent(tmp_path, monkeypatch):
    """(b) 本机清单不存在 → 静默跳过，门禁保持可移植（仅字面量仍生效）。"""
    root, probe = _case_manifest_repo(tmp_path, None)
    probe.write_text("see cases/2026-11-11-totally-private-case/scripts\n", encoding="utf-8")
    monkeypatch.setattr(public_release_check, "ROOT", root)

    assert public_release_check.private_case_name_failures([probe]) == []


def test_case_name_guard_detects_date_stripped_token(tmp_path, monkeypatch):
    """(c) 清单存带日期前缀的私有 case、tracked 文件存裸形式 → 必须报。

    裸形式单词条（attach / review 类）不得误报。
    """
    child = "2026-07-12-private-sample-like-case"
    root, probe = _case_manifest_repo(
        tmp_path,
        [{"link": f"cases/{child}", "base": "data", "target_rel": f"cases/{child}"}],
    )
    probe.write_text("ignoring private-sample-like-case/ locally\n", encoding="utf-8")
    monkeypatch.setattr(public_release_check, "ROOT", root)

    failures = public_release_check.private_case_name_failures([probe])
    assert any("private-sample-like-case" in f for f in failures), failures

    # 去日期前缀后只剩单个通用词的 case（如 2026-08-07-review）不参与裸形式匹配
    root2, probe2 = _case_manifest_repo(
        tmp_path / "sub",
        [{"link": "cases/2026-08-07-review", "base": "data", "target_rel": "cases/2026-08-07-review"}],
    )
    probe2.write_text("review handlers are documented here\n", encoding="utf-8")
    monkeypatch.setattr(public_release_check, "ROOT", root2)
    assert public_release_check.private_case_name_failures([probe2]) == []


def test_case_name_guard_hashed_tokens_fire_without_manifest(tmp_path, monkeypatch):
    """已知历史私有 case 通过 SHA-256 摘要拦截，无论清单是否存在都必须生效。"""
    import hashlib

    assert len(public_release_check.FORBIDDEN_CASE_TOKEN_HASHES) >= 5
    for digest in public_release_check.FORBIDDEN_CASE_TOKEN_HASHES:
        assert len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest)

    synthetic_tokens = (
        "synthetic-private-alpha",
        "synthetic-beta-case",
        "synthetic_gamma_token",
    )
    synthetic_hashes = frozenset(
        hashlib.sha256(tok.encode("utf-8")).hexdigest() for tok in synthetic_tokens
    )
    monkeypatch.setattr(public_release_check, "FORBIDDEN_CASE_TOKEN_HASHES", synthetic_hashes)

    root, probe = _case_manifest_repo(tmp_path, None)
    probe.write_text(
        "scripts/ctf-website/2026-07-04-synthetic-private-alpha/\n"
        "projects/android/prefix-synthetic-beta-case-suffix/\n"
        "projects/synthetic_gamma_token/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(public_release_check, "ROOT", root)

    failures = public_release_check.private_case_name_failures([probe])
    joined = "\n".join(failures)
    for digest in synthetic_hashes:
        assert digest[:12] in joined, (digest, failures)

    # 路径段本身命中摘要时也必须拦截
    bad_path = root / "notes" / "synthetic-private-alpha.md"
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_text("clean content\n", encoding="utf-8")
    path_failures = public_release_check.private_case_name_failures([bad_path])
    assert any("private case name in path:" in f for f in path_failures), path_failures


def test_staged_mode_reads_git_index_not_working_tree(tmp_path):
    """TOCTOU 回归：暂存含密钥的内容后若在工作区清掉密钥未重新 add，--staged 仍必须拦下。"""
    repo = tmp_path / "staged_repo"
    _init_repo(repo)
    secret_file = repo / "config.env"
    secret_file.write_text("TOKEN=" + "ghp_" + "abcdefghijklmnopqrstuvwxyz123456\n", encoding="utf-8")
    _git(repo, "add", "config.env")
    # 在工作区清空密钥但不重新 git add
    secret_file.write_text("TOKEN=\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo), "--staged"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    assert any("GitHub token" in f for f in failures), failures


def test_utf16le_text_file_is_scanned_not_skipped_as_binary(tmp_path):
    """PowerShell 产出的 UTF-16LE 文本含 NUL 字节，不得被误判为二进制而跳过。"""
    leak_file = tmp_path / "ps_output.log"
    leak_file.write_bytes(("path=C:/" + "Users/alice/secret.txt\n").encode("utf-16"))
    assert public_release_check.sniff_text(leak_file) is True

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("ps_output.log\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    assert any("forward-slash Windows user path" in f for f in failures), failures


def test_gate_blocks_plaintext_keys_json(tmp_path):
    keys_file = tmp_path / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "keys.json"
    keys_file.parent.mkdir(parents=True)
    keys_file.write_text('{"keys": ["demo-key-value"]}\n', encoding="utf-8")
    paths_file = tmp_path / "paths.txt"
    paths_file.write_text(keys_file.relative_to(tmp_path).as_posix() + "\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    assert any("plaintext API key store" in f for f in failures), failures


def test_unpushed_commits_detects_personal_committer_email(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    _init_repo(repo)
    (repo / "f.txt").write_text("hi", encoding="utf-8")
    _git(repo, "add", "-A")
    env = {
        **dict(public_release_check.os.environ),
        "GIT_AUTHOR_NAME": "Bot",
        "GIT_AUTHOR_EMAIL": "123+bot@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "Dev",
        "GIT_COMMITTER_EMAIL": "committer@gmail.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), "commit", "-q", "-m", "test committer"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    monkeypatch.setattr(public_release_check, "ROOT", repo)
    found = public_release_check._unpushed_commits()
    assert any("committer@gmail.com" in email for _, email in found), found


def test_inline_hash_does_not_bypass_credential_regex(tmp_path):
    """行内 `#`（如 JSON 颜色值 `#fff`）不得绕过凭据赋值拦截，整行注释仍放行。"""
    cfg = tmp_path / "settings.json"
    key_name = "api_" + "key"
    secret_val = "real_secret_" + "123456"
    cfg.write_text(json.dumps({"color": "#fff", key_name: secret_val}) + "\n", encoding="utf-8")

    code = tmp_path / "app.py"
    code.write_text(
        f'COLOR = "#fff"; {key_name} = "{secret_val}"\n',
        encoding="utf-8",
    )

    commented = tmp_path / "comment_only.py"
    commented.write_text(
        f'  # {key_name} = "{secret_val}"\nprint("ok")\n',
        encoding="utf-8",
    )

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("settings.json\napp.py\ncomment_only.py\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    joined = "\n".join(failures).replace("\\", "/")
    assert "settings.json" in joined, failures
    assert "app.py" in joined, failures
    assert "comment_only.py" not in joined, failures


def test_utf16be_without_bom_is_detected_and_scanned(tmp_path):
    leak_file = tmp_path / "be_output.log"
    leak_file.write_bytes(("path=C:/" + "Users/alice/secret.txt\n").encode("utf-16-be"))
    assert public_release_check._looks_utf16(leak_file.read_bytes()) == "utf-16-be"
    assert public_release_check.sniff_text(leak_file) is True

    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("be_output.log\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    failures = json.loads(proc.stdout)["failures"]
    assert any("forward-slash Windows user path" in f for f in failures), failures


def test_no_pycache_written_and_fail_closed_edge_cases(tmp_path, monkeypatch):
    # 1. Non-staged python syntax check must use in-memory compile() with zero __pycache__ writes
    py_file = tmp_path / "clean_mod.py"
    py_file.write_text("x = 1 + 2\n", encoding="utf-8")
    paths_file = tmp_path / "paths.txt"
    paths_file.write_text("clean_mod.py\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(paths_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout
    assert not (tmp_path / "__pycache__").exists()

    # 2. --paths-from with path outside repo records failure instead of crashing with ValueError
    outside = tmp_path.parent / f"outside_probe_{tmp_path.name}.txt"
    outside.write_text("hello\n", encoding="utf-8")
    try:
        bad_paths = tmp_path / "bad_paths.txt"
        bad_paths.write_text(f"../{outside.name}\n", encoding="utf-8")
        proc_out = subprocess.run(
            [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(bad_paths)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        assert proc_out.returncode == 1, proc_out.stdout
        report = json.loads(proc_out.stdout)
        assert any("path outside repository root" in f for f in report["failures"]), report
    finally:
        outside.unlink(missing_ok=True)

    # 3. Missing .mcp.json in --root records failure instead of raising FileNotFoundError
    empty_repo = tmp_path / "empty_repo"
    _init_repo(empty_repo)
    _commit_as(empty_repo, "123+bot@users.noreply.github.com", "init", "hello.txt")
    proc_mcp = subprocess.run(
        [sys.executable, str(GATE), "--root", str(empty_repo)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc_mcp.returncode == 1, proc_mcp.stdout
    report_mcp = json.loads(proc_mcp.stdout)
    assert any("missing .mcp.json" in f for f in report_mcp["failures"]), report_mcp

    # 4. Staged read failure (git show returning None) fails closed instead of silently skipping
    repo = tmp_path / "fail_read_repo"
    _init_repo(repo)
    (repo / "a.txt").write_text("ok\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    monkeypatch.setattr(public_release_check, "_read_candidate_bytes", lambda *_a, **_kw: None)
    monkeypatch.setattr(sys, "argv", ["public_release_check.py", "--root", str(repo), "--staged"])
    rc = public_release_check.main()
    assert rc == 1


# ── P1-22: staged deletion-only commits (`git rm`) vs truly empty staging ──


def test_staged_pure_deletion_commit_passes_while_empty_staging_fails(tmp_path):
    """Pure `git rm` staged commit must PASS; truly empty index must still FAIL."""
    repo = tmp_path / "deletion_repo"
    _init_repo(repo)
    (repo / "keep.txt").write_text("keep\n", encoding="utf-8")
    (repo / "remove_me.txt").write_text("bye\n", encoding="utf-8")
    _git(repo, "add", "keep.txt", "remove_me.txt")
    commit_proc = _git(repo, "-c", "user.email=123+bot@users.noreply.github.com", "commit", "-q", "-m", "init")
    assert commit_proc.returncode == 0, commit_proc.stderr

    # 1. Truly empty staging area (neither ACMR nor D) -> must FAIL with empty candidate
    empty_proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo), "--staged"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert empty_proc.returncode == 1, empty_proc.stdout
    empty_report = json.loads(empty_proc.stdout)
    assert empty_report["overall"] == "FAIL"
    assert any("release candidate is empty" in f for f in empty_report["failures"]), empty_report

    # 2. Pure `git rm` (only --diff-filter=D non-empty, --diff-filter=ACMR empty) -> must PASS
    rm_proc = _git(repo, "rm", "-q", "remove_me.txt")
    assert rm_proc.returncode == 0, rm_proc.stderr
    del_proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo), "--staged"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert del_proc.returncode == 0, f"deletion-only staged commit failed: {del_proc.stdout}\n{del_proc.stderr}"
    del_report = json.loads(del_proc.stdout)
    assert del_report["overall"] == "PASS"
    assert del_report["failures"] == []

    # 3. Staged deletion + staged secret file -> must still scan ACMR and FAIL
    synthetic_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    (repo / "leaked.txt").write_text(f"token={synthetic_token}\n", encoding="utf-8")
    _git(repo, "add", "leaked.txt")
    mixed_proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo), "--staged"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert mixed_proc.returncode == 1, mixed_proc.stdout
    mixed_report = json.loads(mixed_proc.stdout)
    assert mixed_report["overall"] == "FAIL"
    assert any("GitHub token" in f and "leaked.txt" in f for f in mixed_report["failures"]), mixed_report

    # 4. Empty --paths-from still fails with release candidate is empty
    empty_paths = tmp_path / "empty_paths.txt"
    empty_paths.write_text("\n", encoding="utf-8")
    paths_proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo), "--paths-from", str(empty_paths)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert paths_proc.returncode == 1, paths_proc.stdout
    paths_report = json.loads(paths_proc.stdout)
    assert any("release candidate is empty" in f for f in paths_report["failures"]), paths_report


def test_private_root_split_and_malformed_mcp_json_and_missing_paths_from(tmp_path, monkeypatch):
    monkeypatch.setattr(public_release_check.os, "pathsep", ":")
    assert public_release_check._split_private_roots(r"D:\SecretLabRoot") == [r"D:\SecretLabRoot"]
    assert public_release_check._split_private_roots("D:/Lab:D:/Lab/Secret:/opt/secret") == [
        "D:/Lab",
        "D:/Lab/Secret",
        "/opt/secret",
    ]

    # Missing --paths-from fails cleanly instead of raising FileNotFoundError
    missing_paths = tmp_path / "does_not_exist.txt"
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(tmp_path), "--paths-from", str(missing_paths)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert any("failed to read --paths-from" in f for f in report["failures"]), report

    # Non-object mcpServers and non-list args in .mcp.json report clean FAIL items
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "noreply@example.invalid")
    _git(repo, "config", "user.name", "tester")
    (repo / ".mcp.json").write_text('{"mcpServers": []}', encoding="utf-8")
    _git(repo, "add", ".mcp.json")
    _git(repo, "commit", "-qm", "init")
    p1 = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert p1.returncode == 1
    r1 = json.loads(p1.stdout)
    assert any("mcpServers must be a JSON object" in f for f in r1["failures"]), r1

    (repo / ".mcp.json").write_text('{"mcpServers": {"demo": {"args": "bad"}}}', encoding="utf-8")
    p2 = subprocess.run(
        [sys.executable, str(GATE), "--root", str(repo)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert p2.returncode == 1
    r2 = json.loads(p2.stdout)
    assert any("args must be a JSON array" in f for f in r2["failures"]), r2

