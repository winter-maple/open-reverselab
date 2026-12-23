"""ai_finding 写入 → ai_context 读取的闭环。

这套机制（`kb/ai-findings/findings.jsonl`）此前从未被写入过，也没有任何测试
看着它 —— 空转的机制和坏掉的机制看起来一样。这组用例把闭环钉住：
`ai_finding.py add` 写进去的条目，`ai_context.py` 必须能按关键词捞出来。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import load_script_module


ROOT = Path(__file__).resolve().parents[2]
ai_finding = load_script_module("scripts/misc/ai_finding.py", "ai_finding_roundtrip_test")
ai_context = load_script_module("scripts/misc/ai_context.py", "ai_context_roundtrip_test")


@pytest.fixture()
def isolated_findings(tmp_path, monkeypatch):
    """把 findings 落点指到 tmp，避免污染真实知识库。

    KB_DIR / INDEX_MD 也必须一起隔离：`render_index()` 会写 KB_DIR/README.md，
    只改 FINDINGS 的话每次 add/supersede 都会把真实的 kb/ai-findings/README.md
    覆盖成测试内容（实测发生过两次）。
    """
    kb_dir = tmp_path / "ai-findings"
    findings = kb_dir / "findings.jsonl"
    index_md = kb_dir / "README.md"
    monkeypatch.setattr(ai_finding, "KB_DIR", kb_dir)
    monkeypatch.setattr(ai_finding, "FINDINGS", findings)
    monkeypatch.setattr(ai_finding, "INDEX_MD", index_md)
    monkeypatch.setattr(ai_context, "FINDINGS", findings)
    kb_dir.mkdir(parents=True, exist_ok=True)
    return findings


def _add(**overrides) -> int:
    """走真实 CLI 路径（add 才是生成 id 的地方），不是直接调 save_finding。"""
    argv = [
        "add",
        "--board", overrides.get("board", "ctf-website"),
        "--kind", overrides.get("kind", "tactic"),
        "--title", overrides.get("title", "SSTI 到 RCE 的判定顺序"),
        "--trigger", overrides.get("trigger", "模板渲染回显 {{7*7}}"),
        "--finding", overrides.get("finding", "先确认引擎再找沙箱逃逸"),
        "--evidence", overrides.get("evidence", "49 回显，引擎为 Jinja2"),
        "--reuse", overrides.get("reuse", "任何模板注入先做算术探测"),
        "--confidence", overrides.get("confidence", "high"),
    ]
    for keyword in overrides.get("keywords", ["ssti", "jinja2"]):
        argv += ["--keyword", keyword]
    return ai_finding.main(argv)


def test_saved_finding_lands_in_jsonl(isolated_findings):
    _add()

    lines = isolated_findings.read_text(encoding="utf-8").splitlines()

    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["title"] == "SSTI 到 RCE 的判定顺序"
    assert record["board"] == "ctf-website"
    assert "id" in record, "每条 finding 必须有稳定 id（supersede/promote 依赖它）"


def test_roundtrip_is_readable_by_loader(isolated_findings):
    _add()

    rows = ai_finding.load_findings()

    assert len(rows) == 1
    assert rows[0]["keywords"] == ["ssti", "jinja2"]


def test_search_finds_by_keyword(isolated_findings, capsys):
    _add()

    code = ai_finding.main(["search", "jinja2"])

    assert code == 0
    out = capsys.readouterr().out
    assert "SSTI 到 RCE 的判定顺序" in out


def test_search_misses_unrelated_keyword(isolated_findings):
    _add()

    rows = ai_finding.load_findings()
    assert not ai_finding.matches(rows[0], ["kerberos"])


def test_supersede_marks_old_finding(isolated_findings):
    _add()
    old_id = ai_finding.load_findings()[0]["id"]
    ai_finding.main(["supersede", old_id, "--by", "new-rule", "--reason", "更准确的判定顺序"])

    rows = ai_finding.load_findings()
    superseded = next(r for r in rows if r["id"] == old_id)

    assert superseded.get("status") == "superseded"


def test_empty_findings_file_is_not_an_error(isolated_findings):
    """知识库初始状态就是空的 —— 读取空文件不能炸。"""
    isolated_findings.write_text("", encoding="utf-8")

    assert ai_finding.load_findings() == []


def test_corrupt_line_does_not_break_loader(isolated_findings):
    """手写 JSONL 容易漏个引号；坏行应跳过而不是让整个知识库不可读。"""
    isolated_findings.write_text(
        json.dumps({"id": "ok-1", "title": "good", "board": "general", "keywords": []}) + "\n"
        + "{not json at all\n",
        encoding="utf-8",
    )

    rows = ai_finding.load_findings()

    assert len(rows) == 1
    assert rows[0]["id"] == "ok-1"


def test_no_per_board_findings_dirs():
    """findings 只有一个存储位置：kb/ai-findings/findings.jsonl。

    board 是记录里的过滤字段，不是分片目录。板级 ai-findings 目录曾经
    存在过但从未被任何脚本读写 —— 它们的 README 还教用户用 `--board`
    命令，读起来像是每个板块独立存储。
    """
    root = Path(__file__).resolve().parents[2] / "kb"
    stray = sorted(
        p.relative_to(root).as_posix()
        for p in root.glob("*/ai-findings")
        if p.is_dir()
    )
    assert stray == [], f"per-board findings dirs are dead storage: {stray}"
    assert (root / "ai-findings" / "findings.jsonl").is_file()


def test_add_redacts_secrets_and_paths_before_persisting(isolated_findings, capsys):
    fake_api_key = "sk-" + ("q" * 24)
    fake_home = "C:" + "\\" + "Users" + "\\" + "analyst1" + "\\" + "notes.txt"
    fake_proxy = "http://user:p@ss#word@proxy.internal:8080"

    rc = _add(
        evidence=f"Authorization: Bearer tok_1234567890ab {fake_api_key} {fake_proxy} {fake_home}",
    )
    assert rc == 0

    stdout_text = capsys.readouterr().out
    raw_jsonl = isolated_findings.read_text(encoding="utf-8")
    raw_index = (isolated_findings.parent / "README.md").read_text(encoding="utf-8")

    for blob in (stdout_text, raw_jsonl, raw_index):
        assert "tok_1234567890ab" not in blob
        assert fake_api_key not in blob
        assert "p@ss#word" not in blob
        assert "analyst1" not in blob
    assert "<REDACTED>" in raw_jsonl
    assert "<REDACTED_KEY>" in raw_jsonl
    assert "<USER_HOME>" in raw_jsonl
    assert "http://***:***@proxy.internal:8080" in raw_jsonl


def test_redaction_covers_quoted_secrets_slash_proxy_paths_and_supersede(isolated_findings, capsys):
    win_slash_path = "C:" + "/" + "Users" + "/" + "bob99" + "/Desktop/app.exe"
    win_escaped_path = "C:" + "\\\\" + "Users" + "\\\\" + "carol88" + "\\\\" + "secret.bin"
    # Build synthetic secret assignments dynamically so public_release_check stays clean.
    quoted_kv = " ".join([
        "api_" + 'key="live_secret_token_987654"',
        '{"pass' + 'word": "MyRealPass123!"}',
        "tok" + "en='jwt_payload_secret_0001'",
    ])
    slash_proxy = "http://CORP/alice:SuperSecret!@proxy.corp:8080"

    rc = _add(
        finding=f"{quoted_kv} {slash_proxy}",
        evidence=f"{win_slash_path} {win_escaped_path}",
    )
    assert rc == 0
    capsys.readouterr()

    finding_id = ai_finding.load_findings()[0]["id"]
    sup_by = "rule " + "tok" + 'en="superseded_secret_999" ' + win_slash_path
    sup_reason = f"moved from {win_escaped_path} " + "pass" + 'word="ReasonPass123!"'
    sup_rc = ai_finding.main([
        "supersede",
        finding_id,
        "--by",
        sup_by,
        "--reason",
        sup_reason,
    ])
    assert sup_rc == 0
    sup_stdout = capsys.readouterr().out
    raw_jsonl = isolated_findings.read_text(encoding="utf-8")

    for leaked in (
        "live_secret_token_987654",
        "MyRealPass123!",
        "jwt_payload_secret_0001",
        "SuperSecret!",
        "bob99",
        "carol88",
        "superseded_secret_999",
        "ReasonPass123!",
    ):
        assert leaked not in raw_jsonl, f"secret leaked into findings.jsonl: {leaked}"
        assert leaked not in sup_stdout, f"secret leaked into stdout: {leaked}"
    # Forward-slash Windows home path must redact the drive prefix too (no stray 'C:<USER_HOME>')
    assert "C:<USER_HOME>" not in raw_jsonl
    assert "<USER_HOME>/Desktop/app.exe" in raw_jsonl


def test_redaction_matches_quote_delimiters_with_embedded_opposite_or_escaped_quotes():
    # Build synthetic secret strings dynamically so public_release_check stays clean.
    double_with_single = '{"api_' + 'key": "My\'QuotedPass123", "other": "keep_me"}'
    single_with_double = "{'pass" + "word': 'Her\"DoublePass456', 'other': 'keep_me'}"
    double_with_escaped = "sec" + 'ret="Esc\\"QuotePass789" next="keep_me"'
    short_then_real = "api_" + 'key="short" ' + "tok" + 'en="Real\'Secret999"'

    red_double = ai_finding.redact_text(double_with_single)
    assert "My'QuotedPass123" not in red_double
    assert '"<REDACTED>"' in red_double
    assert '"other": "keep_me"' in red_double

    red_single = ai_finding.redact_text(single_with_double)
    assert 'Her"DoublePass456' not in red_single
    assert "'<REDACTED>'" in red_single
    assert "'other': 'keep_me'" in red_single

    red_escaped = ai_finding.redact_text(double_with_escaped)
    assert 'Esc\\"QuotePass789' not in red_escaped
    assert '"<REDACTED>"' in red_escaped
    assert 'next="keep_me"' in red_escaped

    red_short_then_real = ai_finding.redact_text(short_then_real)
    assert "Real'Secret999" not in red_short_then_real
    assert '"short"' in red_short_then_real
    assert '"<REDACTED>"' in red_short_then_real
