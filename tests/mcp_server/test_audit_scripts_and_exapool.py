"""Behavioral unit tests for audit/prepush scripts and ExaPoolMCP KeyPool."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from conftest import load_script_module

ROOT = Path(__file__).resolve().parents[2]


def test_kb_doc_audit_catches_metadata_and_mcp_errors(tmp_path: Path) -> None:
    audit = load_script_module("scripts/misc/kb_doc_audit.py", "kb_doc_audit_behavior")
    padding = "验证步骤与分析细节：" + ("记录请求响应、状态码与证据路径，复现可重复验证闭环。" * 35)
    doc_ok = tmp_path / "good.md"
    doc_ok.write_text(
        "---\n"
        "id: demo-good\n"
        "title: Demo Good\n"
        "title_en: Demo Good\n"
        "summary: Demo summary\n"
        "summary_en: Demo summary\n"
        "board: ctf-website\n"
        "category: 01-recon\n"
        "signals: [http]\n"
        "keywords: [http]\n"
        "difficulty: medium\n"
        "tags: [web]\n"
        "language: zh-CN\n"
        "last_updated: '2026-12-17'\n"
        "mcp_tools: [http_probe]\n"
        "related_articles: [demo-good]\n"
        "---\n\n"
        "# Demo\n\n"
        "## 1. 适用场景与操作流程\n\n"
        f"{padding}\n\n"
        "## 2. 攻击链与证据留存\n\n"
        "```python\nprint(1)\n```\n\n"
        "## MCP 工具映射\n\n"
        "| 步骤 | MCP 工具 |\n|---|---|\n| 探测 | `http_probe` |\n",
        encoding="utf-8",
    )
    doc_bad = tmp_path / "bad.md"
    doc_bad.write_text(
        "---\n"
        "id: demo-bad\n"
        "title: Demo Bad\n"
        "title_en: Demo Bad\n"
        "summary: Demo summary\n"
        "summary_en: Demo summary\n"
        "board: ctf-website\n"
        "category: 01-recon\n"
        "signals: [http]\n"
        "keywords: [http]\n"
        "difficulty: medium\n"
        "tags: [web]\n"
        "language: zh-CN\n"
        "last_updated: '2026-12-17'\n"
        "mcp_tools: [nonexistent_tool]\n"
        "related_articles: [missing-article-id]\n"
        "---\n\n"
        "# Demo\n\n"
        "## 1. 适用场景与操作流程\n\n"
        f"{padding}\n\n"
        "## 2. 证据留存\n\n"
        "```python\nprint(1)\n```\n\n"
        "## MCP 工具映射\n\n"
        "| 步骤 | MCP 工具 |\n|---|---|\n| 探测 | `http_probe` |\n",
        encoding="utf-8",
    )

    known_ids = frozenset({"demo-good", "demo-bad"})
    known_tools = frozenset({"http_probe"})
    assert audit.audit(doc_ok, known_ids=known_ids, registered_mcp=known_tools) == []

    errs = audit.audit(doc_bad, known_ids=known_ids, registered_mcp=known_tools)
    assert "broken-related-id:missing-article-id" in errs
    assert "unknown-mcp-tool:nonexistent_tool" in errs
    assert "mcp-fm-drift:http_probe" in errs

    net = tmp_path / "attack-network.md"
    net.write_text("# Net\n\n[good](good.md)\n[broken](does-not-exist.md)\n", encoding="utf-8")
    net_errs = audit.local_link_errors(net, net.read_text(encoding="utf-8"))
    assert net_errs == ["broken-link:does-not-exist.md"]


def test_seo_audit_detects_missing_frontmatter_and_robots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seo = load_script_module("scripts/misc/seo_audit.py", "seo_audit_behavior")
    site_dir = tmp_path / "site"
    (site_dir / "public").mkdir(parents=True)
    (site_dir / "public" / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    monkeypatch.setattr(seo, "SITE", site_dir)
    monkeypatch.setattr(seo, "PUBLIC", site_dir / "public")
    issues = seo.check_robots()
    assert "robots-missing-sitemap-ref" in issues


def test_prepush_check_summarises_and_lists_core_gates() -> None:
    prepush = load_script_module("scripts/misc/prepush_check.py", "prepush_check_behavior")
    checks = prepush.build_checks(skip_site=True)
    names = [name for name, *_ in checks]
    assert "public release" in names
    assert "dead links" in names
    assert "kb doc audit" in names
    assert "pytest" in names
    assert prepush._summarise({"output": "line 1\nFAIL: something broke\nfooter"}) == "FAIL: something broke"


def test_exapool_keypool_rotation_and_cooldown(tmp_path: Path) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    path = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "exa_pool_mcp.py"
    spec = importlib.util.spec_from_file_location("exa_pool_mcp_behavior", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pool = mod.KeyPool(home=tmp_path)
    with pytest.raises(mod.ExaError, match="缺少密钥文件"):
        pool.load()

    keys = ["exa-test-key-alpha-0001", "exa-test-key-beta-0002"]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": keys, "strategy": "roundrobin"}), encoding="utf-8")

    kid1, key1 = pool.choose()
    assert key1 in keys
    pool.report(kid1, ok=True, status=200, cost=0.007)
    kid2, key2 = pool.choose()
    assert key2 != key1

    # Put second key into 429 cooldown -> next choose must rotate back to key1
    pool.report(kid2, ok=False, status=429, note="rate limited")
    kid3, key3 = pool.choose()
    assert key3 == key1 and kid3 == kid1

    # Both keys cooled down -> raises ExaError with recovery hint
    pool.report(kid1, ok=False, status=401, note="unauthorized")
    with pytest.raises(mod.ExaError, match="全部在冷却"):
        pool.choose()

    status = pool.status()
    assert status["strategy"] == "roundrobin"
    assert len(status["keys"]) == 2
    assert all(row["available_in_s"] > 0 for row in status["keys"])
    assert all(k not in json.dumps(status) for k in keys)


def _load_exapool_module(name: str) -> Any:
    path = ROOT / "tools" / "skills" / "mcp" / "ExaPoolMCP" / "exa_pool_mcp.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_exapool_empty_env_fallback_and_lazy_init(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    lazy_home = tmp_path / "should_not_exist_on_import"
    monkeypatch.setenv("EXA_POOL_HOME", str(lazy_home))
    monkeypatch.setenv("EXA_POOL_COOLDOWN_429", "")
    monkeypatch.setenv("EXA_POOL_COOLDOWN_QUOTA", "   ")
    monkeypatch.setenv("EXA_POOL_COOLDOWN_NETWORK", "")
    monkeypatch.setenv("EXA_POOL_INVALID_401", "")
    monkeypatch.setenv("EXA_POOL_TIMEOUT", "")
    monkeypatch.setenv("EXA_POOL_LOCK_TIMEOUT", "")

    mod = _load_exapool_module("exa_pool_mcp_lazy_env")
    assert mod.COOLDOWN_429 == 60.0
    assert mod.COOLDOWN_QUOTA == 300.0
    assert mod.COOLDOWN_NETWORK == 15.0
    assert mod.INVALID_401 == 3600.0
    assert mod.HTTP_TIMEOUT == 60.0
    assert mod.LOCK_TIMEOUT == 10.0
    assert mod.POOL is None
    assert not lazy_home.exists()

    pool = mod.get_pool()
    assert pool is mod.POOL
    assert pool is mod.get_pool()
    assert lazy_home.is_dir()

    # Empty EXA_POOL_HOME also falls back to ~/.config/exa-pool without mkdir on import
    monkeypatch.setenv("EXA_POOL_HOME", "   ")
    mod_default = _load_exapool_module("exa_pool_mcp_empty_home")
    assert mod_default.DEFAULT_HOME == Path.home() / ".config" / "exa-pool"
    assert mod_default.POOL is None


def test_exapool_all_cooldown_includes_last_error_and_safe_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    mod = _load_exapool_module("exa_pool_mcp_error_and_cost")
    pool = mod.KeyPool(home=tmp_path)
    keys = ["exa-test-key-one-1111", "exa-test-key-two-2222"]
    (tmp_path / "keys.json").write_text(
        json.dumps({"keys": keys, "strategy": "roundrobin"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "POOL", pool)

    # Abnormal costDollars values must not raise
    class _OkResp:
        status_code = 200
        text = ""

        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    for bad_cost in (
        {"total": None},
        {"total": "not-a-number"},
        {"total": float("nan")},
        {"total": True},
        "not-a-dict",
        123,
        None,
    ):
        monkeypatch.setattr(
            mod.httpx,
            "post",
            lambda *a, _c=bad_cost, **kw: _OkResp({"results": [], "costDollars": _c}),
        )
        data, kid, cost = mod._post("/search", {"query": "test"})
        assert data["results"] == []
        assert kid
        assert cost == 0.0

    # All keys hit 429 -> all-cooldown ExaError must carry last_error context
    class _RateLimitResp:
        status_code = 429
        text = "upstream quota exhausted"

    monkeypatch.setattr(mod.httpx, "post", lambda *a, **kw: _RateLimitResp())
    with pytest.raises(mod.ExaError) as exc_info:
        mod._post("/search", {"query": "test"})
    msg = str(exc_info.value)
    assert "全部在冷却" in msg
    assert "upstream quota exhausted" in msg
    assert "429" in msg

    # Direct choose() after all keys cooled down also reports persisted last_error
    with pytest.raises(mod.ExaError) as choose_exc:
        pool.choose()
    assert "upstream quota exhausted" in str(choose_exc.value)


def test_exapool_env_float_hardening_and_web_fetch_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    for bad_val in ("not-a-float", "nan", "inf", "-10"):
        monkeypatch.setenv("EXA_POOL_TIMEOUT", bad_val)
        mod = _load_exapool_module(f"exa_pool_mcp_env_{bad_val.replace('-', 'neg')}")
        assert mod.HTTP_TIMEOUT == 60.0

    monkeypatch.delenv("EXA_POOL_TIMEOUT", raising=False)
    mod = _load_exapool_module("exa_pool_mcp_fetch_guard")
    captured_payloads: list[dict[str, Any]] = []

    def _fake_post(path: str, payload: dict[str, Any]):
        captured_payloads.append(payload)
        return ({"results": [{"title": "ok", "url": payload["urls"][0], "text": "body"}]}, "k1", 0.001)

    monkeypatch.setattr(mod, "_post", _fake_post)

    assert mod.web_fetch_exa("file:///etc/passwd").startswith("ERROR:")
    assert mod.web_fetch_exa("ftp://example.com/a").startswith("ERROR:")
    assert mod.web_fetch_exa([f"https://example.com/{i}" for i in range(25)]).startswith("ERROR:")
    assert not captured_payloads

    out = mod.web_fetch_exa("https://example.com/page", maxCharacters=999999)
    assert "Title: ok" in out
    assert captured_payloads[0]["text"]["maxCharacters"] == mod.MAX_FETCH_CHARACTERS


def _install_stub_ida_modules(
    monkeypatch: pytest.MonkeyPatch,
    *,
    functions: list[int] | None = None,
    missing_funcs: set[int] | None = None,
    segments: list[int] | None = None,
    missing_segments: set[int] | None = None,
    argv: list[str] | None = None,
    auto_wait_ok: bool = True,
    hexrays_ok: bool = False,
    exit_codes: list[int] | None = None,
) -> dict[str, Any]:
    func_list = list(functions if functions is not None else [0x401000])
    missing_fn_set = set(missing_funcs or set())
    seg_list = list(segments if segments is not None else [0x401000])
    missing_seg_set = set(missing_segments or set())
    recorded_exits = exit_codes if exit_codes is not None else []

    class _Func:
        def __init__(self, start_ea: int, flags: int = 0) -> None:
            self.start_ea = start_ea
            self.flags = flags

    class _Seg:
        def __init__(self, start_ea: int, end_ea: int) -> None:
            self.start_ea = start_ea
            self.end_ea = end_ea
            self.type = 0
            self.perm = 5  # read | exec

    class _Xref:
        def __init__(self, frm: int, to: int, xtype: int = 1, iscode: bool = True) -> None:
            self.frm = frm
            self.to = to
            self.type = xtype
            self.iscode = iscode

    class _StrItem:
        def __init__(self, ea: int, text: str) -> None:
            self.ea = ea
            self._text = text
            self.length = len(text)

        def __str__(self) -> str:
            return self._text

    class _Strings:
        def __init__(self) -> None:
            self._items = [_StrItem(0x403000, "hello_world")]

        def setup(self, **_kwargs: Any) -> None:
            return None

        def __iter__(self) -> Any:
            return iter(self._items)

    ida_auto = types.ModuleType("ida_auto")
    ida_auto.auto_wait = lambda: auto_wait_ok

    ida_bytes = types.ModuleType("ida_bytes")
    ida_bytes.get_flags = lambda ea: 1
    ida_bytes.is_code = lambda flags: bool(flags)
    ida_bytes.is_loaded = lambda ea: True

    ida_funcs = types.ModuleType("ida_funcs")
    ida_funcs.FUNC_THUNK = 0x80
    ida_funcs.get_func = lambda ea: None if ea in missing_fn_set else (
        _Func(ea) if ea in func_list else None
    )
    ida_funcs.get_func_name = lambda ea: f"sub_{ea:x}"

    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_get_procname = lambda: "metapc"
    ida_ida.inf_is_64bit = lambda: True
    ida_ida.inf_is_32bit_exactly = lambda: False
    ida_ida.inf_get_min_ea = lambda: 0x400000
    ida_ida.inf_get_max_ea = lambda: 0x404000

    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_kernwin.get_kernel_version = lambda: "9.0"

    ida_lines = types.ModuleType("ida_lines")
    ida_lines.tag_remove = lambda text: text

    ida_loader = types.ModuleType("ida_loader")
    ida_loader.get_file_type_name = lambda: "Portable executable for AMD64"

    ida_nalt = types.ModuleType("ida_nalt")
    ida_nalt.STRTYPE_C = 0
    ida_nalt.STRTYPE_C_16 = 1
    ida_nalt.get_import_module_qty = lambda: 1
    ida_nalt.get_import_module_name = lambda idx: "kernel32"

    def _enum_imports(idx: int, cb: Any) -> None:
        cb(0x402000, "CreateFileW", 1)

    ida_nalt.enum_import_names = _enum_imports
    ida_nalt.get_imagebase = lambda: 0x400000

    ida_segment = types.ModuleType("ida_segment")
    ida_segment.SEG_XTRN = 1
    ida_segment.SEGPERM_READ = 4
    ida_segment.SEGPERM_WRITE = 2
    ida_segment.SEGPERM_EXEC = 1
    ida_segment.getseg = lambda ea: None if ea in missing_seg_set else _Seg(ea, ea + 0x1000)
    ida_segment.get_segm_name = lambda seg: f".seg_{seg.start_ea:x}"

    idautils = types.ModuleType("idautils")
    idautils.Strings = _Strings
    idautils.Functions = lambda: list(func_list)
    idautils.Segments = lambda: list(seg_list)
    idautils.Chunks = lambda ea: [(ea, ea + 0x20)]
    idautils.FuncItems = lambda ea: [ea]
    idautils.XrefsTo = lambda ea, flags=0: (
        [_Xref(func_list[0], ea)] if func_list and ea in (0x402000, 0x403000) else []
    )
    idautils.XrefsFrom = lambda ea, flags=0: [_Xref(ea, 0x402000), _Xref(ea, 0x403000)]

    idc = types.ModuleType("idc")
    idc.ARGV = list(argv or ["export_summary.py"])
    idc.get_type = lambda ea: f"int sub_{ea:x}()"

    ida_pro = types.ModuleType("ida_pro")
    ida_pro.qexit = lambda code: recorded_exits.append(int(code))

    ida_hexrays = types.ModuleType("ida_hexrays")
    ida_hexrays.init_hexrays_plugin = lambda: hexrays_ok
    ida_hexrays.decompile = lambda ea: f"int sub_{ea:x}(void) {{ return 0; }}"

    modules = {
        "ida_auto": ida_auto,
        "ida_bytes": ida_bytes,
        "ida_funcs": ida_funcs,
        "ida_ida": ida_ida,
        "ida_kernwin": ida_kernwin,
        "ida_lines": ida_lines,
        "ida_loader": ida_loader,
        "ida_nalt": ida_nalt,
        "ida_segment": ida_segment,
        "idautils": idautils,
        "idc": idc,
        "ida_pro": ida_pro,
        "ida_hexrays": ida_hexrays,
    }
    for mod_name, mod_obj in modules.items():
        monkeypatch.setitem(sys.modules, mod_name, mod_obj)
    return modules


def test_ida_export_summary_normal_and_none_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = load_script_module("scripts/_shared/ida/export_summary.py", "ida_export_normal")
    _install_stub_ida_modules(
        monkeypatch,
        functions=[0x401000, 0x401100],
        missing_funcs={0x401100},
        segments=[0x401000, 0x405000],
        missing_segments={0x405000},
        hexrays_ok=True,
    )

    options = {
        "target": str(tmp_path / "sample.exe"),
        "sha256": "a" * 64,
        "run_id": "run-1234",
        "output": str(tmp_path / "summary.json"),
        "analysis_timeout_seconds": 60,
        "function_limit": 10,
        "string_limit": 10,
        "import_limit": 10,
    }
    result = exporter.export(options)
    assert result["export_schema"] == "reverselab-ida-summary-v1"
    assert result["backend"] == "ida"
    assert result["functions_total"] == 2
    assert result["functions_returned"] == 1
    assert len(result["functions"]) == 1
    assert result["functions"][0]["entry"] == "0x401000"
    assert result["functions"][0]["decompile"]["status"] == "ok"
    assert len(result["memory_blocks"]) == 1
    assert result["memory_blocks"][0]["start"] == "0x401000"
    assert result["imports_returned"] == 1
    assert result["strings_returned"] == 1


def test_ida_export_summary_deadline_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = load_script_module("scripts/_shared/ida/export_summary.py", "ida_export_timeout")
    _install_stub_ida_modules(monkeypatch, functions=[0x401000, 0x401100])

    ticks = iter([100.0, 100.5, 200.0, 200.0])
    monkeypatch.setattr(exporter.time, "monotonic", lambda: next(ticks, 200.0))

    options = {
        "target": str(tmp_path / "sample.exe"),
        "sha256": "b" * 64,
        "run_id": "run-timeout",
        "output": str(tmp_path / "summary.json"),
        "analysis_timeout_seconds": 1,
        "function_limit": 10,
        "string_limit": 10,
        "import_limit": 10,
    }
    with pytest.raises(TimeoutError, match="analysis_timeout_seconds"):
        exporter.export(options)


def test_ida_export_summary_main_unique_tmp_atomic_replace_and_error_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = load_script_module("scripts/_shared/ida/export_summary.py", "ida_export_main")

    # 1. Successful main(): writes unique .tmp then atomically replaces output
    output_path = tmp_path / "out" / "analysis-summary.json"
    opts_path = tmp_path / "export-options.json"
    opts_path.write_text(
        json.dumps(
            {
                "target": str(tmp_path / "sample.exe"),
                "sha256": "c" * 64,
                "run_id": "run-abc",
                "output": str(output_path),
                "analysis_timeout_seconds": 60,
                "function_limit": 10,
                "string_limit": 10,
                "import_limit": 10,
            }
        ),
        encoding="utf-8",
    )

    exits: list[int] = []
    _install_stub_ida_modules(
        monkeypatch,
        argv=["export_summary.py", str(opts_path)],
        exit_codes=exits,
    )

    replaced: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        replaced.append((Path(src), Path(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(exporter.os, "replace", _spy_replace)
    exporter.main()

    assert exits == [0]
    assert output_path.is_file()
    assert len(replaced) == 1
    tmp_src, dst = replaced[0]
    assert dst == output_path
    assert tmp_src.name != "analysis-summary.json.tmp"
    assert tmp_src.name.startswith("analysis-summary.json.run-abc.")
    assert f".{os.getpid()}." in tmp_src.name
    assert tmp_src.name.endswith(".tmp")
    assert not tmp_src.exists()
    written = json.loads(output_path.read_text(encoding="utf-8"))
    assert written["summary_sha256"] == "c" * 64
    assert written["run_id"] == "run-abc"

    # 2. Failing main(): writes .error.json and calls qexit(1)
    fail_output = tmp_path / "fail" / "analysis-summary.json"
    fail_opts = tmp_path / "fail-options.json"
    fail_opts.write_text(
        json.dumps(
            {
                "target": str(tmp_path / "sample.exe"),
                "sha256": "d" * 64,
                "run_id": "run-fail",
                "output": str(fail_output),
                "analysis_timeout_seconds": 60,
                "function_limit": 10,
                "string_limit": 10,
                "import_limit": 10,
            }
        ),
        encoding="utf-8",
    )
    fail_exits: list[int] = []
    _install_stub_ida_modules(
        monkeypatch,
        argv=["export_summary.py", str(fail_opts)],
        auto_wait_ok=False,
        exit_codes=fail_exits,
    )
    exporter.main()

    assert fail_exits == [1]
    error_file = fail_output.with_suffix(".error.json")
    assert error_file.is_file()
    err_payload = json.loads(error_file.read_text(encoding="utf-8"))
    assert "cancelled" in err_payload["error"]
    assert not fail_output.exists()


def test_exapool_dedupes_keys_guards_bools_and_handles_non_dict_results(tmp_path: Path) -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("mcp")

    mod = _load_exapool_module("exa_pool_mcp_batch17")
    pool = mod.KeyPool(home=tmp_path)
    (tmp_path / "keys.json").write_text(
        json.dumps({"keys": ["k1-abcdef123456", "k1-abcdef123456"]}),
        encoding="utf-8",
    )
    assert pool.load() == ["k1-abcdef123456"]
    assert len(pool.status()["keys"]) == 1

    assert mod.web_search_exa("test", numResults=True).startswith("ERROR:")
    assert mod.web_fetch_exa("https://example.invalid", maxCharacters=True).startswith("ERROR:")

    search_out = mod._format_search(
        {"results": [None, "bad", {"title": "ok", "url": "https://example.invalid"}]},
        "kid",
        0.0,
        "auto",
    )
    assert "Title: ok" in search_out
    assert "results=1" in search_out

    contents_out = mod._format_contents(
        {"results": [None], "statuses": ["bad"]},
        "kid",
        0.0,
    )
    assert "pages=0" in contents_out


def test_seo_audit_check_doc_counts_rejects_bad_json_and_silent_nonzero(monkeypatch: pytest.MonkeyPatch) -> None:
    import types

    seo = load_script_module("scripts/misc/seo_audit.py", "seo_audit_b27")

    monkeypatch.setattr(
        seo.subprocess,
        "run",
        lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout="[]"),
    )
    assert any("non-object JSON" in msg for msg in seo.check_doc_counts())

    monkeypatch.setattr(
        seo.subprocess,
        "run",
        lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout='{"failures": []}'),
    )
    assert any("exited 1 without reporting failures" in msg for msg in seo.check_doc_counts())

