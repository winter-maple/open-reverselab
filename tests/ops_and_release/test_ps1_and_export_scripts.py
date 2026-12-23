"""Regression tests for PowerShell tool scripts and IDA/Ghidra exporters."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from conftest import ROOT, load_script_module

pytestmark = pytest.mark.slow

PWSH_BIN = shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_install_tools_ps1_ast_git_clone_resilience_gobuster_and_maven(tmp_path: Path) -> None:
    ps1_path = ROOT / "scripts" / "misc" / "install_tools.ps1"
    src_text = ps1_path.read_text(encoding="utf-8-sig")
    assert "3.9.9" not in src_text, "hardcoded Maven 3.9.9 URL must be removed"
    assert "archive.apache.org/dist/maven/maven-3/" in src_text
    assert "apache-maven-*\\bin\\mvn.cmd" in src_text

    # Pre-create a valid jwt_tool dir so it succeeds AFTER a simulated failing dirsearch clone
    tools_dir = tmp_path / "tools"
    jwt_dir = tools_dir / "ctf-website" / "jwt_tool"
    jwt_dir.mkdir(parents=True)
    (jwt_dir / "jwt_tool.py").write_text("print('jwt')\n", encoding="utf-8")

    runner = tmp_path / "verify_install_tools.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null; $errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{ps1_path}' -Raw",
                "foreach ($fn in @('Invoke-NativeQuiet','Invoke-GitClone','New-ToolBat','Install-Dirsearch','Install-JwtTool','Select-LatestMavenVersionFromHtml')) {",
                "  $m = [regex]::Match($src, ('(?s)function ' + [regex]::Escape($fn) + ' \\{.*?\\r?\\n\\}'))",
                "  if (-not $m.Success) { throw \"Missing function: $fn\" }",
                "  Invoke-Expression $m.Value",
                "}",
                f"$toolsDir = '{tools_dir}'",
                # Simulate git failing during dirsearch clone; batch MUST continue into Install-JwtTool
                "function Invoke-NativeQuiet { param([string]$Command, [string[]]$Arguments = @()) return 128 }",
                "Install-Dirsearch 3>$null",
                "if (Test-Path (Join-Path $toolsDir 'bin\\dirsearch.bat')) { throw 'dirsearch.bat should not be created after failed clone' }",
                "Install-JwtTool",
                "if (-not (Test-Path (Join-Path $toolsDir 'bin\\jwt_tool.bat'))) { throw 'jwt_tool.bat should succeed after earlier failed clone' }",
                # New-ToolBat with nonexistent target must warn and skip without throwing
                "New-ToolBat -Name 'missing_tool' -Target (Join-Path $toolsDir 'does-not-exist.py') 3>$null",
                # Gobuster + GoTools release asset regex must match both GoReleaser x86_64 and amd64 conventions
                "$zipPat = '(?i)^gobuster(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\\.zip$'",
                "foreach ($asset in @('gobuster_Windows_x86_64.zip','gobuster_3.8.2_Windows_x86_64.zip','gobuster_3.6.0_windows_amd64.zip')) {",
                "  if ($asset -notmatch $zipPat) { throw \"Gobuster asset did not match: $asset\" }",
                "}",
                "$ffufPat = '(?i)^ffuf(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\\.zip$'",
                "if ('ffuf_2.1.0_windows_amd64.zip' -notmatch $ffufPat) { throw 'ffuf asset did not match' }",
                # Select-LatestMavenVersionFromHtml picks highest natural version (3.10.3 > 3.9.16 > 3.9.9)
                "$html = '<a href=\"3.9.9/\">3.9.9/</a><a href=\"3.9.16/\">3.9.16/</a><a href=\"3.10.3/\">3.10.3/</a>'",
                "$picked = Select-LatestMavenVersionFromHtml -Html $html",
                "if ($picked -ne '3.10.3') { throw \"Wrong maven version: $picked\" }",
                "$fb = Select-LatestMavenVersionFromHtml -Html '' -Fallback '3.9.11'",
                "if ($fb -ne '3.9.11') { throw \"Wrong maven fallback: $fb\" }",
                "Write-Output 'INSTALL_TOOLS_P2_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "INSTALL_TOOLS_P2_OK" in proc.stdout


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_scan_re_tools_ps1_ast_dynamic_build_tools_and_ida_detection(tmp_path: Path) -> None:
    scan_ps1 = ROOT / "tools" / "scan-re-tools.ps1"
    src_text = scan_ps1.read_text(encoding="utf-8-sig")
    assert "37.0.0" not in src_text, "hardcoded build-tools\\37.0.0 must be removed"
    assert "build-tools\\*\\aapt2.exe" in src_text
    assert "REVERSELAB_IDA_EXE" in src_text
    assert "IDA_HOME" in src_text

    # Build synthetic Android SDK build-tools versions + IDA 8.4 & 9.1 installations
    sdk_root = tmp_path / "AndroidSdk"
    for ver in ("35.0.0", "36.2.0"):
        bt = sdk_root / "build-tools" / ver
        bt.mkdir(parents=True)
        for tool_name in ("aapt2.exe", "apksigner.bat", "zipalign.exe", "d8.bat", "dexdump.exe"):
            (bt / tool_name).write_text("stub\n", encoding="ascii")

    pf_dir = tmp_path / "ProgramFiles"
    ida84 = pf_dir / "IDA Pro 8.4"
    ida91 = pf_dir / "IDA Professional 9.1"
    ida84.mkdir(parents=True)
    ida91.mkdir(parents=True)
    (ida84 / "ida64.exe").write_text("stub\n", encoding="ascii")
    (ida84 / "ida.exe").write_text("stub\n", encoding="ascii")
    (ida91 / "ida.exe").write_text("stub\n", encoding="ascii")

    ida_override = tmp_path / "custom-ida" / "idat64.exe"
    ida_override.parent.mkdir(parents=True)
    ida_override.write_text("stub\n", encoding="ascii")

    runner = tmp_path / "verify_scan_re_tools.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null; $errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{scan_ps1}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{scan_ps1}' -Raw",
                "foreach ($fn in @('Get-NaturalSortKey','Get-FileVersion','Get-IdaCandidatePaths','Resolve-ToolPath')) {",
                "  $m = [regex]::Match($src, ('(?s)function ' + [regex]::Escape($fn) + ' \\{.*?\\r?\\n\\}'))",
                "  if (-not $m.Success) { throw \"Missing function: $fn\" }",
                "  Invoke-Expression $m.Value",
                "}",
                # Dynamic Android build-tools discovers 36.2.0 over 35.0.0 for all 5 tools
                "foreach ($name in @('aapt2.exe','apksigner.bat','zipalign.exe','d8.bat','dexdump.exe')) {",
                f"  $hit = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{sdk_root}\\build-tools\\*\\' + $name); Commands = @() }})",
                "  $norm = ($hit.Path -replace '\\\\', '/')",
                "  if (-not $hit.Found -or $norm -notlike '*/36.2.0/*') { throw \"Wrong build-tools hit for $name : $($hit.Path)\" }",
                "}",
                # IDA 9.1 (ida.exe) beats IDA 8.4 (ida64.exe) via natural version sort
                f"$cands91 = Get-IdaCandidatePaths -IdaExeOverride '' -IdaHome '' -IdaDir '' -ProgramFilesDirs @('{pf_dir}') -RepoRoot '{tmp_path}' -SkipRegistry",
                "$hit91 = Resolve-ToolPath ([pscustomobject]@{ Candidates = $cands91; Commands = @() })",
                "$norm91 = ($hit91.Path -replace '\\\\', '/')",
                "if (-not $hit91.Found -or $norm91 -notlike '*IDA Professional 9.1/ida.exe') { throw \"Expected IDA 9.1 ida.exe, got: $($hit91.Path)\" }",
                # REVERSELAB_IDA_EXE override takes top priority
                f"$candsOv = Get-IdaCandidatePaths -IdaExeOverride '{ida_override}' -IdaHome '' -IdaDir '' -ProgramFilesDirs @('{pf_dir}') -RepoRoot '{tmp_path}' -SkipRegistry",
                "$hitOv = Resolve-ToolPath ([pscustomobject]@{ Candidates = $candsOv; Commands = @() })",
                "$normOv = ($hitOv.Path -replace '\\\\', '/')",
                "if (-not $hitOv.Found -or $normOv -notlike '*custom-ida/idat64.exe') { throw \"Expected override idat64.exe, got: $($hitOv.Path)\" }",
                "Write-Output 'SCAN_RE_TOOLS_P2_OK'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [PWSH_BIN, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(runner)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "SCAN_RE_TOOLS_P2_OK" in proc.stdout


def test_ida_export_summary_bounds_string_xrefs_and_skips_thunk_external_decompile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = load_script_module("scripts/_shared/ida/export_summary.py", "ida_export_b3b_test")

    FUNC_THUNK = 0x80
    SEG_XTRN = 1

    class _Func:
        def __init__(self, start_ea: int, flags: int = 0) -> None:
            self.start_ea = start_ea
            self.flags = flags

    class _Seg:
        def __init__(self, start_ea: int, end_ea: int, seg_type: int = 0) -> None:
            self.start_ea = start_ea
            self.end_ea = end_ea
            self.type = seg_type
            self.perm = 5

    class _Xref:
        def __init__(self, frm: int, to: int) -> None:
            self.frm = frm
            self.to = to
            self.type = 1
            self.iscode = True

    class _StrItem:
        def __init__(self, ea: int, text: str) -> None:
            self.ea = ea
            self._text = text
            self.length = len(text)

        def __str__(self) -> str:
            return self._text

    string_eas = [0x500000 + i * 0x10 for i in range(20)]
    exported_string_eas = set(string_eas[:3])

    class _Strings:
        def setup(self, **_kw: Any) -> None:
            return None

        def __iter__(self):
            return iter(_StrItem(ea, f"str_{i}") for i, ea in enumerate(string_eas))

    func_map = {
        0x401000: _Func(0x401000, flags=0),
        0x401100: _Func(0x401100, flags=FUNC_THUNK),
        0x401200: _Func(0x401200, flags=0),
    }
    seg_map = {
        0x401000: _Seg(0x401000, 0x4010FF, seg_type=0),
        0x401100: _Seg(0x401100, 0x4011FF, seg_type=0),
        0x401200: _Seg(0x401200, 0x4012FF, seg_type=SEG_XTRN),
    }

    xref_queries: list[int] = []
    decompiled_eas: list[int] = []

    def _xrefs_to(ea: int, flags: int = 0):
        xref_queries.append(ea)
        if ea in string_eas and ea not in exported_string_eas:
            raise AssertionError(f"XrefsTo must not scan strings beyond string_limit: {hex(ea)}")
        if ea == string_eas[0]:
            # Generator yielding 500 xrefs to verify xref_scan_limit stops early
            return (_Xref(0x401000 + idx, ea) for idx in range(500))
        return []

    ida_auto = types.ModuleType("ida_auto")
    ida_auto.auto_wait = lambda: True  # type: ignore[attr-defined]
    ida_bytes = types.ModuleType("ida_bytes")
    ida_bytes.get_flags = lambda ea: 1  # type: ignore[attr-defined]
    ida_bytes.is_code = lambda flags: True  # type: ignore[attr-defined]
    ida_bytes.is_loaded = lambda ea: True  # type: ignore[attr-defined]
    ida_funcs = types.ModuleType("ida_funcs")
    ida_funcs.FUNC_THUNK = FUNC_THUNK  # type: ignore[attr-defined]
    ida_funcs.get_func = lambda ea: func_map.get(ea)  # type: ignore[attr-defined]
    ida_funcs.get_func_name = lambda ea: f"fn_{ea:x}"  # type: ignore[attr-defined]
    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_get_procname = lambda: "metapc"  # type: ignore[attr-defined]
    ida_ida.inf_is_64bit = lambda: True  # type: ignore[attr-defined]
    ida_ida.inf_is_32bit_exactly = lambda: False  # type: ignore[attr-defined]
    ida_ida.inf_get_min_ea = lambda: 0x400000  # type: ignore[attr-defined]
    ida_ida.inf_get_max_ea = lambda: 0x600000  # type: ignore[attr-defined]
    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_kernwin.get_kernel_version = lambda: "9.0"  # type: ignore[attr-defined]
    ida_lines = types.ModuleType("ida_lines")
    ida_lines.tag_remove = lambda text: text  # type: ignore[attr-defined]
    ida_loader = types.ModuleType("ida_loader")
    ida_loader.get_file_type_name = lambda: "PE"  # type: ignore[attr-defined]
    ida_nalt = types.ModuleType("ida_nalt")
    ida_nalt.STRTYPE_C = 0  # type: ignore[attr-defined]
    ida_nalt.STRTYPE_C_16 = 1  # type: ignore[attr-defined]
    ida_nalt.get_import_module_qty = lambda: 0  # type: ignore[attr-defined]
    ida_nalt.get_import_module_name = lambda idx: ""  # type: ignore[attr-defined]
    ida_nalt.enum_import_names = lambda idx, cb: None  # type: ignore[attr-defined]
    ida_nalt.get_imagebase = lambda: 0x400000  # type: ignore[attr-defined]
    ida_segment = types.ModuleType("ida_segment")
    ida_segment.SEG_XTRN = SEG_XTRN  # type: ignore[attr-defined]
    ida_segment.SEGPERM_READ = 4  # type: ignore[attr-defined]
    ida_segment.SEGPERM_WRITE = 2  # type: ignore[attr-defined]
    ida_segment.SEGPERM_EXEC = 1  # type: ignore[attr-defined]
    ida_segment.getseg = lambda ea: seg_map.get(ea)  # type: ignore[attr-defined]
    ida_segment.get_segm_name = lambda seg: f".seg_{seg.start_ea:x}"  # type: ignore[attr-defined]
    idautils = types.ModuleType("idautils")
    idautils.Strings = _Strings  # type: ignore[attr-defined]
    idautils.Functions = lambda: list(func_map.keys())  # type: ignore[attr-defined]
    idautils.Segments = lambda: list(seg_map.keys())  # type: ignore[attr-defined]
    idautils.Chunks = lambda ea: [(ea, ea + 0x10)]  # type: ignore[attr-defined]
    idautils.FuncItems = lambda ea: [ea]  # type: ignore[attr-defined]
    idautils.XrefsTo = _xrefs_to  # type: ignore[attr-defined]
    idautils.XrefsFrom = lambda ea, flags=0: []  # type: ignore[attr-defined]
    idc = types.ModuleType("idc")
    idc.get_type = lambda ea: ""  # type: ignore[attr-defined]
    ida_hexrays = types.ModuleType("ida_hexrays")
    ida_hexrays.init_hexrays_plugin = lambda: True  # type: ignore[attr-defined]
    ida_hexrays.decompile = lambda ea: (decompiled_eas.append(ea) or f"void fn_{ea:x}() {{}}")  # type: ignore[attr-defined]

    for name, mod in {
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
        "ida_hexrays": ida_hexrays,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    result = exporter.export(
        {
            "target": str(tmp_path / "big.exe"),
            "sha256": "e" * 64,
            "run_id": "run-b3b",
            "output": str(tmp_path / "out.json"),
            "analysis_timeout_seconds": 60,
            "function_limit": 10,
            "string_limit": 3,
            "import_limit": 10,
            "xref_scan_limit": 64,
        }
    )

    assert result["strings_total"] == 20
    assert result["strings_returned"] == 3
    assert result["strings"][0]["reference_count"] == 64
    assert len(result["strings"][0]["xrefs"]) == 32
    assert set(ea for ea in xref_queries if ea in string_eas) == exported_string_eas

    # Hex-Rays decompile MUST only run on normal functions (skipped for thunk and external)
    assert decompiled_eas == [0x401000]
    by_entry = {f["entry"]: f for f in result["functions"]}
    assert by_entry["0x401000"]["decompile"]["status"] == "ok"
    assert by_entry["0x401100"]["thunk"] is True
    assert by_entry["0x401100"]["decompile"] == {
        "status": "skipped",
        "preview": "",
        "reason": "external_or_thunk",
    }
    assert by_entry["0x401200"]["external"] is True
    assert by_entry["0x401200"]["decompile"] == {
        "status": "skipped",
        "preview": "",
        "reason": "external_or_thunk",
    }


def test_ghidra_export_summary_java_guards_null_addresses() -> None:
    java_path = ROOT / "scripts" / "_shared" / "ghidra" / "ReverseLabExportSummary.java"
    src = java_path.read_text(encoding="utf-8")

    # Brace balance sanity check
    assert src.count("{") == src.count("}")

    # getAddress() return value must be null-checked before refs.getReferencesTo(stringAddress)
    assert re.search(
        r"Address\s+stringAddress\s*=.*?getAddressFactory\(\)\.getAddress\(.*?\);\s*"
        r"if\s*\(\s*stringAddress\s*!=\s*null\s*\)\s*\{\s*"
        r"ReferenceIterator\s+iter\s*=\s*refs\.getReferencesTo\(stringAddress\);",
        src,
        re.S,
    )
    # Imports xref loop must also null-check symbol.getAddress()
    assert re.search(
        r"Address\s+symbolAddress\s*=\s*symbol\.getAddress\(\);\s*"
        r"if\s*\(\s*symbolAddress\s*!=\s*null\s*\)\s*\{\s*"
        r"ReferenceIterator\s+iter\s*=\s*refs\.getReferencesTo\(symbolAddress\);",
        src,
        re.S,
    )

