"""Regression tests for PowerShell wrapper scripts and scan-re-tools.ps1."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT

pytestmark = pytest.mark.slow

PWSH_BIN = shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_install_missing_tools_ps1_ast_and_py_shebang_wrapper(tmp_path: Path) -> None:
    ps1_path = ROOT / "scripts" / "ctf-website" / "install_missing_tools.ps1"
    tools_dir = tmp_path / "tools" / "ctf-website"
    bin_dir = tools_dir / "bin"
    (tools_dir / "sqlmap").mkdir(parents=True)
    bin_dir.mkdir(parents=True)

    # .py with Unix shebang MUST use python, NOT bash!
    py_with_shebang = tools_dir / "sqlmap" / "sqlmap.py"
    py_with_shebang.write_bytes(b"#!/usr/bin/env python3\nprint('ok')\n")

    jar_file = tools_dir / "tool.jar"
    jar_file.write_bytes(b"PK\x03\x04")

    sh_file = tools_dir / "helper.sh"
    sh_file.write_bytes(b"#!/bin/sh\necho hi\n")

    noext_shebang = tools_dir / "searchsploit"
    noext_shebang.write_bytes(b"#!/usr/bin/env bash\necho hi\n")

    runner = tmp_path / "check_ps1.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                "$tokens = $null",
                "$errors = $null",
                f"[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$tokens, [ref]$errors) | Out-Null",
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }",
                f"$src = Get-Content -LiteralPath '{ps1_path}' -Raw",
                "$m = [regex]::Match($src, '(?s)function New-PythonWrapper \\{.*?\\r?\\n\\}')",
                "if (-not $m.Success) { throw 'New-PythonWrapper not found' }",
                "Invoke-Expression $m.Value",
                f"New-PythonWrapper -CmdName 'sqlmap' -ScriptPath '{py_with_shebang}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'tool' -ScriptPath '{jar_file}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'helper' -ScriptPath '{sh_file}' -BinDir '{bin_dir}' -Overwrite",
                f"New-PythonWrapper -CmdName 'searchsploit' -ScriptPath '{noext_shebang}' -BinDir '{bin_dir}' -Overwrite",
                "Write-Output 'PS1_OK'",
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
    assert "PS1_OK" in proc.stdout

    sqlmap_bat = (bin_dir / "sqlmap.bat").read_text(encoding="ascii")
    tool_bat = (bin_dir / "tool.bat").read_text(encoding="ascii")
    helper_bat = (bin_dir / "helper.bat").read_text(encoding="ascii")
    searchsploit_bat = (bin_dir / "searchsploit.bat").read_text(encoding="ascii")

    assert 'python "%~dp0' in sqlmap_bat, sqlmap_bat
    assert "bash " not in sqlmap_bat, sqlmap_bat
    assert 'java -jar "%~dp0' in tool_bat, tool_bat
    assert 'bash "%~dp0' not in tool_bat
    assert 'bash "%~dp0' in helper_bat, helper_bat
    assert 'bash "%~dp0' in searchsploit_bat, searchsploit_bat



@pytest.mark.skipif(PWSH_BIN is None, reason="pwsh / powershell not available")
def test_scan_re_tools_natural_version_sort_and_ps1_param_guards(tmp_path: Path) -> None:
    scan_ps1 = ROOT / "tools" / "scan-re-tools.ps1"
    frida_ps1 = ROOT / "scripts" / "android" / "install_frida_server.ps1"
    new_chal_ps1 = ROOT / "scripts" / "ctf-website" / "ctf_new_challenge.ps1"

    # Build synthetic versioned dirs to verify 3.10.3 beats 3.9.11 and 12.2 beats 12.1.2
    for rel in (
        "tools/common/apache-maven-3.9.11/bin/mvn.cmd",
        "tools/common/apache-maven-3.10.3/bin/mvn.cmd",
        "tools/common/ghidra_12.1.2_PUBLIC/ghidraRun.bat",
        "tools/common/ghidra_12.2_PUBLIC/ghidraRun.bat",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("rem stub\n", encoding="ascii")

    runner = tmp_path / "verify_ps1_fixes.ps1"
    runner.write_text(
        "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                f"$scanSrc = Get-Content -LiteralPath '{scan_ps1}' -Raw",
                "$m1 = [regex]::Match($scanSrc, '(?s)function Get-NaturalSortKey \\{.*?\\r?\\n\\}')",
                "$m2 = [regex]::Match($scanSrc, '(?s)function Get-FileVersion \\{.*?\\r?\\n\\}')",
                "$m3 = [regex]::Match($scanSrc, '(?s)function Resolve-ToolPath \\{.*?\\r?\\n\\}')",
                "Invoke-Expression $m1.Value; Invoke-Expression $m2.Value; Invoke-Expression $m3.Value",
                f"$mvn = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{tmp_path}\\tools\\common\\apache-maven-*\\bin\\mvn.cmd'); Commands = @() }})",
                "if ($mvn.Path -notlike '*apache-maven-3.10.3*') { throw \"wrong maven picked: $($mvn.Path)\" }",
                f"$gh = Resolve-ToolPath ([pscustomobject]@{{ Candidates = @('{tmp_path}\\tools\\common\\ghidra_*_PUBLIC\\ghidraRun.bat'); Commands = @() }})",
                "if ($gh.Path -notlike '*ghidra_12.2_PUBLIC*') { throw \"wrong ghidra picked: $($gh.Path)\" }",
                # install_frida_server.ps1 rejects bad serial and '/' remote path before touching adb
                "$failedBadSerial = $false",
                f"try {{ & '{frida_ps1}' -Serial '-s evil' }} catch {{ $failedBadSerial = $true }}",
                "if (-not $failedBadSerial) { throw 'expected bad serial to fail' }",
                "$failedRootPath = $false",
                f"try {{ & '{frida_ps1}' -RemotePath '/' }} catch {{ $failedRootPath = $true }}",
                "if (-not $failedRootPath) { throw 'expected root RemotePath to fail' }",
                # ctf_new_challenge.ps1 rejects traversal board
                "$failedBadBoard = $false",
                f"try {{ & '{new_chal_ps1}' -Name 'demo' -Board '..\\..\\evil' -Root '{tmp_path}' }} catch {{ $failedBadBoard = $true }}",
                "if (-not $failedBadBoard) { throw 'expected bad board to fail' }",
                "Write-Output 'PS1_P0_OK'",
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
    assert "PS1_P0_OK" in proc.stdout
