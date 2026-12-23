"""包装器生成器回归测试（install_tools.ps1 / install_missing_tools.ps1）。

`tools/bin/*.bat` 是人和 Agent 在本仓库调用外部工具的入口。生成器有三条容易踩的线：

  1. **绝对路径** —— 若把 `Resolve-Path` 的绝对结果写进包装器，仓库一搬迁
     （本仓库 2026-10-07 从 C 盘用户目录整体迁到 E 盘）所有包装器同时失效，
     得人工逐个重写。
  2. **`.jar` 目标** —— cmd 下直接执行 `"x.jar"` 会静默退出 0、什么都不做。
  3. **无扩展名的 `#!` 脚本**（如 exploitdb 的 `searchsploit`）—— cmd 既不看 shebang
     也不按 PATHEXT 解析，直接执行会报「文件名、目录名或卷标语法不正确」。
  4. **bash 是否真能用** —— Win11 默认自带 `System32\bash.exe`（WSL 存根），
     `Get-Command bash` 会命中它，但 WSL 的 bash 不转换 Windows 路径，脚本照样跑不了。

这里守住这四条：静态断言生成器体，行为断言实际产出的包装器内容。
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
INSTALL_TOOLS = ROOT / "scripts" / "misc" / "install_tools.ps1"
INSTALL_MISSING = ROOT / "scripts" / "ctf-website" / "install_missing_tools.ps1"

_ABS_DRIVE = re.compile(r"[A-Za-z]:\\")

GENERATORS = [
    pytest.param(INSTALL_TOOLS, "New-ToolBat", id="install_tools.New-ToolBat"),
    pytest.param(
        INSTALL_MISSING, "New-PythonWrapper", id="install_missing_tools.New-PythonWrapper"
    ),
]


def _function_body(script: Path, name: str) -> str:
    src = script.read_text(encoding="utf-8-sig")
    match = re.search(rf"function {re.escape(name)} \{{.*?\n\}}", src, re.S)
    assert match, f"{script.name} 必须定义 {name}"
    return match.group(0)


def _generate(script: Path, func: str, tmp_path: Path, targets: dict[str, Path]) -> dict[str, str]:
    """真跑一遍生成器，返回 {cmd_name: 包装器内容}。无 pwsh 时 skip。"""
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("pwsh / powershell 不可用")

    bin_dir = tmp_path / "tools" / "bin"
    bin_dir.mkdir(parents=True)
    lines = [
        "$ErrorActionPreference='Stop'",
        f"$src = Get-Content -LiteralPath '{script}' -Raw",
        f"$m = [regex]::Match($src, '(?s)function {func} \\{{.*?\\r?\\n\\}}')",
        "Invoke-Expression $m.Value",
        f"$toolsDir = '{tmp_path / 'tools'}'",
    ]
    for cmd_name, target in targets.items():
        if func == "New-ToolBat":
            lines.append(f"New-ToolBat -Name '{cmd_name}' -Target '{target}'")
        else:
            lines.append(
                f"New-PythonWrapper -CmdName '{cmd_name}' "
                f"-ScriptPath '{target}' -BinDir '{bin_dir}'"
            )

    script_file = tmp_path / "gen.ps1"
    script_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(script_file)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stderr

    return {
        cmd_name: (bin_dir / f"{cmd_name}.bat").read_text(encoding="ascii")
        for cmd_name in targets
    }


@pytest.mark.parametrize("script, name", GENERATORS)
def test_generator_emits_relative_path(script, name):
    """包装器必须靠 %~dp0 相对定位，不能写死盘符绝对路径。"""
    body = _function_body(script, name)
    assert "%~dp0" in body
    assert not _ABS_DRIVE.search(body), "生成模板里不应出现盘符绝对路径"


def test_tool_bat_declares_all_launchers():
    """`New-ToolBat` 静态上必须覆盖 python / java -jar / bash 三种前缀。"""
    body = _function_body(INSTALL_TOOLS, "New-ToolBat")
    assert '".py"' in body and '"python "' in body
    assert '".jar"' in body and '"java -jar "' in body
    assert '".sh"' in body and '"bash "' in body
    assert "OpenRead" in body, "需要读首两字节判断 #! shebang"


def test_python_wrapper_uses_python():
    body = _function_body(INSTALL_MISSING, "New-PythonWrapper")
    assert "python " in body


def test_tool_bat_launcher_selection(tmp_path):
    """按扩展名 / shebang 选择启动器，且不写盘符绝对路径。"""
    sub = tmp_path / "tools" / "s"
    sub.mkdir(parents=True)
    targets = {
        "a_py": sub / "a.py",
        "b_jar": sub / "b.jar",
        "c_exe": sub / "c.exe",
        "d_shebang": sub / "d",       # 无扩展名 + #!
        "e_sh": sub / "e.sh",
    }
    for path in targets.values():
        path.write_bytes(b"")
    targets["d_shebang"].write_bytes(b"#!/bin/sh\n")

    wrappers = _generate(INSTALL_TOOLS, "New-ToolBat", tmp_path, targets)

    assert "python " in wrappers["a_py"]
    assert "java -jar " in wrappers["b_jar"]
    assert "bash " in wrappers["d_shebang"], wrappers["d_shebang"]
    assert "bash " in wrappers["e_sh"]
    for text in wrappers.values():
        assert "%~dp0" in text
        assert not _ABS_DRIVE.search(text), text
    assert "python " not in wrappers["c_exe"]
    assert "bash " not in wrappers["c_exe"]
    assert "java -jar " not in wrappers["c_exe"]


@pytest.mark.parametrize("script, name", GENERATORS)
def test_generated_wrapper_is_portable(script, name, tmp_path):
    """生成器产出的包装器应含 %~dp0 且不含盘符路径。"""
    sub = tmp_path / "tools" / "s"
    sub.mkdir(parents=True)
    target = sub / "thing.jar"
    target.write_bytes(b"")

    wrappers = _generate(script, name, tmp_path, {"thing": target})
    wrapper = wrappers["thing"]
    assert "%~dp0" in wrapper
    assert not _ABS_DRIVE.search(wrapper), wrapper
    if name == "New-ToolBat":
        assert "java -jar" in wrapper, wrapper


def test_tool_bat_probes_bash_usability():
    """shebang 目标必须真探测 bash 能否按 Windows 路径访问脚本，
    而不是只查 `Get-Command`（Win11 的 WSL 存根会骗过存在性检查）。"""
    body = _function_body(INSTALL_TOOLS, "New-ToolBat")
    assert "Get-Command bash" in body
    assert 'test -f "$1"' in body, "需要实际探测，而非仅存在性检查"
    assert "Write-Warning" in body


def test_tool_bat_warns_when_bash_missing(tmp_path):
    """缺 bash 时只警告、仍生成包装器（fail-open，不锁死安装）。"""
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("pwsh / powershell 不可用")

    sub = tmp_path / "tools" / "s"
    sub.mkdir(parents=True)
    target = sub / "thing"  # 无扩展名 + shebang
    target.write_bytes(b"#!/bin/sh\n")

    script_file = tmp_path / "gen.ps1"
    script_file.write_text(
        "$ErrorActionPreference='Continue'\n"
        f"$src = Get-Content -LiteralPath '{INSTALL_TOOLS}' -Raw\n"
        "$m = [regex]::Match($src, '(?s)function New-ToolBat \\{.*?\\r?\\n\\}')\n"
        "Invoke-Expression $m.Value\n"
        f"$toolsDir = '{tmp_path / 'tools'}'\n"
        "$env:PATH = ''\n"  # 任何位置都找不到 bash
        f"$out = New-ToolBat -Name 'thing' -Target '{target}' 3>&1\n"
        "$w = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })\n"
        "Write-Output ('WARNCOUNT=' + $w.Count)\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(script_file)], capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr
    assert "WARNCOUNT=1" in proc.stdout, proc.stdout

    wrapper = (tmp_path / "tools" / "bin" / "thing.bat").read_text(encoding="ascii")
    assert "bash " in wrapper, wrapper


def test_on_disk_wrappers_contain_no_absolute_paths():
    """磁盘上现存的 tools/bin/*.bat 必须都是可迁移的。

    此前只有"生成逻辑"有测试：7 月手写、不归生成器管的包装器（sqlmap.bat /
    burp.bat 等）不在覆盖范围内，仓库搬迁后它们会静默失效 —— 本仓库 2026-10-07
    从 C 盘迁到 E 盘时正是靠人工逐个重写才发现。
    """
    bin_dir = ROOT / "tools" / "bin"
    if not bin_dir.is_dir():
        pytest.skip("tools/bin 不存在（linked worktree 或未 bootstrap）")

    wrappers = sorted(bin_dir.glob("*.bat"))
    if not wrappers:
        pytest.skip("tools/bin 下没有包装器")

    offenders = []
    for wrapper in wrappers:
        try:
            text = wrapper.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _ABS_DRIVE.search(text):
            offenders.append(wrapper.name)

    assert not offenders, (
        "以下包装器含盘符绝对路径，仓库搬迁后会失效："
        + ", ".join(offenders)
        + "。用 scripts/misc/bootstrap.ps1 -Force 或 install_tools.ps1 重新生成。"
    )


def test_install_missing_tools_has_no_absolute_path_fallback():
    """Resolve-Path 失败时不得回退成绝对路径 —— 那正是要消除的缺陷。"""
    body = _function_body(INSTALL_MISSING, "New-PythonWrapper")
    assert "return" in body, "无法解析相对路径时应跳过，而不是写绝对路径"
    assert _ABS_DRIVE.search(body) is None or "Write-Warning" in body
