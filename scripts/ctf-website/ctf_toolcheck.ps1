<#
.SYNOPSIS
    Web CTF 工具可用性检查
.DESCRIPTION
    检查 tools/ctf-website/ 下各工具的安装状态。
    工具不一定装在仓库内（nmap 走系统安装 + tools\bin 包装），因此每项给一组候选路径，
    命中第一个存在的即算已安装；候选都没命中时再退回 PATH 查找，避免误报 Missing。
#>

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

Write-Host "`n=== CTF Website Tool Check ===`n" -ForegroundColor Cyan

$tools = [ordered]@{
    "sqlmap"     = @("tools\ctf-website\sqlmap\sqlmap.py")
    "dirsearch"  = @("tools\ctf-website\dirsearch\dirsearch.py")
    "jwt_tool"   = @("tools\ctf-website\jwt_tool\jwt_tool.py")
    "tplmap"     = @("tools\ctf-website\tplmap\tplmap.py")
    "exploitdb"  = @("tools\ctf-website\exploitdb\searchsploit")
    "nmap"       = @("tools\windows\nmap\nmap.exe", "tools\bin\nmap.bat", "C:\Program Files (x86)\Nmap\nmap.exe")
    "Burp Suite" = @("tools\ctf-website\burp\burpsuite_*.jar")
}

function Resolve-ToolCandidate {
    param([string]$Candidate)

    $expanded = if ([IO.Path]::IsPathRooted($Candidate)) { $Candidate } else { Join-Path $root $Candidate }
    if ($Candidate -match '\*') {
        $hit = Get-ChildItem -Path (Split-Path $expanded -Parent) -Filter (Split-Path $expanded -Leaf) -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($hit) { return $hit.FullName }
        return $null
    }
    if (Test-Path -LiteralPath $expanded) { return $expanded }
    return $null
}

foreach ($tool in $tools.GetEnumerator()) {
    $resolved = $null
    foreach ($candidate in $tool.Value) {
        $resolved = Resolve-ToolCandidate -Candidate $candidate
        if ($resolved) { break }
    }
    if (-not $resolved) {
        $cmd = Get-Command $tool.Key -ErrorAction SilentlyContinue
        if ($cmd) { $resolved = $cmd.Source }
    }

    $status = if ($resolved) {
        "✓ Installed — $resolved"
    } else {
        "✗ Missing — run: .\scripts\misc\install_tools.ps1 -CTF"
    }
    Write-Host "  $($tool.Key): $status"
}

Write-Host "`nDone.`n"
