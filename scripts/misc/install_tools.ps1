<#
.SYNOPSIS
    ReverseLab 工具一键安装脚本
.DESCRIPTION
    自动下载和安装所有逆向工程工具到 tools/ 目录。
    支持分类安装：-All | -Android | -Windows | -CTF | -Common | -Skills
.EXAMPLE
    .\install_tools.ps1 -All          # 安装全部工具
    .\install_tools.ps1 -CTF          # 只装 Web CTF 工具
    .\install_tools.ps1 -Android -Windows  # 装 Android + Windows
#>

param(
    [switch]$All,
    [switch]$Android,
    [switch]$Windows,
    [switch]$CTF,
    [switch]$Common,
    [switch]$Skills,
    [switch]$GoTools
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$toolsDir = Join-Path $root "tools"
$downloadsDir = Join-Path $toolsDir "common\downloads"

# Ensure downloads directory exists
New-Item -ItemType Directory -Force -Path $downloadsDir | Out-Null

# If no flag specified, show help
if (-not ($All -or $Android -or $Windows -or $CTF -or $Common -or $Skills -or $GoTools)) {
    Write-Host @"
ReverseLab 工具安装脚本
=======================
用法: .\install_tools.ps1 [选项]

选项:
  -All        安装全部工具
  -Android    安装 Android 工具 (apktool, jadx, uber-apk-signer)
  -Windows    安装 Windows 工具 (Cutter, PE-bear, DiE, HxD, Procmon, ProcDump, Frida; x64dbg/Scylla 需手动下载)
  -CTF        安装 Web CTF 工具 (sqlmap, dirsearch, nmap, jwt_tool 等)
  -Common     安装通用工具 (Ghidra, Maven)
  -GoTools    安装 Go 生态工具 (ffuf, gobuster, httpx, nuclei, katana)
  -Skills     安装 MCP 技能 (GhidraMCP, JSHookLocal, ReverseLabToolsMCP)

示例:
  .\install_tools.ps1 -All
  .\install_tools.ps1 -CTF -GoTools
"@
    exit
}

# ── Helper Functions ──

function Invoke-Download {
    param([string]$Url, [string]$Output)
    Write-Host "  Downloading: $Url" -ForegroundColor Gray
    $prevProgress = $ProgressPreference
    try {
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $Url -OutFile $Output -UseBasicParsing
        if (-not (Test-Path -LiteralPath $Output) -or (Get-Item -LiteralPath $Output).Length -eq 0) {
            Write-Warning "  Download produced empty/missing file: $Output"
            return $false
        }
        return $true
    } catch {
        Write-Warning "  Download failed: $Url"
        Write-Warning "  Error: $_"
        return $false
    } finally {
        $ProgressPreference = $prevProgress
    }
}

function Invoke-NativeQuiet {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [string[]]$Arguments = @()
    )
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & $Command @Arguments 2>&1 | Out-Null
        return $LASTEXITCODE
    } catch {
        Write-Warning "  Command failed to execute ($Command): $_"
        return -1
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

function Invoke-GitClone {
    param([string]$Url, [string]$Path, [bool]$Shallow = $true)
    if (Test-Path -LiteralPath $Path) {
        Write-Host "  Already exists: $Path, skipping." -ForegroundColor Yellow
        return $true
    }
    Write-Host "  Cloning: $Url -> $Path" -ForegroundColor Gray
    $gitArgs = @("clone")
    if ($Shallow) { $gitArgs += @("--depth", "1") }
    $gitArgs += @($Url, $Path)
    $rc = Invoke-NativeQuiet -Command "git" -Arguments $gitArgs
    if ($rc -ne 0) {
        Write-Warning "  Clone failed: $Url"
        return $false
    }
    return (Test-Path -LiteralPath $Path)
}

function New-ToolBat {
    param([string]$Name, [string]$Target)
    if (-not (Test-Path -LiteralPath $Target)) {
        Write-Warning "  Target not found for wrapper '$Name': $Target (skipping wrapper)"
        return
    }
    $batDir = Join-Path $toolsDir "bin"
    New-Item -ItemType Directory -Force -Path $batDir | Out-Null
    $batPath = Join-Path $batDir "$Name.bat"
    # 写 %~dp0 相对路径：仓库整体搬迁或工具重装后都不必再改绝对路径。
    Push-Location $batDir
    try {
        $relTarget = Resolve-Path -LiteralPath $Target -Relative
    } finally {
        Pop-Location
    }
    # .jar 不能直接执行；无扩展名的 #! 脚本（如 exploitdb 的 searchsploit）
    # 在 cmd 下也不可执行，必须显式交给 bash。
    $ext = [IO.Path]::GetExtension($relTarget).ToLowerInvariant()
    $isShebang = $false
    if (-not $ext -or $ext -eq ".sh") {
        $stream = [IO.File]::OpenRead($Target)
        try {
            $isShebang = ($stream.ReadByte() -eq 0x23 -and $stream.ReadByte() -eq 0x21)
        } finally {
            $stream.Close()
        }
    }
    if ($ext -eq ".py") {
        $prefix = "python "
    } elseif ($ext -eq ".jar") {
        $prefix = "java -jar "
    } elseif ($ext -eq ".sh" -or $isShebang) {
        $prefix = "bash "
        # 包装器照生成，但要确认 bash 真能按 Windows 路径访问到脚本：
        # Git Bash / MSYS / Cygwin 会做路径转换，WSL 的不会。Win11 默认自带
        # System32 下的 bash.exe（WSL 存根），所以不能只查 Get-Command。
        $bashOk = $false
        if (Get-Command bash -ErrorAction SilentlyContinue) {
            try {
                & bash -c 'test -f "$1"' _ $Target 2>$null
                $bashOk = ($LASTEXITCODE -eq 0)
            } catch {
                $bashOk = $false
            }
        }
        if (-not $bashOk) {
            Write-Warning "bash 不可用（或只有 WSL 的 bash，无法按 Windows 路径访问脚本）：$Name.bat 已生成，但运行时会失败。请装 Git Bash。"
        }
    } else {
        $prefix = ""
    }
    @"
@echo off
$prefix"%~dp0$relTarget" %*
"@ | Out-File -FilePath $batPath -Encoding ASCII
    Write-Host "    Wrapper: $batPath" -ForegroundColor Gray
}

function Get-GitHubLatestRelease {
    param([string]$Repo)
    $url = "https://api.github.com/repos/$Repo/releases/latest"
    try {
        $response = Invoke-RestMethod -Uri $url -UseBasicParsing
        return $response
    } catch {
        Write-Warning "  Failed to fetch latest release for $Repo"
        return $null
    }
}

function Get-GitHubLatestAssetUrl {
    param([string]$Repo, [string]$Pattern)
    $release = Get-GitHubLatestRelease -Repo $Repo
    if (-not $release) { return $null }
    foreach ($asset in $release.assets) {
        if ($asset.name -match $Pattern) {
            return $asset.browser_download_url
        }
    }
    Write-Warning "  No asset matching '$Pattern' found in latest release of $Repo"
    return $null
}

# ═══════════════════════════════════════════
# ANDROID TOOLS
# ═══════════════════════════════════════════

function Install-Apktool {
    Write-Host "`n[Android] apktool" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "android\apktool"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    # Download latest apktool.jar
    $jarUrl = "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.11.0.jar"
    $jarPath = Join-Path $dir "apktool.jar"
    if (-not (Test-Path $jarPath)) {
        if (-not (Invoke-Download -Url $jarUrl -Output $jarPath)) { return }
    } else {
        Write-Host "  apktool.jar exists, skipping." -ForegroundColor Yellow
    }

    # Download apktool.bat wrapper
    $batUrl = "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat"
    $batPath = Join-Path $dir "apktool.bat"
    if (-not (Test-Path $batPath)) {
        if (-not (Invoke-Download -Url $batUrl -Output $batPath)) { return }
    }

    New-ToolBat -Name "apktool" -Target $batPath
    Write-Host "  apktool done." -ForegroundColor Green
}

function Install-Jadx {
    Write-Host "`n[Android] jadx" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "android\jadx"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = Get-GitHubLatestAssetUrl -Repo "skylot/jadx" -Pattern "jadx-gui-.*-with-jre-win\.zip"
    if (-not $url) { return }

    $zip = Join-Path $downloadsDir "jadx-latest.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting jadx..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    New-ToolBat -Name "jadx-gui" -Target (Join-Path $dir "bin\jadx-gui.bat")
    New-ToolBat -Name "jadx" -Target (Join-Path $dir "bin\jadx.bat")
    Write-Host "  jadx done." -ForegroundColor Green
}

function Install-UberApkSigner {
    Write-Host "`n[Android] uber-apk-signer" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "android\uber-apk-signer"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = Get-GitHubLatestAssetUrl -Repo "patrickfav/uber-apk-signer" -Pattern "uber-apk-signer-.*\.jar"
    if (-not $url) { return }

    $jarPath = Join-Path $dir "uber-apk-signer.jar"
    if (-not (Invoke-Download -Url $url -Output $jarPath)) { return }
    New-ToolBat -Name "uber-apk-signer" -Target $jarPath
    Write-Host "  uber-apk-signer done." -ForegroundColor Green
}

# ═══════════════════════════════════════════
# WINDOWS TOOLS
# ═══════════════════════════════════════════

function Install-Cutter {
    Write-Host "`n[Windows] Cutter" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "windows\Cutter"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = Get-GitHubLatestAssetUrl -Repo "rizinorg/cutter" -Pattern "Cutter-.*-Windows-x86_64\.zip"
    if (-not $url) { return }

    $zip = Join-Path $downloadsDir "cutter-latest.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting Cutter..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    # Find cutter.exe
    $exe = Get-ChildItem -Path $dir -Recurse -Name "Cutter.exe" | Select-Object -First 1
    if ($exe) {
        New-ToolBat -Name "cutter" -Target (Join-Path $dir $exe)
    }
    Write-Host "  Cutter done." -ForegroundColor Green
}

function Install-PEBear {
    Write-Host "`n[Windows] PE-bear" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "windows\PE-bear"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = Get-GitHubLatestAssetUrl -Repo "hasherezade/pe-bear" -Pattern "PE-bear_.*_win_.*\.zip"
    if (-not $url) { return }

    $zip = Join-Path $downloadsDir "pebear-latest.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting PE-bear..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    New-ToolBat -Name "pe-bear" -Target (Join-Path $dir "PE-bear.exe")
    Write-Host "  PE-bear done." -ForegroundColor Green
}

function Install-DiE {
    Write-Host "`n[Windows] Detect It Easy" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "windows\die"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = Get-GitHubLatestAssetUrl -Repo "horsicq/Detect-It-Easy" -Pattern "die_win64_portable_.*\.zip"
    if (-not $url) { return }

    $zip = Join-Path $downloadsDir "die-latest.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting DiE..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    New-ToolBat -Name "diec" -Target (Join-Path $dir "diec.exe")
    New-ToolBat -Name "die" -Target (Join-Path $dir "die.exe")
    Write-Host "  DiE done." -ForegroundColor Green
}

function Install-HxD {
    Write-Host "`n[Windows] HxD" -ForegroundColor Cyan
    Write-Host "  HxD requires manual installation." -ForegroundColor Yellow
    Write-Host "  Download from: https://mh-nexus.de/en/downloads.php?product=HxD20" -ForegroundColor Yellow
    Write-Host "  After install, create shortcut or add to tools/windows/HxD/" -ForegroundColor Yellow
}

function Install-Procmon {
    Write-Host "`n[Windows] Process Monitor" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "windows\ProcessMonitor"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = "https://download.sysinternals.com/files/ProcessMonitor.zip"
    $zip = Join-Path $downloadsDir "procmon.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting Procmon..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    New-ToolBat -Name "procmon" -Target (Join-Path $dir "Procmon.exe")
    Write-Host "  Procmon done." -ForegroundColor Green
}

function Install-ProcDump {
    Write-Host "`n[Windows] ProcDump" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "windows\procdump"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $url = "https://download.sysinternals.com/files/Procdump.zip"
    $zip = Join-Path $downloadsDir "procdump.zip"
    if (-not (Invoke-Download -Url $url -Output $zip)) { return }
    Write-Host "  Extracting ProcDump..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $dir -Force

    New-ToolBat -Name "procdump" -Target (Join-Path $dir "procdump.exe")
    Write-Host "  ProcDump done." -ForegroundColor Green
}

function Install-X64dbg {
    Write-Host "`n[Windows] x64dbg" -ForegroundColor Cyan
    Write-Host "  x64dbg requires manual installation." -ForegroundColor Yellow
    Write-Host "  Download from: https://github.com/x64dbg/x64dbg/releases" -ForegroundColor Yellow
    Write-Host "  Or via chocolatey: choco install x64dbg" -ForegroundColor Yellow
    Write-Host "  Extract to: tools/windows/x64dbg/" -ForegroundColor Yellow
}

function Install-Scylla {
    Write-Host "`n[Windows] Scylla (IAT repair / dump)" -ForegroundColor Cyan
    Write-Host "  Scylla requires manual installation." -ForegroundColor Yellow
    Write-Host "  Download from: https://github.com/NtQuery/Scylla/releases" -ForegroundColor Yellow
    Write-Host "  Extract to: tools/windows/scylla/" -ForegroundColor Yellow
    Write-Host "  Note: x64dbg plugin ScyllaHide may also be needed." -ForegroundColor Yellow
}

function Install-FridaDesktop {
    Write-Host "`n[Windows] Frida Desktop Tools" -ForegroundColor Cyan
    $frida = Get-Command frida -ErrorAction SilentlyContinue
    if ($frida) {
        Write-Host "  frida-tools already installed." -ForegroundColor Yellow
        frida --version
        return
    }
    Write-Host "  Installing frida-tools via pip..." -ForegroundColor Gray
    $rc = Invoke-NativeQuiet -Command "pip" -Arguments @("install", "frida-tools")
    if ($rc -eq 0) {
        Write-Host "  frida-tools done." -ForegroundColor Green
    } else {
        Write-Warning "  frida-tools installation failed. Try: pip install frida-tools"
    }
}

# ═══════════════════════════════════════════
# CTF WEBSITE TOOLS
# ═══════════════════════════════════════════

function Install-Sqlmap {
    Write-Host "`n[CTF] sqlmap" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "ctf-website\sqlmap"
    $script = Join-Path $dir "sqlmap.py"
    if (-not (Test-Path -LiteralPath $script)) {
        if (Test-Path -LiteralPath $dir) {
            $tmp = Join-Path (Split-Path -Parent $dir) ("sqlmap.__clone_" + [guid]::NewGuid().ToString("N"))
            try {
                if ((Invoke-GitClone -Url "https://github.com/sqlmapproject/sqlmap.git" -Path $tmp) -and (Test-Path -LiteralPath (Join-Path $tmp "sqlmap.py"))) {
                    Copy-Item -Path (Join-Path $tmp "*") -Destination $dir -Recurse -Force
                } else {
                    Write-Warning "  sqlmap clone did not produce sqlmap.py; keeping existing directory."
                    return
                }
            } finally {
                if (Test-Path -LiteralPath $tmp) {
                    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            if (-not (Invoke-GitClone -Url "https://github.com/sqlmapproject/sqlmap.git" -Path $dir)) { return }
        }
    }
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Warning "  sqlmap.py not found after clone; skipping wrapper."
        return
    }
    New-ToolBat -Name "sqlmap" -Target $script
    Write-Host "  sqlmap done." -ForegroundColor Green
}

function Install-Dirsearch {
    Write-Host "`n[CTF] dirsearch" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "ctf-website\dirsearch"
    if (-not (Invoke-GitClone -Url "https://github.com/maurosoria/dirsearch.git" -Path $dir)) { return }
    $req = Join-Path $dir "requirements.txt"
    if (Test-Path -LiteralPath $req) {
        $rc = Invoke-NativeQuiet -Command "pip" -Arguments @("install", "-r", $req)
        if ($rc -ne 0) {
            Write-Warning "  dirsearch dependency installation failed."
        }
    }
    $script = Join-Path $dir "dirsearch.py"
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Warning "  dirsearch.py not found; skipping wrapper."
        return
    }
    New-ToolBat -Name "dirsearch" -Target $script
    Write-Host "  dirsearch done." -ForegroundColor Green
}

function Install-JwtTool {
    Write-Host "`n[CTF] jwt_tool" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "ctf-website\jwt_tool"
    if (-not (Invoke-GitClone -Url "https://github.com/ticarpi/jwt_tool.git" -Path $dir)) { return }
    $script = Join-Path $dir "jwt_tool.py"
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Warning "  jwt_tool.py not found; skipping wrapper."
        return
    }
    New-ToolBat -Name "jwt_tool" -Target $script
    Write-Host "  jwt_tool done." -ForegroundColor Green
}

function Install-Tplmap {
    Write-Host "`n[CTF] tplmap" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "ctf-website\tplmap"
    if (-not (Invoke-GitClone -Url "https://github.com/epinna/tplmap.git" -Path $dir)) { return }
    $req = Join-Path $dir "requirements.txt"
    if (Test-Path -LiteralPath $req) {
        $rc = Invoke-NativeQuiet -Command "pip" -Arguments @("install", "-r", $req)
        if ($rc -ne 0) {
            Write-Warning "  tplmap dependency installation failed."
        }
    }
    $script = Join-Path $dir "tplmap.py"
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Warning "  tplmap.py not found; skipping wrapper."
        return
    }
    New-ToolBat -Name "tplmap" -Target $script
    Write-Host "  tplmap done." -ForegroundColor Green
}

function Install-ExploitDB {
    Write-Host "`n[CTF] exploitdb (searchsploit)" -ForegroundColor Cyan
    $dir = Join-Path $toolsDir "ctf-website\exploitdb"
    if (-not (Invoke-GitClone -Url "https://gitlab.com/exploit-database/exploitdb.git" -Path $dir -Shallow $false)) { return }
    $script = Join-Path $dir "searchsploit"
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Warning "  searchsploit not found; skipping wrapper."
        return
    }
    New-ToolBat -Name "searchsploit" -Target $script
    Write-Host "  exploitdb done." -ForegroundColor Green
}

function Install-Nmap {
    Write-Host "`n[CTF] nmap" -ForegroundColor Cyan
    Write-Host "  nmap requires manual installation." -ForegroundColor Yellow
    Write-Host "  Download from: https://nmap.org/download.html" -ForegroundColor Yellow
    Write-Host "  After install, the 'nmap' command should be in PATH." -ForegroundColor Yellow
}

function Install-Burp {
    Write-Host "`n[CTF] Burp Suite" -ForegroundColor Cyan
    Write-Host "  Burp Suite requires manual download from PortSwigger." -ForegroundColor Yellow
    Write-Host "  Community Edition: https://portswigger.net/burp/releases" -ForegroundColor Yellow
    Write-Host "  Download burpsuite_community_*.jar -> tools/ctf-website/burp/" -ForegroundColor Yellow
}

# ═══════════════════════════════════════════
# GO TOOLS
# ═══════════════════════════════════════════

function Install-GoTool {
    param([string]$Name, [string]$Package, [string]$ReleaseRepo)
    Write-Host "  [$Name]" -ForegroundColor Cyan
    $binDir = Join-Path $toolsDir "ctf-website\bin"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null

    $exePath = Join-Path $binDir "$Name.exe"

    # Try go install first (direct invocation without Invoke-Expression)
    $go = Get-Command go -ErrorAction SilentlyContinue
    if ($go -and $Package) {
        Write-Host "    Installing via go..." -ForegroundColor Gray
        $rc = Invoke-NativeQuiet -Command $go.Source -Arguments @("install", $Package)
        if ($rc -eq 0) {
            $gobin = ((& $go.Source env GOBIN) | Out-String).Trim()
            if (-not $gobin) {
                $gopath = ((& $go.Source env GOPATH) | Out-String).Trim()
                if ($gopath) {
                    $gobin = Join-Path $gopath "bin"
                }
            }
            $src = if ($gobin) { Join-Path $gobin "$Name.exe" } else { "" }
            if ($src -and (Test-Path -LiteralPath $src)) {
                Copy-Item -LiteralPath $src -Destination $exePath -Force
                New-ToolBat -Name $Name -Target $exePath
                Write-Host "    $Name done." -ForegroundColor Green
                return
            }
        }
    }

    # Fallback: download release binary
    if ($ReleaseRepo) {
        Write-Host "    go not found, downloading pre-built binary..." -ForegroundColor Yellow
        # Covers both versioned (`ffuf_2.1.0_windows_amd64.zip`) and unversioned/x86_64
        # GoReleaser assets (`gobuster_Windows_x86_64.zip`).
        $zipPattern = "(?i)^${Name}(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\.zip$"
        $exePattern = "(?i)^${Name}(?:[_-].*)?[_-]windows[_-](?:amd64|x86_64)\.exe$"
        $url = Get-GitHubLatestAssetUrl -Repo $ReleaseRepo -Pattern $zipPattern
        if (-not $url) {
            $url = Get-GitHubLatestAssetUrl -Repo $ReleaseRepo -Pattern $exePattern
        }
        if ($url) {
            $ext = if ($url -match '\.zip($|\?)') { ".zip" } else { ".exe" }
            $tmp = Join-Path $downloadsDir "$Name-latest$ext"
            try {
                if (-not (Invoke-Download -Url $url -Output $tmp)) { return }
                if ($ext -eq ".zip") {
                    Expand-Archive -Path $tmp -DestinationPath $binDir -Force
                    if (-not (Test-Path -LiteralPath $exePath)) {
                        $nestedExe = Get-ChildItem -Path $binDir -Filter "$Name.exe" -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                        if ($nestedExe) {
                            Copy-Item -LiteralPath $nestedExe.FullName -Destination $exePath -Force
                        }
                    }
                } else {
                    Copy-Item -LiteralPath $tmp -Destination $exePath -Force
                }
                if (-not (Test-Path -LiteralPath $exePath)) {
                    Write-Warning "    Extracted archive did not contain $Name.exe"
                    return
                }
                New-ToolBat -Name $Name -Target $exePath
                Write-Host "    $Name done." -ForegroundColor Green
            } catch {
                Write-Warning "    Failed to install ${Name}: $_"
            } finally {
                if (Test-Path -LiteralPath $tmp) {
                    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            Write-Warning "    Could not find release for $Name"
        }
    }
}

function Install-GoTools {
    Write-Host "`n[Go Tools]" -ForegroundColor Cyan
    Install-GoTool -Name "ffuf" `
        -Package "github.com/ffuf/ffuf/v2@latest" `
        -ReleaseRepo "ffuf/ffuf"

    Install-GoTool -Name "gobuster" `
        -Package "github.com/OJ/gobuster/v3@latest" `
        -ReleaseRepo "OJ/gobuster"

    Install-GoTool -Name "httpx" `
        -Package "github.com/projectdiscovery/httpx/cmd/httpx@latest" `
        -ReleaseRepo "projectdiscovery/httpx"

    Install-GoTool -Name "nuclei" `
        -Package "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" `
        -ReleaseRepo "projectdiscovery/nuclei"

    Install-GoTool -Name "katana" `
        -Package "github.com/projectdiscovery/katana/cmd/katana@latest" `
        -ReleaseRepo "projectdiscovery/katana"
}

# ═══════════════════════════════════════════
# COMMON TOOLS
# ═══════════════════════════════════════════

function Install-Ghidra {
    Write-Host "`n[Common] Ghidra" -ForegroundColor Cyan
    Write-Host "  Ghidra requires manual download." -ForegroundColor Yellow
    Write-Host "  Download from: https://github.com/NationalSecurityAgency/ghidra/releases" -ForegroundColor Yellow
    Write-Host "  Extract to: tools/common/ghidra_*/" -ForegroundColor Yellow
}

function Select-LatestMavenVersionFromHtml {
    param(
        [string]$Html,
        [string]$Fallback = "3.9.11"
    )
    if (-not $Html) { return $Fallback }
    $versions = @([regex]::Matches($Html, 'href="(3\.\d+\.\d+)/"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    if ($versions.Count -eq 0) { return $Fallback }
    $latest = $versions |
        Sort-Object @{ Expression = { [regex]::Replace($_, '\d+', { param($m) $m.Value.PadLeft(12, '0') }) }; Descending = $true } |
        Select-Object -First 1
    if ($latest) { return $latest }
    return $Fallback
}

function Get-LatestMavenVersion {
    param([string]$Fallback = "3.9.11")
    try {
        $resp = Invoke-WebRequest -Uri "https://dlcdn.apache.org/maven/maven-3/" -UseBasicParsing
        return Select-LatestMavenVersionFromHtml -Html $resp.Content -Fallback $Fallback
    } catch {
        return $Fallback
    }
}

function Install-Maven {
    Write-Host "`n[Common] Apache Maven" -ForegroundColor Cyan
    $commonDir = Join-Path $toolsDir "common"
    $existing = Get-ChildItem -Path (Join-Path $commonDir "apache-maven-*\bin\mvn.cmd") -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($existing) {
        Write-Host "  Maven already installed ($($existing.Directory.Parent.Name)), skipping." -ForegroundColor Yellow
        return
    }

    $version = Get-LatestMavenVersion
    $primaryUrl = "https://dlcdn.apache.org/maven/maven-3/$version/binaries/apache-maven-$version-bin.zip"
    $archiveUrl = "https://archive.apache.org/dist/maven/maven-3/$version/binaries/apache-maven-$version-bin.zip"

    $zip = Join-Path $downloadsDir "apache-maven-$version-bin.zip"
    $downloaded = Invoke-Download -Url $primaryUrl -Output $zip
    if (-not $downloaded) {
        Write-Warning "  Primary Maven mirror failed; retrying Apache archive mirror..."
        $downloaded = Invoke-Download -Url $archiveUrl -Output $zip
    }
    if (-not $downloaded) { return }
    Write-Host "  Extracting Maven $version..." -ForegroundColor Gray
    Expand-Archive -Path $zip -DestinationPath $commonDir -Force
    Write-Host "  Maven $version done." -ForegroundColor Green
}

# ═══════════════════════════════════════════
# MCP SKILLS
# ═══════════════════════════════════════════

function Install-McpSkills {
    Write-Host "`n[Skills] MCP Servers" -ForegroundColor Cyan
    $coreProject = Join-Path $toolsDir "skills\mcp\ReverseLabToolsMCP"
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        throw "uv is required for ReverseLabToolsMCP. Install from https://docs.astral.sh/uv/"
    }
    & uv sync --project $coreProject
    if ($LASTEXITCODE -ne 0) { throw "ReverseLabToolsMCP dependency installation failed" }
    Write-Host "  ReverseLabToolsMCP ready." -ForegroundColor Green
    Write-Host "  Optional GhidraMCP/JSHookLocal are not enabled by default." -ForegroundColor Yellow
    Write-Host "  Follow tools/skills/mcp/<name>/README.md, then merge .mcp.optional.example.json." -ForegroundColor Yellow
}

# ═══════════════════════════════════════════
# MAIN DISPATCH
# ═══════════════════════════════════════════

Write-Host @"

╔═══════════════════════════════════════════╗
║     ReverseLab Tool Installer            ║
╚═══════════════════════════════════════════╝

"@ -ForegroundColor Magenta

# Check prerequisites
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Write-Warning "git not found. Some tools require git." }
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { Write-Warning "python not found. Some CTF tools require Python." }
if (-not (Get-Command java -ErrorAction SilentlyContinue)) { Write-Warning "java not found. Some Android tools require Java." }

$installAndroid = $All -or $Android
$installWindows = $All -or $Windows
$installCTF = $All -or $CTF
$installCommon = $All -or $Common
$installSkills = $All -or $Skills
$installGoTools = $All -or $GoTools

if ($installAndroid) {
    Write-Host "`n═══ Android Tools ═══" -ForegroundColor Magenta
    Install-Apktool
    Install-Jadx
    Install-UberApkSigner
}

if ($installWindows) {
    Write-Host "`n═══ Windows Tools ═══" -ForegroundColor Magenta
    Install-Cutter
    Install-PEBear
    Install-DiE
    Install-HxD
    Install-X64dbg
    Install-Scylla
    Install-Procmon
    Install-ProcDump
    Install-FridaDesktop
}

if ($installCTF) {
    Write-Host "`n═══ Web CTF Tools ═══" -ForegroundColor Magenta
    Install-Sqlmap
    Install-Dirsearch
    Install-JwtTool
    Install-Tplmap
    Install-ExploitDB
    Install-Nmap
    Install-Burp
}

if ($installGoTools) {
    Write-Host "`n═══ Go Tools ═══" -ForegroundColor Magenta
    Install-GoTools
}

if ($installCommon) {
    Write-Host "`n═══ Common Tools ═══" -ForegroundColor Magenta
    Install-Ghidra
    Install-Maven
}

if ($installSkills) {
    Write-Host "`n═══ MCP Skills ═══" -ForegroundColor Magenta
    Install-McpSkills
}

Write-Host @"

═══════════════════════════════════════════
  Installation complete!
  Wrappers created in: tools/bin/
  Run 'python scripts/misc/ai_toolcheck.py' to verify.
═══════════════════════════════════════════

"@ -ForegroundColor Green

& (Join-Path $PSScriptRoot "bootstrap.ps1") -Force | Out-Null
