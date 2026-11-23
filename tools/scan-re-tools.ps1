#Requires -Version 5.1
<#
.SYNOPSIS
  Scan known local reverse-engineering tools and generate a unified inventory.

.DESCRIPTION
  Probes known install roots, PATH commands, Android SDK, msys64 and the
  open-reverselab tool wrappers. Writes TOOL-INVENTORY.md and re-tools.json
  into the output directory. GUI tools are only checked by file existence;
  they are never launched.
#>

[CmdletBinding()]
param(
    [string]$OutputDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'

# Resolve active tool roots: Android SDK / MSYS2 may live outside the default %LOCALAPPDATA%\Android\Sdk and C:\msys64.
$androidSdkRoot = if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT }
    elseif ($env:ANDROID_HOME) { $env:ANDROID_HOME }
    else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$msysRoot = @('D:\msys64', 'E:\dev-tools\msys64', 'C:\msys64') |
    Where-Object { Test-Path -LiteralPath (Join-Path $_ 'ucrt64\bin') } |
    Select-Object -First 1
if (-not $msysRoot) { $msysRoot = 'C:\msys64' }

$tools = @(
    [pscustomobject]@{
        Id = 'static.ghidra'
        Name = 'Ghidra'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\common\ghidra_12.1.2_PUBLIC\ghidraRun.bat',
            'E:\open-reverselab\tools\common\ghidra_12.1.2_PUBLIC\ghidraRun.bat'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'static.radare2'
        Name = 'radare2 (r2)'
        Category = 'Static Analysis'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\common\radare2\bin\r2.exe',
            'E:\open-reverselab\tools\bin\r2.bat'
        )
        Commands = @('r2')
    }
    [pscustomobject]@{
        Id = 'static.cutter'
        Name = 'Cutter'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\Cutter\Cutter-v2.5.0-Windows-x86_64\cutter.exe',
            'E:\open-reverselab\tools\windows\Cutter-v2.4.1-Windows-x86_64\Cutter-v2.4.1-Windows-x86_64\cutter.exe'
        )
        Commands = @('cutter')
    }
    [pscustomobject]@{
        Id = 'static.detect_it_easy'
        Name = 'Detect It Easy (diec)'
        Category = 'Static Analysis'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\die\diec.exe'
        )
        Commands = @('diec')
    }
    [pscustomobject]@{
        Id = 'static.pe_bear'
        Name = 'PE-bear'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\PE-bear\PE-bear.exe'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'static.hxd'
        Name = 'HxD'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\HxD\HxD.exe'
        )
        Commands = @('hxd')
    }
    [pscustomobject]@{
        Id = 'static.upx'
        Name = 'UPX'
        Category = 'Static Analysis'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\upx\upx.exe'
        )
        Commands = @('upx')
    }
    [pscustomobject]@{
        Id = 'static.ida'
        Name = 'IDA Pro'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'C:\Program Files\IDA Pro\ida64.exe',
            'E:\IDA\ida64.exe',
            'E:\open-reverselab\tools\windows\ida\ida64.exe'
        )
        Commands = @('ida64', 'ida')
    }
    [pscustomobject]@{
        Id = 'static.dnspy'
        Name = 'dnSpy'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\dnSpy\dnSpy.exe',
            'E:\open-reverselab\tools\windows\dnSpy\dnSpy.exe'
        )
        Commands = @('dnSpy')
    }
    [pscustomobject]@{
        Id = 'static.ollydbg'
        Name = 'OllyDbg'
        Category = 'Static Analysis'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\ollydbg\ollydbg.exe',
            'E:\open-reverselab\tools\windows\ollydbg\ollydbg.exe'
        )
        Commands = @('ollydbg')
    }
    [pscustomobject]@{
        Id = 'debug.x64dbg'
        Name = 'x64dbg'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\x64dbg\release\x64\x64dbg.exe',
            'E:\open-reverselab\tools\windows\x64dbg\release\x64\x64dbg.exe'
        )
        Commands = @('x64dbg')
    }
    [pscustomobject]@{
        Id = 'debug.x32dbg'
        Name = 'x32dbg'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\x64dbg\release\x32\x32dbg.exe',
            'E:\open-reverselab\tools\windows\x64dbg\release\x32\x32dbg.exe'
        )
        Commands = @('x32dbg')
    }
    [pscustomobject]@{
        Id = 'debug.gdb'
        Name = 'GDB'
        Category = 'Dynamic Debug'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\gdb.exe'
        )
        Commands = @('gdb')
    }
    [pscustomobject]@{
        Id = 'debug.gdbserver'
        Name = 'gdbserver'
        Category = 'Dynamic Debug'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\gdbserver.exe'
        )
        Commands = @('gdbserver')
    }
    [pscustomobject]@{
        Id = 'debug.windbg'
        Name = 'WinDbg'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe',
            'C:\Program Files\WindowsApps\Microsoft.WinDbg_8wekyb3d8bbwe\WinDbgX.exe'
        )
        Commands = @('windbg')
    }
    [pscustomobject]@{
        Id = 'debug.procmon'
        Name = 'Process Monitor'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\ProcessMonitor\Procmon64.exe',
            'E:\open-reverselab\tools\windows\ProcessMonitor\Procmon.exe'
        )
        Commands = @('procmon')
    }
    [pscustomobject]@{
        Id = 'debug.procdump'
        Name = 'Procdump'
        Category = 'Dynamic Debug'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\procdump\procdump64a.exe',
            'E:\open-reverselab\tools\windows\procdump\procdump.exe'
        )
        Commands = @('procdump')
    }
    [pscustomobject]@{
        Id = 'debug.scylla'
        Name = 'Scylla'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\scylla\Scylla_x64.exe',
            'E:\open-reverselab\tools\windows\scylla\Scylla_x86.exe'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'debug.cheat_engine'
        Name = 'Cheat Engine'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\cheat-engine\cheatengine-x86_64.exe',
            'E:\open-reverselab\tools\windows\cheat-engine\cheatengine-x86_64.exe'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'debug.reclass'
        Name = 'ReClass.NET'
        Category = 'Dynamic Debug'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\windows\reclass\ReClass.NET.exe',
            'E:\open-reverselab\tools\windows\reclass\ReClass.NET.exe'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.apktool'
        Name = 'apktool'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\android\apktool\apktool.jar',
            'E:\open-reverselab\tools\android\apktool\apktool.jar'
        )
        Commands = @('apktool')
    }
    [pscustomobject]@{
        Id = 'android.jadx'
        Name = 'jadx CLI'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\android\jadx\bin\jadx.bat',
            'E:\open-reverselab\tools\android\jadx\bin\jadx.bat'
        )
        Commands = @('jadx')
    }
    [pscustomobject]@{
        Id = 'android.jadx_gui'
        Name = 'jadx-gui'
        Category = 'Android / Mobile'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\android\jadx\bin\jadx-gui.bat',
            'E:\open-reverselab\tools\android\jadx\jadx-gui-1.5.5.exe'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.baksmali'
        Name = 'baksmali'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\android\baksmali\baksmali-3.0.9-fat.jar',
            'E:\open-reverselab\tools\android\baksmali\baksmali-3.0.9-fat.jar'
        )
        Commands = @('baksmali')
    }
    [pscustomobject]@{
        Id = 'android.uber_apk_signer'
        Name = 'uber-apk-signer'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\android\uber-apk-signer\uber-apk-signer.jar'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.adb'
        Name = 'adb'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
        )
        Commands = @('adb')
    }
    [pscustomobject]@{
        Id = 'android.aapt2'
        Name = 'aapt2'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\37.0.0\aapt2.exe",
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\36.1.0\aapt2.exe"
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.apksigner'
        Name = 'apksigner'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\37.0.0\apksigner.bat"
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.zipalign'
        Name = 'zipalign'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\37.0.0\zipalign.exe"
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.d8'
        Name = 'd8'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\37.0.0\d8.bat"
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.dexdump'
        Name = 'dexdump'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\build-tools\37.0.0\dexdump.exe"
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'android.emulator'
        Name = 'Android Emulator'
        Category = 'Android / Mobile'
        Mode = 'GUI'
        Candidates = @(
            "$env:LOCALAPPDATA\Android\Sdk\emulator\emulator.exe"
        )
        Commands = @('emulator')
    }
    [pscustomobject]@{
        Id = 'mobile.frida'
        Name = 'Frida CLI'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Programs\Python\Python313\Scripts\frida.exe"
        )
        Commands = @('frida')
    }
    [pscustomobject]@{
        Id = 'mobile.frida_server_android'
        Name = 'frida-server android x86_64'
        Category = 'Android / Mobile'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\android\mobile\frida\frida-server-*-android-x86_64'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'toolchain.gcc'
        Name = 'GCC'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\gcc.exe'
        )
        Commands = @('gcc')
    }
    [pscustomobject]@{
        Id = 'toolchain.gpp'
        Name = 'G++'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\g++.exe'
        )
        Commands = @('g++')
    }
    [pscustomobject]@{
        Id = 'toolchain.objdump'
        Name = 'objdump'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\objdump.exe'
        )
        Commands = @('objdump')
    }
    [pscustomobject]@{
        Id = 'toolchain.readelf'
        Name = 'readelf'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\readelf.exe'
        )
        Commands = @('readelf')
    }
    [pscustomobject]@{
        Id = 'toolchain.strings'
        Name = 'strings'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\strings.exe'
        )
        Commands = @('strings')
    }
    [pscustomobject]@{
        Id = 'toolchain.nm'
        Name = 'nm'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\nm.exe'
        )
        Commands = @('nm')
    }
    [pscustomobject]@{
        Id = 'toolchain.ar'
        Name = 'ar'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\ar.exe'
        )
        Commands = @('ar')
    }
    [pscustomobject]@{
        Id = 'toolchain.ld'
        Name = 'ld'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\ld.exe'
        )
        Commands = @('ld')
    }
    [pscustomobject]@{
        Id = 'toolchain.strip'
        Name = 'strip'
        Category = 'Toolchain / Binutils'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\strip.exe'
        )
        Commands = @('strip')
    }
    [pscustomobject]@{
        Id = 'runtime.python'
        Name = 'Python'
        Category = 'Runtime'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
            'C:\msys64\ucrt64\bin\python.exe'
        )
        Commands = @('python')
    }
    [pscustomobject]@{
        Id = 'runtime.java'
        Name = 'Java'
        Category = 'Runtime'
        Mode = 'CLI'
        Candidates = @(
            'C:\Program Files\Eclipse Adoptium\jdk-21.0.11.10-hotspot\bin\java.exe'
        )
        Commands = @('java')
    }
    [pscustomobject]@{
        Id = 'runtime.dotnet'
        Name = '.NET'
        Category = 'Runtime'
        Mode = 'CLI'
        Candidates = @(
            'C:\Program Files\dotnet\dotnet.exe'
        )
        Commands = @('dotnet')
    }
    [pscustomobject]@{
        Id = 'runtime.maven'
        Name = 'Maven'
        Category = 'Runtime'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\common\apache-maven-3.9.11\bin\mvn.cmd'
        )
        Commands = @('mvn')
    }
    [pscustomobject]@{
        Id = 'runtime.go'
        Name = 'Go'
        Category = 'Runtime'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\common\go\bin\go.exe'
        )
        Commands = @('go')
    }
    [pscustomobject]@{
        Id = 'util.7z'
        Name = '7-Zip'
        Category = 'Utility'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Microsoft\WindowsApps\7z.exe"
        )
        Commands = @('7z')
    }
    [pscustomobject]@{
        Id = 'util.curl'
        Name = 'curl'
        Category = 'Utility'
        Mode = 'CLI'
        Candidates = @(
            'C:\Windows\system32\curl.exe'
        )
        Commands = @('curl')
    }
    [pscustomobject]@{
        Id = 'util.openssl'
        Name = 'OpenSSL'
        Category = 'Utility'
        Mode = 'CLI'
        Candidates = @(
            'C:\msys64\ucrt64\bin\openssl.exe'
        )
        Commands = @('openssl')
    }
    [pscustomobject]@{
        Id = 'network.nmap'
        Name = 'Nmap'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'C:\Program Files (x86)\Nmap\nmap.exe'
        )
        Commands = @('nmap')
    }
    [pscustomobject]@{
        Id = 'network.ncat'
        Name = 'ncat'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'C:\Program Files (x86)\Nmap\ncat.exe'
        )
        Commands = @('ncat')
    }
    [pscustomobject]@{
        Id = 'network.mitmproxy'
        Name = 'mitmproxy'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            "$env:LOCALAPPDATA\Programs\Python\Python313\Scripts\mitmproxy.exe"
        )
        Commands = @('mitmproxy')
    }
    [pscustomobject]@{
        Id = 'network.burp'
        Name = 'Burp Suite'
        Category = 'Network / Web'
        Mode = 'GUI'
        Candidates = @(
            'E:\open-reverselab\tools\ctf-website\burp\burpsuite_desktop_v2026.6.jar'
        )
        Commands = @()
    }
    [pscustomobject]@{
        Id = 'network.sqlmap'
        Name = 'sqlmap'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\sqlmap.bat'
        )
        Commands = @('sqlmap')
    }
    [pscustomobject]@{
        Id = 'network.ffuf'
        Name = 'ffuf'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\ffuf.bat'
        )
        Commands = @('ffuf')
    }
    [pscustomobject]@{
        Id = 'network.gobuster'
        Name = 'gobuster'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\gobuster.bat'
        )
        Commands = @('gobuster')
    }
    [pscustomobject]@{
        Id = 'network.feroxbuster'
        Name = 'feroxbuster'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\feroxbuster.bat'
        )
        Commands = @('feroxbuster')
    }
    [pscustomobject]@{
        Id = 'network.dirsearch'
        Name = 'dirsearch'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\dirsearch.bat'
        )
        Commands = @('dirsearch')
    }
    [pscustomobject]@{
        Id = 'network.httpx'
        Name = 'httpx'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\httpx.bat'
        )
        Commands = @('httpx')
    }
    [pscustomobject]@{
        Id = 'network.katana'
        Name = 'katana'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\katana.bat'
        )
        Commands = @('katana')
    }
    [pscustomobject]@{
        Id = 'network.nuclei'
        Name = 'nuclei'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\nuclei.bat'
        )
        Commands = @('nuclei')
    }
    [pscustomobject]@{
        Id = 'network.jwt_tool'
        Name = 'jwt_tool'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\jwt_tool.bat'
        )
        Commands = @('jwt_tool')
    }
    [pscustomobject]@{
        Id = 'network.searchsploit'
        Name = 'searchsploit'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'E:\open-reverselab\tools\bin\searchsploit.bat'
        )
        Commands = @('searchsploit')
    }
    [pscustomobject]@{
        Id = 'network.wireshark'
        Name = 'Wireshark'
        Category = 'Network / Web'
        Mode = 'GUI'
        Candidates = @(
            'C:\Program Files\Wireshark\wireshark.exe'
        )
        Commands = @('wireshark')
    }
    [pscustomobject]@{
        Id = 'network.tshark'
        Name = 'tshark'
        Category = 'Network / Web'
        Mode = 'CLI'
        Candidates = @(
            'C:\Program Files\Wireshark\tshark.exe'
        )
        Commands = @('tshark')
    }
)

# Normalize legacy candidate roots to the active machine layout.
foreach ($tool in $tools) {
    $tool.Candidates = @($tool.Candidates | ForEach-Object {
        $_.Replace('C:\msys64', $msysRoot).Replace("$env:LOCALAPPDATA\Android\Sdk", $androidSdkRoot)
    })
}

function Get-FileVersion {
    param([string]$Path)

    if (-not $Path) { return '' }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        $vi = $item.VersionInfo
        if ($vi.FileVersion) { return $vi.FileVersion }
        if ($vi.ProductVersion) { return $vi.ProductVersion }
    }
    catch {
        # Version metadata is optional; keep the path result.
    }
    return ''
}

function Resolve-ToolPath {
    param([Parameter(Mandatory = $true)] $Tool)

    foreach ($p in $Tool.Candidates) {
        if (-not $p) { continue }
        # 无通配符：按字面路径判断，避免把 [ ] 等字符当模式解析。
        if ($p.IndexOfAny([char[]]'*?[') -lt 0) {
            if (Test-Path -LiteralPath $p -PathType Leaf) {
                $resolved = (Resolve-Path -LiteralPath $p).Path
                return [pscustomobject]@{
                    Found   = $true
                    Source  = 'path'
                    Path    = $resolved
                    Version = Get-FileVersion $resolved
                }
            }
            continue
        }
        # 通配符：取最新（文件名倒序首个）匹配，便于跟随版本号变化。
        $hit = Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            Select-Object -First 1
        if ($hit) {
            return [pscustomobject]@{
                Found   = $true
                Source  = 'glob'
                Path    = $hit.FullName
                Version = Get-FileVersion $hit.FullName
            }
        }
    }

    foreach ($cmd in $Tool.Commands) {
        $c = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($c -and $c.Source) {
            return [pscustomobject]@{
                Found   = $true
                Source  = 'PATH'
                Path    = $c.Source
                Version = Get-FileVersion $c.Source
            }
        }
    }

    return [pscustomobject]@{
        Found   = $false
        Source  = ''
        Path    = ''
        Version = ''
    }
}

$results = @()
foreach ($tool in $tools) {
    $r = Resolve-ToolPath -Tool $tool
    $results += [pscustomobject]@{
        Status   = $(if ($r.Found) { 'OK' } else { 'MISSING' })
        Id       = $tool.Id
        Name     = $tool.Name
        Category = $tool.Category
        Mode     = $tool.Mode
        Path     = $r.Path
        Version  = $r.Version
    }
}

$results = $results | Sort-Object Status, Category, Name

$okCount = @($results | Where-Object Status -eq 'OK').Count
$missingCount = @($results | Where-Object Status -eq 'MISSING').Count

$mdPath = Join-Path $OutputDir 'TOOL-INVENTORY.md'
$jsonPath = Join-Path $OutputDir 're-tools.json'

$md = @(
    '# ReverseLab Tool Inventory'
    ''
    'Auto-generated by `scan-re-tools.ps1`; do not hand-edit the table. Rerun the script after installing or moving tools.'
    ''
    "Generated: $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))"
    "Status: OK=$okCount MISSING=$missingCount Total=$($results.Count)"
    ''
    '| Status | Tool | Category | Launch | Version | Path |'
    '|---|---|---|---|---|---|'
)

foreach ($r in $results) {
    $md += '| {0} | {1} | {2} | {3} | {4} | `{5}` |' -f $r.Status, $r.Name, $r.Category, $r.Mode, $r.Version, $r.Path
}

$md += @(
    ''
    '## Regenerate'
    ''
    '```powershell'
    "& '$PSCommandPath'"
    '```'
)

$payload = [ordered]@{
    generated = (Get-Date).ToString('o')
    script    = $PSCommandPath
    counts    = [ordered]@{
        ok      = $okCount
        missing = $missingCount
        total   = $results.Count
    }
    tools     = @($results | ForEach-Object {
        [ordered]@{
            id       = $_.Id
            name     = $_.Name
            category = $_.Category
            mode     = $_.Mode
            status   = $_.Status
            path     = $_.Path
            version  = $_.Version
        }
    })
}

$md | Set-Content -LiteralPath $mdPath -Encoding UTF8
$payload | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

Write-Host "OK=$okCount MISSING=$missingCount TOTAL=$($results.Count)"
Write-Host "Markdown: $mdPath"
Write-Host "JSON: $jsonPath"
