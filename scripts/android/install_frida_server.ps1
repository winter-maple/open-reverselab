param(
    # 留空则按 ANDROID_HOME → ANDROID_SDK_ROOT → PATH 顺序自动解析。
    # 不要硬编码机器特定的 SDK 路径：换台机器就失效，而且会把本机目录布局
    # 写进公开仓库（门禁的路径规则只认 \Users\，拦不住这种默认值）。
    [string]$AdbPath = "",
    [string]$Serial = "127.0.0.1:16384",
    [string]$Version = "17.17.0",
    [string]$Arch = "android-x86_64",
    [string]$RemotePath = "/data/local/tmp/frida-server"
)

$ErrorActionPreference = "Stop"

function Resolve-AdbPath {
    param([string]$Explicit)
    if ($Explicit) { return $Explicit }
    foreach ($root in @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT)) {
        if (-not $root) { continue }
        $candidate = Join-Path $root "platform-tools\adb.exe"
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $onPath = Get-Command adb -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    return ""
}

$AdbPath = Resolve-AdbPath -Explicit $AdbPath
if (-not $AdbPath -or -not (Test-Path -LiteralPath $AdbPath)) {
    throw "adb not found: pass -AdbPath, or set ANDROID_HOME / ANDROID_SDK_ROOT, or put adb on PATH."
}

# 失败诊断要 tail 这个文件，所以启动时的输出必须落到它（见文件末尾）。
# 与 $RemotePath 绑定，避免两处各写一遍字符串而漂移。
$remoteLog = "$RemotePath.log"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cacheDir = Join-Path $scriptDir "..\..\tools\android\mobile\frida"
$cacheDir = [System.IO.Path]::GetFullPath($cacheDir)
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

$archiveName = "frida-server-$Version-$Arch.xz"
$archivePath = Join-Path $cacheDir $archiveName
$binaryName = "frida-server-$Version-$Arch"
$binaryPath = Join-Path $cacheDir $binaryName
$url = "https://github.com/frida/frida/releases/download/$Version/$archiveName"

if (-not (Test-Path -LiteralPath $archivePath)) {
    Invoke-WebRequest -Uri $url -OutFile $archivePath
}

if (-not (Test-Path -LiteralPath $binaryPath)) {
    @"
import lzma
from pathlib import Path

archive = Path(r"$archivePath")
target = Path(r"$binaryPath")
target.write_bytes(lzma.decompress(archive.read_bytes()))
"@ | python -
}

# frida-server versions are pinned per target; the client (frida python/tools)
# must share the same major.minor or the device handshake fails.
$clientVersion = (& python -c "import frida; print(frida.__version__)" 2>$null | Select-Object -First 1)
if ($clientVersion) {
    $clientMinor = ($clientVersion -split '\.')[0..1] -join '.'
    $binaryMinor = ($Version -split '\.')[0..1] -join '.'
    if ($clientMinor -ne $binaryMinor) {
        Write-Warning "frida-server $Version does not match client $clientVersion (major.minor mismatch); pass -Version $clientVersion if the handshake fails."
    }
}

cmd /c "`"$AdbPath`" connect $Serial >nul 2>&1"

function Invoke-AdbCapture {
    param([string[]]$AdbArgs)
    $quoted = ($AdbArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    $output = cmd /c "`"$AdbPath`" -s $Serial $quoted 2>&1"
    return ($output | Out-String)
}

# Emulator/userdebug images expose `adb root`; prefer it so no `su` is needed.
# Production/user builds keep adbd unprivileged, so fall back to su.
function Get-ShellId {
    param([int]$Attempts = 6)
    for ($i = 1; $i -le $Attempts; $i++) {
        $out = Invoke-AdbCapture @("shell", "id")
        if ($out -match "uid=") { return $out }
        Start-Sleep -Seconds 2
        cmd /c "`"$AdbPath`" -s $Serial wait-for-device >nul 2>&1"
    }
    return ""
}

$adbdRooted = $false
$rootProbe = Get-ShellId
if ($rootProbe -notmatch "uid=0\(root\)") {
    cmd /c "`"$AdbPath`" -s $Serial root >nul 2>&1"
    Start-Sleep -Seconds 3
    cmd /c "`"$AdbPath`" -s $Serial wait-for-device >nul 2>&1"
    $rootProbe = Get-ShellId
}
if ($rootProbe -match "uid=0\(root\)") {
    $adbdRooted = $true
}
if (-not $rootProbe) {
    throw "device $Serial is unreachable (adb shell id returned nothing after retries)"
}

# AOSP su is `su [WHO [COMMAND...]]` and rejects `su -c`; toybox/MuMu su
# accepts `su -c`. Probe once and reuse the form that actually yields root.
$suForm = $null
if (-not $adbdRooted) {
    $probes = [ordered]@{
        su_c    = 'su -c "id"'
        su_who  = "su 0 sh -c 'id'"
        su_root = 'su root -c "id"'
    }
    foreach ($name in $probes.Keys) {
        $probeOut = Invoke-AdbCapture @("shell", $probes[$name])
        if ($probeOut -match "uid=0\(root\)") {
            $suForm = $name
            break
        }
    }
    if (-not $suForm) {
        throw "no working root path: adbd is not root and none of the su dialects returned uid=0"
    }
}

function Invoke-RootShell {
    param([string]$Command)
    if ($adbdRooted) {
        return (Invoke-AdbCapture @("shell", $Command))
    }
    switch ($suForm) {
        "su_who"  { return (Invoke-AdbCapture @("shell", ("su 0 sh -c '" + ($Command -replace "'", "'\''") + "'"))) }
        "su_root" { return (Invoke-AdbCapture @("shell", ('su root -c "' + ($Command -replace '"', '\"') + '"'))) }
        default   { return (Invoke-AdbCapture @("shell", ('su -c "' + ($Command -replace '"', '\"') + '"'))) }
    }
}

Invoke-RootShell "pkill frida-server >/dev/null 2>&1 || true" | Out-Null

# adbd on emulator/user images drops the transport on multi-MB pushes, leaving a
# truncated file. Push in bounded chunks and verify the assembled hash.
function Get-LocalHash {
    param([string]$Path)
    # Get-FileHash is absent in some stripped/embedded PowerShell hosts; .NET is always present.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLower()
        } finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Push-Binary {
    param([string]$LocalPath, [string]$RemoteTarget, [int]$ChunkBytes = 8MB)
    $localSize = (Get-Item -LiteralPath $LocalPath).Length
    $staging = "/data/local/tmp/.rl-fs-parts"
    Invoke-RootShell "rm -rf $staging && mkdir -p $staging" | Out-Null

    $parts = [System.Collections.Generic.List[string]]::new()
    $stream = [System.IO.File]::OpenRead($LocalPath)
    try {
        $buffer = New-Object byte[] $ChunkBytes
        $index = 0
        while (($read = $stream.Read($buffer, 0, $ChunkBytes)) -gt 0) {
            $partLocal = Join-Path ([System.IO.Path]::GetTempPath()) ("rl-fs-part-{0:D3}" -f $index)
            $partStream = [System.IO.File]::Create($partLocal)
            try { $partStream.Write($buffer, 0, $read) } finally { $partStream.Dispose() }
            $partRemote = "$staging/p{0:D3}" -f $index
            for ($attempt = 1; $attempt -le 4; $attempt++) {
                # adb writes progress to stderr; under $ErrorActionPreference='Stop'
                # PowerShell would treat that as terminating. Route through cmd.
                cmd /c "`"$AdbPath`" -s $Serial push `"$partLocal`" `"$partRemote`" >nul 2>&1"
                Start-Sleep -Milliseconds 400
                cmd /c "`"$AdbPath`" -s $Serial wait-for-device >nul 2>&1"
                $remoteSize = (Invoke-RootShell "stat -c %s $partRemote 2>/dev/null || echo 0").Trim()
                if ($remoteSize -eq "$read") { break }
                if ($attempt -eq 4) {
                    throw "chunk $index push failed: local $read bytes, remote '$remoteSize' bytes"
                }
            }
            Remove-Item -LiteralPath $partLocal -Force -ErrorAction SilentlyContinue
            $parts.Add($partRemote)
            $index++
        }
    } finally {
        $stream.Dispose()
    }

    # Assemble into a fresh file and rename over the target. Writing straight to
    # $RemoteTarget with `>` truncates the inode a running frida-server is
    # executing, which leaves it unlaunchable (ETXTBSY).
    $staged = "$RemoteTarget.new"
    Invoke-RootShell ("rm -f $staged && cat " + ($parts -join " ") + " > $staged && chmod 755 $staged && mv -f $staged $RemoteTarget && rm -rf $staging") | Out-Null
    $remoteHash = (Invoke-RootShell "sha256sum $RemoteTarget" | Out-String).Trim().Split()[0]
    $localHash = Get-LocalHash $LocalPath
    if ($remoteHash -ne $localHash) {
        throw "frida-server hash mismatch after push: local=$localHash remote=$remoteHash"
    }
    return @{ size = $localSize; sha256 = $localHash }
}

$pushMeta = Push-Binary -LocalPath $binaryPath -RemoteTarget $RemotePath

# Stop any prior instance before launching the new binary, then give it a
# moment to bind its port before we assert liveness.
Invoke-RootShell "pkill -9 -f frida-server >/dev/null 2>&1 || true" | Out-Null
Start-Sleep -Seconds 2
# 输出落到 $remoteLog：旧实现重定向到 /dev/null，导致下面失败分支 tail 的日志
# 永远是空的——最需要诊断信息的时刻反而没有信息。
Invoke-RootShell "rm -f $remoteLog" | Out-Null
Invoke-RootShell "nohup $RemotePath > $remoteLog 2>&1 &" | Out-Null

$psOut = ""
for ($i = 1; $i -le 10; $i++) {
    Start-Sleep -Seconds 2
    $psOut = Invoke-RootShell "ps -A | grep frida-server"
    if ($psOut -match "frida-server") { break }
}

Write-Output $psOut
Write-Output ("pushed size={0} sha256={1}" -f $pushMeta.size, $pushMeta.sha256)
if ($psOut -notmatch "frida-server") {
    $logTail = Invoke-RootShell "tail -n 20 $remoteLog 2>/dev/null"
    throw "frida-server did not stay running on $Serial (root method: $(if ($adbdRooted) { 'adb root' } else { $suForm })); log: $logTail"
}
