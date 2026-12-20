param(
    # 留空则按 ANDROID_HOME → ANDROID_SDK_ROOT → PATH 顺序自动解析。
    # 不要硬编码机器特定的 SDK 路径：换台机器就失效，而且会把本机目录布局
    # 写进公开仓库（门禁的路径规则只认 \Users\，拦不住这种默认值）。
    [string]$AdbPath = "",
    [string]$Serial = "127.0.0.1:16384",
    [string]$Version = "17.32.1",
    [string]$Arch = "android-x86_64",
    [string]$RemotePath = "/data/local/tmp/frida-server",
    # 设备上已有同哈希二进制时跳过推送；-Force 强制整份重推。
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$Serial = $Serial.Trim()
if (-not $Serial -or $Serial.StartsWith('-') -or $Serial -notmatch '^[A-Za-z0-9._:\[\]@-]+$') {
    throw "invalid adb serial: $Serial"
}
if ($Version -notmatch '^[0-9]+(?:\.[0-9]+)*$') {
    throw "invalid frida version: $Version"
}
if ($Arch -notmatch '^[a-z0-9][a-z0-9_-]*$') {
    throw "invalid frida arch: $Arch"
}
$RemotePath = $RemotePath.Trim()
if ($RemotePath -notmatch '^/[A-Za-z0-9._/@+-]+$' -or $RemotePath.EndsWith('/') -or (($RemotePath -split '/') -contains '..')) {
    throw "invalid frida remote path: $RemotePath"
}
$procName = Split-Path -Leaf $RemotePath
if (-not $procName -or $procName -eq '/' -or $procName -eq '\') {
    throw "invalid frida remote path (missing binary name): $RemotePath"
}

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

# 客户端解释器必须真的装了 frida。从 MCP 服务器（uv venv）调用时，PATH 上的
# `python` 是只有 mcp/pycryptodome 的 venv 解释器，裸调用会在 import frida 处
# 抛 Traceback；而 $ErrorActionPreference='Stop' 会把整个安装流程打死，
# 报错还停留在版本探测那一行，与真正失败的原因无关。
function Resolve-FridaPython {
    $candidates = @()
    if ($env:REVERSELAB_HOST_PYTHON) { $candidates += $env:REVERSELAB_HOST_PYTHON }
    $onPath = Get-Command python -ErrorAction SilentlyContinue
    if ($onPath) { $candidates += $onPath.Source }
    if ($env:LOCALAPPDATA) {
        # 注意：-Filter 只接受单个文件名模式，带反斜杠的 "Python*\python.exe" 永远匹配不到。
        $pythonRoot = Join-Path $env:LOCALAPPDATA "Programs\Python"
        $candidates += (Get-ChildItem -Path $pythonRoot -Directory -Filter "Python*" -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "python.exe" })
    }
    foreach ($candidate in $candidates) {
        if (-not $candidate -or -not (Test-Path -LiteralPath $candidate)) { continue }
        $previous = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $null = & $candidate -c "import frida" 2>$null
            if ($LASTEXITCODE -eq 0) { return $candidate }
        } catch {
        } finally {
            $ErrorActionPreference = $previous
        }
    }
    return ""
}

function Get-FridaClientVersion {
    param([string]$PythonPath)
    if (-not $PythonPath) { return "" }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $PythonPath -c "import frida; print(frida.__version__)" 2>$null
        if ($LASTEXITCODE -ne 0) { return "" }
        return [string]($out | Select-Object -First 1)
    } catch {
        return ""
    } finally {
        $ErrorActionPreference = $previous
    }
}

$fridaPython = Resolve-FridaPython
if (-not $fridaPython) {
    Write-Warning "no python with frida found (tried REVERSELAB_HOST_PYTHON, PATH, %LOCALAPPDATA%\Programs\Python); skipping the client/server version cross-check."
}
$decompressPython = if ($fridaPython) { $fridaPython } else { "python" }

# 失败诊断要 tail 这个文件，所以启动时的输出必须落到它（见文件末尾）。
# 与 $RemotePath 绑定，避免两处各写一遍字符串而漂移。
$remoteLog = "$RemotePath.log"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cacheDir = Join-Path $scriptDir "..\..\tools\android\mobile\frida"
$cacheDir = [System.IO.Path]::GetFullPath($cacheDir)
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

$archiveName = "frida-server-$Version-$Arch.xz"
$archivePath = [System.IO.Path]::GetFullPath((Join-Path $cacheDir $archiveName))
$binaryName = "frida-server-$Version-$Arch"
$binaryPath = [System.IO.Path]::GetFullPath((Join-Path $cacheDir $binaryName))
if (-not $archivePath.StartsWith($cacheDir + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -or
    -not $binaryPath.StartsWith($cacheDir + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "frida cache path escaped cache directory: $cacheDir"
}
$url = "https://github.com/frida/frida/releases/download/$Version/$archiveName"

if (-not (Test-Path -LiteralPath $archivePath)) {
    $tmpArchive = "$archivePath.tmp.$PID"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmpArchive -TimeoutSec 120
        Move-Item -LiteralPath $tmpArchive -Destination $archivePath -Force
    } finally {
        if (Test-Path -LiteralPath $tmpArchive) {
            Remove-Item -LiteralPath $tmpArchive -Force -ErrorAction SilentlyContinue
        }
    }
}

if (-not (Test-Path -LiteralPath $binaryPath)) {
    @"
import lzma, sys, uuid
from pathlib import Path

archive = Path(sys.argv[1])
target = Path(sys.argv[2])
payload = lzma.decompress(archive.read_bytes())
if len(payload) < 1024 * 1024:
    raise SystemExit(f"frida-server payload looks truncated: {len(payload)} bytes")
if payload[:4] != b"\x7fELF":
    raise SystemExit("frida-server payload is not an ELF binary")
tmp = target.with_name(f"{target.name}.tmp.{uuid.uuid4().hex[:8]}")
tmp.write_bytes(payload)
tmp.replace(target)
"@ | & $decompressPython - $archivePath $binaryPath
    if ($LASTEXITCODE -ne 0) {
        throw "failed to decompress/verify frida-server archive: $archivePath"
    }
}

# frida-server versions are pinned per target; the client (frida python/tools)
# must share the same major.minor or the device handshake fails.
$clientVersion = Get-FridaClientVersion -PythonPath $fridaPython
if ($clientVersion) {
    $clientMinor = ($clientVersion -split '\.')[0..1] -join '.'
    $binaryMinor = ($Version -split '\.')[0..1] -join '.'
    if ($clientMinor -ne $binaryMinor) {
        Write-Warning "frida-server $Version does not match client $clientVersion (major.minor mismatch); pass -Version $clientVersion if the handshake fails."
    }
}

# adb 调用必须带超时。传输掉线时（adb root 重启 adbd、模拟器卡住、并发实例互踩）
# 裸 cmd /c 会永久挂住，而 MCP 侧是阻塞式调用 —— 一个挂住的 adb 会把整个 MCP
# 服务器拖死，只能杀进程恢复。这里用 Start-Process + WaitForExit(ms) 兜住。
# 走 Start-Process 而非 cmd /c 还有一个好处：不经 shell，命令里的 | 和 & 不会被
# cmd 解析，只有设备端 sh 才看到它们。
$script:GlobalAdbCommands = @(
    'devices', 'start-server', 'kill-server', 'connect', 'disconnect',
    'version', 'help', 'reconnect', 'pair', 'mdns', 'keygen', 'host-features'
)

function Format-Win32Arg {
    param([string]$Arg)
    if ($null -eq $Arg -or $Arg -eq "") { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $escaped = [regex]::Replace($Arg, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Format-PosixSingleQuote {
    param([string]$Value)
    return "'" + ($Value -replace "'", "'\''") + "'"
}

function Invoke-AdbProcess {
    param([string[]]$AdbArgs, [int]$TimeoutMs = 60000)
    $needsSerial = $false
    if ($AdbArgs -and $AdbArgs.Count -gt 0) {
        $first = $AdbArgs[0].Trim().ToLowerInvariant()
        if ($first -and ($first -notin $script:GlobalAdbCommands) -and ($first -notin @('-s', '-d', '-e', '-t'))) {
            $needsSerial = $true
        }
    }
    $prefix = if ($needsSerial) { @("-s", $Serial) } else { @() }
    $argv = ($prefix + $AdbArgs) | ForEach-Object { Format-Win32Arg $_ }
    $outFile = [System.IO.Path]::GetTempFileName()
    $errFile = [System.IO.Path]::GetTempFileName()
    try {
        $proc = Start-Process -FilePath $AdbPath -ArgumentList $argv -NoNewWindow -PassThru `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch { }
            return @{
                exit_code = -1
                stdout    = ""
                stderr    = "adb $($AdbArgs -join ' ') timed out after ${TimeoutMs}ms"
                timed_out = $true
            }
        }
        return @{
            exit_code = $proc.ExitCode
            stdout    = [string](Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue)
            stderr    = [string](Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue)
            timed_out = $false
        }
    } finally {
        Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-AdbCapture {
    param([string[]]$AdbArgs, [int]$TimeoutMs = 60000)
    $result = Invoke-AdbProcess -AdbArgs $AdbArgs -TimeoutMs $TimeoutMs
    return ($result.stdout + $result.stderr)
}

# MuMu 走 TCP 端点，需要显式 connect；AVD/真机由 adb server 直接托管，
# 这条会快速失败（已带超时，不会再挂住）。
$null = Invoke-AdbProcess -AdbArgs @("connect", $Serial) -TimeoutMs 15000

# Emulator/userdebug images expose `adb root`; prefer it so no `su` is needed.
# Production/user builds keep adbd unprivileged, so fall back to su.
function Get-ShellId {
    param([int]$Attempts = 6)
    for ($i = 1; $i -le $Attempts; $i++) {
        $out = Invoke-AdbCapture @("shell", "id")
        if ($out -match "uid=") { return $out }
        Start-Sleep -Seconds 2
        $null = Invoke-AdbProcess -AdbArgs @("wait-for-device") -TimeoutMs 30000
    }
    return ""
}

$adbdRooted = $false
$rootProbe = Get-ShellId
if ($rootProbe -notmatch "uid=0\(root\)") {
    $null = Invoke-AdbProcess -AdbArgs @("root") -TimeoutMs 30000
    Start-Sleep -Seconds 3
    $null = Invoke-AdbProcess -AdbArgs @("wait-for-device") -TimeoutMs 30000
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
        su_c    = "su -c 'id'"
        su_who  = "su 0 sh -c 'id'"
        su_root = "su root -c 'id'"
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
    $quoted = Format-PosixSingleQuote $Command
    switch ($suForm) {
        "su_who"  { return (Invoke-AdbCapture @("shell", "su 0 sh -c $quoted")) }
        "su_root" { return (Invoke-AdbCapture @("shell", "su root -c $quoted")) }
        default   { return (Invoke-AdbCapture @("shell", "su -c $quoted")) }
    }
}

# 注意：这里**不能**提前 pkill frida-server。启动前已有 `pkill -9 -f frida-server`，
# 而提前杀掉会让下面「二进制一致且服务端在跑 → 直接返回」的幂等判断恒为假，
# 每次调用都要走完整的停止/重启序列（25-35s，越过 MCP 客户端 30s 超时）。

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
    $runTag = [System.Guid]::NewGuid().ToString('N').Substring(0, 8)
    $staging = "/data/local/tmp/.rl-fs-parts-$runTag"
    $staged = "$RemoteTarget.new.$runTag"
    Invoke-RootShell "rm -rf $staging && mkdir -p $staging" | Out-Null

    $parts = [System.Collections.Generic.List[string]]::new()
    try {
        $stream = [System.IO.File]::OpenRead($LocalPath)
        try {
            $buffer = New-Object byte[] $ChunkBytes
            $index = 0
            while (($read = $stream.Read($buffer, 0, $ChunkBytes)) -gt 0) {
                $partLocal = Join-Path ([System.IO.Path]::GetTempPath()) ("rl-fs-part-{0}-{1:D3}" -f $runTag, $index)
                $partRemote = "$staging/p{0:D3}" -f $index
                try {
                    $partStream = [System.IO.File]::Create($partLocal)
                    try { $partStream.Write($buffer, 0, $read) } finally { $partStream.Dispose() }
                    for ($attempt = 1; $attempt -le 4; $attempt++) {
                        # Invoke-AdbProcess 用 Start-Process 重定向到文件，不经 cmd，
                        # 因此 adb 写 stderr 的进度输出不会在 $ErrorActionPreference='Stop'
                        # 下被当成终止错误，同时自带超时。
                        $pushResult = Invoke-AdbProcess -AdbArgs @("push", $partLocal, $partRemote) -TimeoutMs 180000
                        if ($pushResult.timed_out) {
                            throw "chunk $index push timed out after 180000ms (transport dropped?)"
                        }
                        Start-Sleep -Milliseconds 400
                        $null = Invoke-AdbProcess -AdbArgs @("wait-for-device") -TimeoutMs 30000
                        $remoteSize = (Invoke-RootShell "stat -c %s $partRemote 2>/dev/null || echo 0").Trim()
                        if ($remoteSize -eq "$read") { break }
                        if ($attempt -eq 4) {
                            throw "chunk $index push failed: local $read bytes, remote '$remoteSize' bytes"
                        }
                    }
                    $parts.Add($partRemote)
                } finally {
                    Remove-Item -LiteralPath $partLocal -Force -ErrorAction SilentlyContinue
                }
                $index++
            }
        } finally {
            $stream.Dispose()
        }

        # Assemble into a fresh file and rename over the target. Writing straight to
        # $RemoteTarget with `>` truncates the inode a running frida-server is
        # executing, which leaves it unlaunchable (ETXTBSY).
        Invoke-RootShell ("rm -f $staged && cat " + ($parts -join " ") + " > $staged && chmod 755 $staged && mv -f $staged $RemoteTarget") | Out-Null
        $remoteHash = (Invoke-RootShell "sha256sum $RemoteTarget" | Out-String).Trim().Split()[0]
        $localHash = Get-LocalHash $LocalPath
        if ($remoteHash -ne $localHash) {
            throw "frida-server hash mismatch after push: local=$localHash remote=$remoteHash"
        }
        return @{ size = $localSize; sha256 = $localHash }
    } finally {
        try { Invoke-RootShell "rm -rf $staging $staged" | Out-Null } catch { }
    }
}

# 设备上已有同哈希的二进制时跳过整份推送。推送是 adb root 重启 adbd 之后最容易
# 掉线的一步（105 MB 分块 + 逐块 stat 校验），内容一致时纯属浪费；而推送本身
# 正是「客户端 20-30s 超时 + 服务端管道阻塞」这一串故障的触发源。
$procFirst = $procName.Substring(0, 1)
$procRest = if ($procName.Length -gt 1) { $procName.Substring(1) } else { "" }
$procRestEscaped = [regex]::Replace($procRest, '([.+])', '\$1')
$procGrepPattern = "[${procFirst}]${procRestEscaped}"
$procRegex = [regex]::Escape($procName)

function Get-RunningFridaProcess {
    # 优先使用 pidof（精确进程名，无 grep 自匹配），缺失时回退到 `[f]rida-server` 防自匹配模式。
    $pids = (Invoke-RootShell "pidof $procName 2>/dev/null" | Out-String).Trim()
    if ($pids -match '^\d+(?:\s+\d+)*$') {
        $psMatched = (Invoke-RootShell "ps -A 2>/dev/null | grep -E '$procGrepPattern'" | Out-String).Trim()
        if ($psMatched) { return $psMatched }
        return "$procName pid=$pids"
    }
    return (Invoke-RootShell "ps -A 2>/dev/null | grep -E '$procGrepPattern'" | Out-String).Trim()
}

$localHash = Get-LocalHash $binaryPath
$remoteHash = (Invoke-RootShell "sha256sum $RemotePath 2>/dev/null" | Out-String).Trim().Split()[0]
$runningNow = Get-RunningFridaProcess

# 幂等快速返回：二进制一致且服务端已在跑时无事可做。整个序列（sha256sum + pkill +
# 启动 + 存活轮询）要 25-35s，正好越过 MCP 客户端默认的 30s 超时；这条早退把它压到
# 几秒，让「重复调用 ensure_server」变成安全的廉价操作。
if (-not $Force -and $remoteHash -eq $localHash -and $runningNow -match $procRegex) {
    Write-Output "$procName already running on device with matching binary; nothing to do"
    Write-Output ("reused size={0} sha256={1}" -f (Get-Item -LiteralPath $binaryPath).Length, $localHash)
    Write-Output $runningNow
    exit 0
}

if (-not $Force -and $remoteHash -eq $localHash) {
    Invoke-RootShell "chmod 755 $RemotePath" | Out-Null
    Write-Output ("{0} already up to date on device (sha256={1}); push skipped" -f $procName, $localHash)
    $pushMeta = @{ size = (Get-Item -LiteralPath $binaryPath).Length; sha256 = $localHash; skipped = $true }
} else {
    $pushMeta = Push-Binary -LocalPath $binaryPath -RemoteTarget $RemotePath
}

# Stop any prior instance before launching the new binary, then give it a
# moment to bind its port before we assert liveness.
Invoke-RootShell "pkill -9 -x $procName >/dev/null 2>&1 || pkill -9 -f $RemotePath >/dev/null 2>&1 || true" | Out-Null
Start-Sleep -Seconds 2
# 输出落到 $remoteLog：旧实现重定向到 /dev/null，导致下面失败分支 tail 的日志
# 永远是空的——最需要诊断信息的时刻反而没有信息。
Invoke-RootShell "rm -f $remoteLog" | Out-Null
Invoke-RootShell "nohup $RemotePath </dev/null > $remoteLog 2>&1 &" | Out-Null

$psOut = ""
for ($i = 1; $i -le 10; $i++) {
    Start-Sleep -Seconds 2
    $psOut = Get-RunningFridaProcess
    if ($psOut -match $procRegex) { break }
}

Write-Output $psOut
Write-Output ("{0} size={1} sha256={2}" -f $(if ($pushMeta.skipped) { "reused" } else { "pushed" }), $pushMeta.size, $pushMeta.sha256)
if ($psOut -notmatch $procRegex) {
    $logTail = Invoke-RootShell "tail -n 20 $remoteLog 2>/dev/null"
    throw "$procName did not stay running on $Serial (root method: $(if ($adbdRooted) { 'adb root' } else { $suForm })); log: $logTail"
}
