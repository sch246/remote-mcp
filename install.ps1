<#
.SYNOPSIS
  remote-mcp (rmcp) one-line Windows installer / temporary runner / uninstaller.

.EXAMPLE
  # Install + start minimized visible window (no focus stealing) + print token:
  irm https://raw.githubusercontent.com/sch246/remote-mcp/main/install.ps1 | iex

.EXAMPLE
  # Temporary foreground mode (Ctrl+C or close window to stop & auto-clean):
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/sch246/remote-mcp/main/install.ps1))) -Temp

.EXAMPLE
  # Install + outbound reverse connection (using Hub one-way dial token) + boot autostart:
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/sch246/remote-mcp/main/install.ps1))) `
    -Dial http://hub:7777 -Token "<DIAL_TOKEN>" -Alias my-win -Autostart

.EXAMPLE
  # Uninstall cleanly:
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/sch246/remote-mcp/main/install.ps1))) -Uninstall
#>
param(
    [switch]$Temp,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$NoStart,
    [switch]$Autostart,
    [switch]$Watchdog,
    [switch]$Hidden,
    [int]$Port = 0,
    [string]$HostAddr = "",
    [string]$Dial = "",
    [string]$Token = "",
    [string]$Alias = "",
    [string]$AllowRelay = "",
    [string]$SourceUrl = ""
)

$ErrorActionPreference = "Stop"

# Also allow environment variables for plain `irm ... | iex` invocation
if (-not $Temp -and $env:RMCP_TEMP -in @("1", "true", "yes")) { $Temp = $true }
if (-not $Uninstall -and $env:RMCP_UNINSTALL -in @("1", "true", "yes")) { $Uninstall = $true }
if (-not $Purge -and $env:RMCP_PURGE -in @("1", "true", "yes")) { $Purge = $true }
if (-not $NoStart -and $env:RMCP_NO_START -in @("1", "true", "yes")) { $NoStart = $true }
if (-not $Autostart -and $env:RMCP_AUTOSTART -in @("1", "true", "yes")) { $Autostart = $true }
if (-not $Watchdog -and $env:RMCP_WATCHDOG -in @("1", "true", "yes")) { $Watchdog = $true }
if (-not $Hidden -and $env:RMCP_HIDDEN -in @("1", "true", "yes")) { $Hidden = $true }
if ($Port -le 0) { $Port = if ($env:RMCP_PORT) { [int]$env:RMCP_PORT } else { 7777 } }
if (-not $HostAddr) { $HostAddr = if ($env:RMCP_HOST) { $env:RMCP_HOST } else { "0.0.0.0" } }
if (-not $Dial -and $env:RMCP_DIAL) { $Dial = $env:RMCP_DIAL }
if (-not $Token -and $env:RMCP_TOKEN) { $Token = $env:RMCP_TOKEN }
if (-not $Alias -and $env:RMCP_ALIAS) { $Alias = $env:RMCP_ALIAS }
if (-not $AllowRelay -and $env:RMCP_ALLOW_RELAY) { $AllowRelay = $env:RMCP_ALLOW_RELAY }
if (-not $SourceUrl) {
    $SourceUrl = if ($env:RMCP_SOURCE_URL) { $env:RMCP_SOURCE_URL } else { "https://raw.githubusercontent.com/sch246/remote-mcp/main/rmcp.py" }
}

$InstallDir = if ($env:RMCP_INSTALL_DIR) { $env:RMCP_INSTALL_DIR } else { Join-Path $HOME ".rmcp" }
$StateDir = if ($env:RMCP_STATE_DIR) { $env:RMCP_STATE_DIR } else { Join-Path $HOME ".config\remote-agent-mcp" }

function Find-Python {
    foreach ($cand in @("python", "python3", "py")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $args = if ($cand -eq "py") { @("-3", "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)") } else { @("-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)") }
        & $cmd.Source @args 2>$null
        if ($LASTEXITCODE -eq 0) {
            if ($cand -eq "py") {
                $exe = (& $cmd.Source -3 -c "import sys; print(sys.executable)").Trim()
                if ($exe) { return $exe }
            }
            return $cmd.Source
        }
    }
    throw "Python 3.10+ is required and was not found in PATH."
}

function Download-Rmcp([string]$DestPath) {
    $dir = Split-Path -Parent $DestPath
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $sep = if ($SourceUrl.Contains("?")) { "&" } else { "?" }
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $url = "$SourceUrl${sep}_ts=$ts"
    $tmp = "$DestPath.tmp.$PID"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp
    Move-Item -Force -Path $tmp -Destination $DestPath
}

function Get-LanIp([string]$PyExe) {
    try {
        $ip = (& $PyExe -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("8.8.8.8",80)); print(s.getsockname()[0]); s.close()' 2>$null).Trim()
        if ($ip) { return $ip }
    } catch {}
    return "127.0.0.1"
}

function Test-LocalListener([int]$ListenPort) {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$ListenPort/ping" -TimeoutSec 2
        return ($r.StatusCode -eq 200)
    } catch {
        return $false
    }
}

if ($Uninstall) {
    $scriptPath = Join-Path $InstallDir "rmcp.py"
    if (Test-Path $scriptPath) {
        try {
            $py = Find-Python
            & $py $scriptPath :autostart off --local 2>$null | Out-Null
        } catch {}
    }
    $tokFile = Join-Path $StateDir "agent.token"
    if ((Test-Path $tokFile) -and (Test-LocalListener $Port)) {
        try {
            $tok = (Get-Content -Raw -Path $tokFile).Trim()
            Invoke-WebRequest -UseBasicParsing -Method Post -Uri "http://127.0.0.1:$Port/shutdown" `
                -Headers @{ Authorization = "Bearer $tok" } -ContentType "application/json" `
                -Body '{"delay":0.1}' -TimeoutSec 2 | Out-Null
        } catch {}
    }
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $InstallDir "rmcp.py"), (Join-Path $InstallDir "rmcp.cmd")
    if ($Purge -and (Test-Path $StateDir)) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StateDir
        Write-Host "[rmcp-install] uninstalled rmcp and purged state directory."
    } else {
        Write-Host "[rmcp-install] uninstalled rmcp (kept $StateDir; pass -Purge to remove)."
    }
    return
}

$PyExe = Find-Python

if ($Temp) {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rmcp-temp-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $scriptPath = Join-Path $tmpDir "rmcp.py"
    $prevState = $env:RMCP_STATE_DIR
    try {
        Download-Rmcp $scriptPath
        $env:RMCP_STATE_DIR = Join-Path $tmpDir "state"
        New-Item -ItemType Directory -Force -Path $env:RMCP_STATE_DIR | Out-Null

        if ($Dial) {
            if (-not $Token) { throw "-Dial requires -Token <DIAL_TOKEN>" }
            Write-Host "[rmcp-temp] temporary reverse connection (Ctrl+C or close window to stop & auto-clean)"
            $argsList = @(":dial", $Dial, "--token", $Token)
            if ($Alias) { $argsList += @("--alias", $Alias) }
            & $PyExe $scriptPath @argsList
            return
        }

        $lanIp = Get-LanIp $PyExe
        $hostAlias = if ($Alias) { $Alias } else { $env:COMPUTERNAME }
        if (-not $Token) {
            $Token = (& $PyExe -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
        }
        Write-Host "============================================================"
        Write-Host "  rmcp TEMPORARY mode (Ctrl+C or close window to stop & clean)"
        Write-Host "  URL   : http://${lanIp}:${Port}"
        Write-Host "  Token : $Token"
        Write-Host "  Connect from controller:"
        Write-Host "    rmcp :connect $hostAlias http://${lanIp}:${Port} --token $Token"
        Write-Host "============================================================"
        $argsList = @(":listen", "--host", $HostAddr, "--port", "$Port", "--token", $Token)
        if ($Alias) { $argsList += @("--alias", $Alias) }
        if ($AllowRelay) { $argsList += @("--allow-relay", $AllowRelay) }
        & $PyExe $scriptPath @argsList
    } finally {
        $env:RMCP_STATE_DIR = $prevState
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
    }
    return
}

# Persistent install mode
$ScriptPath = Join-Path $InstallDir "rmcp.py"
Download-Rmcp $ScriptPath

$CmdShim = Join-Path $InstallDir "rmcp.cmd"
$shimBody = "@echo off`r`n`"$PyExe`" `"$ScriptPath`" %*`r`n"
Set-Content -Path $CmdShim -Value $shimBody -Encoding Ascii

# Add $InstallDir to user PATH if missing
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathParts = if ($userPath) { $userPath -split ";" | Where-Object { $_ } } else { @() }
if ($pathParts -notcontains $InstallDir) {
    $newUserPath = (($pathParts + $InstallDir) -join ";")
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host "[rmcp-install] installed $ScriptPath (CLI shim: $CmdShim)"

if ($NoStart) {
    & $PyExe $ScriptPath --version
    return
}

if ($Dial) {
    if (-not $Token) { throw "-Dial requires -Token <DIAL_TOKEN>" }
    $dialArgs = @(":dial", $Dial, "--token", $Token, "--daemon")
    if (-not $Hidden) { $dialArgs += "--visible" }
    if ($Alias) { $dialArgs += @("--alias", $Alias) }
    if ($Watchdog) { $dialArgs += "--watchdog" }
    & $PyExe $ScriptPath @dialArgs
    if ($LASTEXITCODE -ne 0) { throw "rmcp :dial failed (exit code $LASTEXITCODE)" }
    if ($Autostart) {
        $asArgs = @(":autostart", "on", "--dial", $Dial, "--token", $Token, "--local")
        if ($Alias) { $asArgs += @("--alias", $Alias) }
        if ($Hidden) { $asArgs += "--hidden" }
        & $PyExe $ScriptPath @asArgs
        if ($LASTEXITCODE -ne 0) { throw "rmcp :autostart failed (exit code $LASTEXITCODE)" }
    }
    return
}

# Listener mode: stop existing local listener cleanly if already running on $Port
if (Test-LocalListener $Port) {
    Write-Host "[rmcp-install] existing listener detected on port $Port; restarting with updated rmcp.py..."
    $tokFile = Join-Path $StateDir "agent.token"
    if (Test-Path $tokFile) {
        try {
            $oldTok = (Get-Content -Raw -Path $tokFile).Trim()
            Invoke-WebRequest -UseBasicParsing -Method Post -Uri "http://127.0.0.1:$Port/shutdown" `
                -Headers @{ Authorization = "Bearer $oldTok" } -ContentType "application/json" `
                -Body '{"delay":0.1}' -TimeoutSec 2 | Out-Null
            Start-Sleep -Milliseconds 700
        } catch {}
    }
}

$listenArgs = @(":listen", "--host", $HostAddr, "--port", "$Port", "--daemon")
if (-not $Hidden) { $listenArgs += "--visible" }
if ($Token) { $listenArgs += @("--token", $Token) }
if ($Alias) { $listenArgs += @("--alias", $Alias) }
if ($AllowRelay) { $listenArgs += @("--allow-relay", $AllowRelay) }
if ($Watchdog) { $listenArgs += "--watchdog" }

$outRaw = (& $PyExe $ScriptPath @listenArgs) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "rmcp :listen failed (exit code $LASTEXITCODE)" }

$ready = $false
for ($i = 0; $i -lt 20; $i++) {
    if (Test-LocalListener $Port) {
        $ready = $true
        break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $ready) {
    throw "Listener failed to bind port $Port (check $StateDir\listen-$Port.log)"
}

if ($Autostart) {
    $asArgs = @(":autostart", "on", "--host", $HostAddr, "--port", "$Port", "--local")
    if ($Hidden) { $asArgs += "--hidden" }
    & $PyExe $ScriptPath @asArgs | Out-Null
}

$outObj = $outRaw | ConvertFrom-Json
$lanIp = Get-LanIp $PyExe
$hostAlias = if ($Alias) { $Alias } else { $env:COMPUTERNAME }

Write-Host $outRaw
Write-Host ""
Write-Host "============================================================"
Write-Host "  rmcp is running on http://${lanIp}:${Port}"
if (-not $Hidden) {
    Write-Host "  Window: minimized in taskbar (no focus stealing; close X to stop)"
}
Write-Host "  Token : $($outObj.token)"
Write-Host "  Connect from controller:"
Write-Host "    rmcp :connect $hostAlias http://${lanIp}:${Port} --token $($outObj.token)"
Write-Host "============================================================"
