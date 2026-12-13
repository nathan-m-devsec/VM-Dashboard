# Run the dashboard in this window. Close the window to stop it; run this
# again to restart it (after a pull, or whenever it needs a restart).
#
# Laptop only. On the server the app runs in Docker (docs/DEPLOY.md).
#
# Run:  powershell -NoProfile -File start_server.ps1
#
# What it does, in order:
# 1. Drops the launching session's Claude / Anthropic variables. A process
#    inherits its parent's environment, so a server started from a Claude Code
#    session would carry that session's CLAUDE_* variables (some are
#    credentials) for as long as it runs, visible to anything that reads
#    process environments, such as endpoint-security tooling that attaches
#    them to its alerts. The app reads none of them.
# 2. If a dashboard is already answering on 8020, checks no refresh is
#    running (a restart kills a refresh and leaves a "running" row behind),
#    then stops it, so running this again is a restart.
# 3. Runs the server in the foreground. Closing the window stops it. If it
#    stops by itself, the window stays open so the error can be read.
#
# No "-ExecutionPolicy Bypass": a RemoteSigned policy runs local scripts, and a
# Bypass flag on a PowerShell command line is a common EDR detection in its
# own right.

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$port = 8020
$python = Join-Path $root '.venv\Scripts\python.exe'
$Host.UI.RawUI.WindowTitle = 'Exposure Dashboard (close this window to stop it)'

# 1. Names collected first, then cleared: removing while Get-ChildItem is
# still enumerating skipped one of 28 when tested.
$names = @(Get-ChildItem Env: |
    Where-Object { $_.Name -match '^(CLAUDE|ANTHROPIC)' } |
    ForEach-Object { $_.Name })
foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $null, 'Process') }

# 2. A dashboard already running: refuse to cut off a refresh, then stop it.
$listening = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
if ($listening.Count -gt 0) {
    $busy = $null
    try {
        $status = Invoke-RestMethod "http://127.0.0.1:$port/api/run/status" `
            -Headers @{ 'X-Requested-With' = 'fetch' } -TimeoutSec 10
        if ($status.running) { $busy = $status.running }
        elseif ($status.starting) { $busy = $status.starting }
    } catch {
        Write-Host "The dashboard on $port did not answer; stopping it anyway."
    }
    if ($busy) {
        Write-Host ''
        Write-Host "A refresh is running ($busy). Restarting now kills it and leaves a"
        Write-Host "'running' row behind. Wait for it to finish (the Collection page"
        Write-Host 'shows when), then run this again.'
        Write-Host ''
        $answer = Read-Host 'Type RESTART to stop it anyway, or press Enter to leave it running'
        if ($answer -ne 'RESTART') { exit 1 }
    }
    Write-Host 'Stopping the dashboard that is already running...'
    # The venv's python.exe is a launcher that starts the real interpreter as
    # its child, and the child holds the port: stop both.
    foreach ($procId in ($listening | Select-Object -ExpandProperty OwningProcess -Unique)) {
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        if ($proc) {
            $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ParentProcessId)" -ErrorAction SilentlyContinue
            if ($parent -and $parent.ExecutablePath -eq $python) {
                Stop-Process -Id $parent.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) -and
           ((Get-Date) -lt $deadline)) {
        Start-Sleep -Milliseconds 500
    }
}

# 3. In the foreground: this window is the server.
Set-Location $root
Write-Host ''
Write-Host "Exposure Dashboard: http://127.0.0.1:$port"
Write-Host 'Close this window to stop it. Run start_server.ps1 again to restart it.'
Write-Host 'Before closing, check the Collection page shows no refresh running.'
Write-Host ''
& $python -m app.main
$code = $LASTEXITCODE
Write-Host ''
Write-Host "The dashboard has stopped (exit code $code)."
Read-Host 'Press Enter to close this window' | Out-Null
