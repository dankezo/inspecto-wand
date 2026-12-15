# Install the Inspecto companion on Danny's Windows PC, full setup in one run.
# Usage: powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Token <token>
# The token is stored in the INSPECTO_TOKEN user environment variable only;
# it is never written into the task definition or the config file.
param([string]$Token, [switch]$NoAutostart, [string]$ExpectedVersion)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
# Prefer the packaged exe when it sits next to this script (no Python
# needed); otherwise run the companion script with Python.
$exe = Join-Path $here "InspectoWand.exe"
$python = $null
if (-not (Test-Path $exe)) {
    # pythonw = no console window for the background companion.
    $python = (Get-Command pythonw -ErrorAction SilentlyContinue).Source
    if (-not $python) { $python = (Get-Command pyw -ErrorAction SilentlyContinue).Source }
    if (-not $python) {
        $consolePython = (Get-Command python -ErrorAction SilentlyContinue).Source
        if ($consolePython) {
            $sibling = Join-Path (Split-Path $consolePython) "pythonw.exe"
            if (Test-Path $sibling) { $python = $sibling } else { $python = $consolePython }
        }
    }
    if (-not $python) { $python = (Get-Command py -ErrorAction SilentlyContinue).Source }
    if (-not $python) {
        throw "Python not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), or use InspectoWand.exe."
    }
}
if (-not $Token) { $Token = $env:INSPECTO_TOKEN }
if (-not $Token) { $Token = Read-Host "Paste the Inspecto companion token" }
if (-not $Token) { throw "No token given, nothing installed." }
setx INSPECTO_TOKEN $Token | Out-Null
$env:INSPECTO_TOKEN = $Token
$config = Join-Path $env:USERPROFILE ".inspecto-companion.json"
# Legacy INSPECTO-KILL: ignored and deleted. There is no lock latch.
Remove-Item (Join-Path $env:USERPROFILE "INSPECTO-KILL") -Force -ErrorAction SilentlyContinue
if (-not (Test-Path $config)) {
    Copy-Item (Join-Path $here "companion.example.json") $config
    Write-Host "Created $config"
}
New-Item -ItemType Directory -Force -Path "C:\inspecto-work" | Out-Null
if (Test-Path $exe) {
    $runner = $exe
    $runnerArgs = "--companion `"$config`""
} else {
    $runner = $python
    $runnerArgs = "`"$here\inspecto_companion.py`" `"$config`""
}
$action = New-ScheduledTaskAction -Execute $runner `
    -Argument $runnerArgs -WorkingDirectory $here
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit 0 `
    -MultipleInstances IgnoreNew
# CONNECT/install replaces any old companion, it does not race it.
# Live 2026-12-15: companion-main kept reporting 3.8.5
# killSwitched=true after the new final installed - an old process
# / scheduled task was winning. Order matters:
#   1. disable + stop the task FIRST so restart-on-failure cannot
#      resurrect the old copy while we kill it;
#   2. terminate ALL companion processes, any path, any version
#      (python running inspecto_companion.py, or InspectoWand.exe
#      --companion), excluding this installer itself;
#   3. verify none survive - survivors fail the install loudly
#      instead of starting a new copy that loses the lock/heartbeat.
Disable-ScheduledTask -TaskName "AgentInspectoCompanion" -ErrorAction SilentlyContinue | Out-Null
Stop-ScheduledTask -TaskName "AgentInspectoCompanion" -ErrorAction SilentlyContinue
function Get-CompanionProcesses {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProcessId -ne $PID -and (
                ($_.Name -like "python*" -or $_.Name -like "py*.exe") -and $_.CommandLine -like "*inspecto_companion.py*" -or
                ($_.Name -like "InspectoWand*" -and $_.CommandLine -like "*--companion*") -or
                ($_.Name -like "python*" -and $_.CommandLine -like "*inspecto_wand.py*" -and $_.CommandLine -like "*--companion*"))
        }
}
for ($round = 0; $round -lt 3; $round++) {
    $olds = @(Get-CompanionProcesses)
    if ($olds.Count -eq 0) { break }
    $olds | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
}
$survivors = @(Get-CompanionProcesses)
if ($survivors.Count -gt 0) {
    $pids = ($survivors | ForEach-Object { $_.ProcessId }) -join ", "
    throw "Old companion process(es) still running (pid $pids) after termination attempts - new companion NOT started. Close them in Task Manager and run CONNECT/install again."
}
if ($NoAutostart) {
    Unregister-ScheduledTask -TaskName "AgentInspectoCompanion" `
        -Confirm:$false -ErrorAction SilentlyContinue
} else {
    Register-ScheduledTask -TaskName "AgentInspectoCompanion" `
        -Action $action -Trigger $trigger -Settings $settings `
        -Force | Out-Null
}
# Start NOW directly, inheriting this process environment (which
# already carries the just-pasted token). Start-ScheduledTask was
# the silent killer: Task Scheduler can hand the task an
# environment block from before setx ran, so the companion died
# tokenless under pythonw and CONNECT stayed stale for hours.
# The scheduled task remains only for AtLogOn autostart; the
# companion single-instance lock prevents a duplicate then.
Start-Sleep -Milliseconds 800
$proc = Start-Process -FilePath $runner `
    -ArgumentList $runnerArgs `
    -WorkingDirectory $here -WindowStyle Hidden -PassThru
# Verify the startup receipt instead of assuming: a companion that
# exits in the first seconds must fail CONNECT loudly with its
# recorded reason, not leave the GUI polling a stale heartbeat.
$statusPath = Join-Path $env:USERPROFILE ".inspecto-wand-status.json"
$deadline = (Get-Date).AddSeconds(12)
while ((Get-Date) -lt $deadline) {
    $proc.Refresh()
    $receipt = $null
    if (Test-Path $statusPath) {
        try { $receipt = Get-Content $statusPath -Raw | ConvertFrom-Json } catch {}
    }
    if ($proc.HasExited) {
        $reason = if ($receipt -and $receipt.lastError) { $receipt.lastError } else { "no startup receipt written" }
        throw "Companion exited at startup (exit $($proc.ExitCode)): $reason"
    }
    if ($receipt -and $receipt.pid -eq $proc.Id -and $receipt.lastBeatOk) {
        if ($ExpectedVersion -and $receipt.version -ne $ExpectedVersion) {
            throw "Companion version mismatch: started pid $($proc.Id) reports version $($receipt.version), this installer is $ExpectedVersion - an old companion is still winning. Press CONNECT again; if it persists, an old scheduled task/copy is respawning it."
        }
        break
    }
    Start-Sleep -Milliseconds 500
}
Write-Host "Companion started in the background (no console window). The Wand window verifies the relay heartbeat before it says Connected."
Write-Host "Emergency stop button stops current jobs once. Nothing stays locked; there is no lock toggle."
