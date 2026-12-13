# Install the Inspecto companion on Danny's Windows PC, full setup in one run.
# Usage: powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Token <token>
# The token is stored in the INSPECTO_TOKEN user environment variable only;
# it is never written into the task definition or the config file.
param([string]$Token, [switch]$NoAutostart)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
# Prefer the packaged exe when it sits next to this script (no Python
# needed); otherwise run the companion script with Python.
$exe = Join-Path $here "InspectoWand.exe"
$python = $null
if (-not (Test-Path $exe)) {
    $python = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $python) { $python = (Get-Command py).Source }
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
    -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit 0
if ($NoAutostart) {
    Unregister-ScheduledTask -TaskName "AgentInspectoCompanion" `
        -Confirm:$false -ErrorAction SilentlyContinue
    Start-Process -FilePath $runner `
        -ArgumentList $runnerArgs `
        -WorkingDirectory $here -WindowStyle Hidden
} else {
    Register-ScheduledTask -TaskName "AgentInspectoCompanion" `
        -Action $action -Trigger $trigger -Settings $settings `
        -Force | Out-Null
    Start-ScheduledTask -TaskName "AgentInspectoCompanion"
}
Write-Host "Companion installed and running. It should appear on the Inspecto dashboard as companion-main."
Write-Host "Kill switch: create INSPECTO-KILL next to $config"
