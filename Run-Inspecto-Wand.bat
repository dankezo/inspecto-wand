@echo off
rem Inspecto Wand - everyday start.
rem Launches the companion (if not already running) and opens the
rem monitoring window: live log, heartbeat, galaxy gem. No setup
rem questions when a config already exists.
setlocal
cd /d %~dp0
title Inspecto Wand

if not exist "%USERPROFILE%\.inspecto-companion.json" (
  echo.
  echo   Inspecto Wand is not set up on this machine yet.
  echo   Run Setup-Inspecto-Wand.bat first - it takes one minute:
  echo   paste your token, hit CONNECT, done.
  echo.
  pause
  exit /b 1
)

set "PYW="
where pyw >nul 2>nul && set "PYW=pyw"
if not defined PYW where pythonw >nul 2>nul && set "PYW=pythonw"
if not defined PYW where py >nul 2>nul && set "PYW=py"
if not defined PYW where python >nul 2>nul && set "PYW=python"

if not defined PYW (
  echo.
  echo   Python was not found on this machine.
  echo   Inspecto Wand needs Python 3.10 or newer - it is free:
  echo.
  echo       https://www.python.org/downloads/
  echo.
  echo   During install, tick "Add python.exe to PATH",
  echo   then double-click this file again.
  echo.
  start "" https://www.python.org/downloads/
  pause
  exit /b 1
)

rem Start the companion hidden if the scheduled task is not running it.
rem A second copy is harmless: the relay keeps the freshest heartbeat,
rem and the kill switch file stops all copies.
schtasks /query /tn "AgentInspectoCompanion" >nul 2>nul
if errorlevel 1 (
  echo Starting the Wand companion...
  start "" /min %PYW% inspecto_companion.py "%USERPROFILE%\.inspecto-companion.json"
) else (
  schtasks /run /tn "AgentInspectoCompanion" >nul 2>nul
)

echo Opening the Wand monitor...
start "" %PYW% inspecto_setup.pyw --monitor
exit /b 0
