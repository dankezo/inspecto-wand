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

rem Start THIS folder's companion in the background. Never run the
rem scheduled task from here: an old task registration can point at
rem an old copy and resurrect it (live 2026-12-15: 3.8.5 kept
rem winning). The task is only for AtLogOn autostart and CONNECT
rem re-registers it at this build. pythonw + the companion
rem single-instance lock mean: no console window, never a second
rem copy. If the Monitor says version mismatch, press CONNECT -
rem it terminates old companions and replaces the task.
start "" %PYW% inspecto_companion.py "%USERPROFILE%\.inspecto-companion.json"

rem One window only: if Wand is already open (or hidden in the
rem background), this brings that same window forward.
start "" %PYW% inspecto_setup.pyw --monitor
exit /b 0
