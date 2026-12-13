@echo off
rem Inspecto Wand - first-time setup.
rem Finds Python, installs the one optional dependency (certifi, for
rem reliable TLS on Windows), then opens the setup window: paste token,
rem pick profiles, CONNECT. Tools self-install from the Tools tab.
setlocal
cd /d %~dp0
title Inspecto Wand Setup

set "PY="
where pyw >nul 2>nul && set "PY=pyw"
if not defined PY where pythonw >nul 2>nul && set "PY=pythonw"
if not defined PY where py >nul 2>nul && set "PY=py"
if not defined PY where python >nul 2>nul && set "PY=python"

if not defined PY (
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

rem Optional dependency: certifi (TLS roots). Failure is not fatal -
rem the companion falls back to the system store.
%PY% -c "import certifi" >nul 2>nul
if errorlevel 1 (
  echo Installing certifi ^(one-time, for reliable TLS^)...
  %PY% -m pip install --user --quiet certifi
  if errorlevel 1 echo certifi install failed - continuing without it.
)

echo Opening Inspecto Wand setup...
start "" %PY% inspecto_setup.pyw
exit /b 0
