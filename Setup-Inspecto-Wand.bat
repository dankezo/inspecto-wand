@echo off
rem Inspecto Wand - setup / replace with this build.
rem 1. Finds Python. 2. Removes every old Wand scheduled task, GUI
rem and companion process (any folder/version) and verifies none
rem survive. 3. Only then opens THIS build's setup window: paste
rem token, pick profiles, CONNECT. CONNECT re-registers the
rem start-with-Windows task for this build when ticked.
setlocal
cd /d %~dp0
title Inspecto Wand Setup

set "PYW="
where pyw >nul 2>nul && set "PYW=pyw"
if not defined PYW where pythonw >nul 2>nul && set "PYW=pythonw"
set "PY="
where py >nul 2>nul && set "PY=py"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY set "PY=%PYW%"
if not defined PYW set "PYW=%PY%"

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
  %PY% -m pip install --user --quiet --disable-pip-version-check certifi
  if errorlevel 1 echo certifi install failed - continuing without it.
)

rem Preflight cleanup with the console Python so the result is
rem visible. Exit 2 = an old Wand copy could not be verified gone;
rem do not launch into a mixed old/new state.
%PY% inspecto_setup.pyw --cleanup-old
if errorlevel 1 (
  echo.
  echo   Old Wand cleanup was NOT verified. Nothing was launched.
  echo   Close any Wand window / pythonw companion in Task Manager,
  echo   then double-click this file again.
  echo.
  pause
  exit /b 2
)

echo Opening Inspecto Wand setup...
start "" %PYW% inspecto_setup.pyw
exit /b 0
