@echo off
rem Build InspectoWand.exe locally on Windows (bonus packaging path).
rem The .bat launchers remain the primary way to run Wand.
setlocal
cd /d %~dp0
title Build InspectoWand.exe

where py >nul 2>nul && set "PY=py"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python not found. Install it from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH", then run this file again.
  pause
  exit /b 1
)

echo Installing build dependencies...
%PY% -m pip install --upgrade -r requirements-build.txt
if errorlevel 1 ( echo pip install failed. & pause & exit /b 1 )

echo Building InspectoWand.exe...
%PY% -m PyInstaller --noconfirm inspecto-wand.spec
if errorlevel 1 ( echo Build failed. & pause & exit /b 1 )

echo Smoke test:
dist\InspectoWand.exe --version
echo.
echo Done: dist\InspectoWand.exe
pause
