@echo off
rem Double-click to open the Inspecto Wand setup window.
cd /d %~dp0
where pyw >nul 2>nul && (start "" pyw inspecto_setup.pyw & exit /b)
where pythonw >nul 2>nul && (start "" pythonw inspecto_setup.pyw & exit /b)
where py >nul 2>nul && (py inspecto_setup.pyw & exit /b)
where python >nul 2>nul && (python inspecto_setup.pyw & exit /b)
echo Python not found. Install Python from python.org, then run this file again.
pause
