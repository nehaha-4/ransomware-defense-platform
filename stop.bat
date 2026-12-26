@echo off
title Stop protection
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo  The platform is not installed yet. Double-click start.bat first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" run.py --stop
timeout /t 6 >nul 2>nul
exit /b 0
