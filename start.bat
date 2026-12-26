@echo off
setlocal
title Ransomware Defense Platform
cd /d "%~dp0"

echo.
echo  Ransomware Defense Platform - one-click start
echo  ----------------------------------------------

rem Pick a Python 3.11+ (prefer 3.12 / 3.11 / 3.13, which have every package wheel).
set "PY="
for %%V in (3.12 3.11 3.13 3.14) do (
  if not defined PY (
    py -%%V -c "import sys" >nul 2>nul && set "PY=py -%%V"
  )
)
if not defined PY (
  python -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)" >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo.
  echo  Python 3.11 or newer was not found.
  echo  Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist ".venv\installed-v2.2.ok" (
  echo  First run: creating the Python environment. This takes a few minutes and needs internet once.
  if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv || goto :fail
  ".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
  ".venv\Scripts\python.exe" -m pip install -r requirements-app.txt || goto :fail
  echo  Installing packet capture support - Scapy...
  ".venv\Scripts\python.exe" -m pip install "scapy>=2.6" --quiet || echo  Scapy skipped. Packet capture will be unavailable.
  echo  Installing optional machine-learning libraries, skipped if unavailable...
  ".venv\Scripts\python.exe" -m pip install -r requirements-ml.txt --quiet || echo  ML libraries skipped. The app works without them.
  echo ok> ".venv\installed-v2.2.ok"
)

rem "start.bat window" keeps the old way: it runs in this window and stops when the window is closed.
if /i "%~1"=="window" (
  ".venv\Scripts\python.exe" run.py
  echo.
  echo  The platform has stopped.
  pause
  exit /b 0
)

".venv\Scripts\python.exe" run.py --background %*
if errorlevel 1 pause
timeout /t 8 >nul 2>nul
exit /b 0

:fail
echo.
echo  Setup failed. Check your internet connection, delete the .venv folder and run start.bat again.
pause
exit /b 1
