#!/usr/bin/env bash
# One-click start for macOS / Linux. See start.bat for Windows.
set -euo pipefail
cd "$(dirname "$0")"
PY=$(command -v python3.12 || command -v python3.11 || command -v python3)
if [ ! -f .venv/installed.ok ]; then
  echo "First run: creating the Python environment..."
  [ -x .venv/bin/python ] || "$PY" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip --quiet
  .venv/bin/python -m pip install -r requirements-app.txt
  .venv/bin/python -m pip install -r requirements-ml.txt --quiet || echo "ML libraries skipped."
  touch .venv/installed.ok
fi
exec .venv/bin/python run.py "$@"
