#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if ! python3 -m venv .venv 2>/dev/null; then
  echo "Recreating virtual environment..."
  rm -rf .venv
  python3 -m venv .venv
fi

.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"

echo "Install complete."
