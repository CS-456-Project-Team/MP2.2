#!/usr/bin/env sh
# macOS / Linux: create the virtual environment, install dependencies, start the app.
# Usage: ./setup.sh            (extra flags go to run.py, e.g. ./setup.sh --reset)
set -e
cd "$(dirname "$0")"
PY=python3
command -v python3 >/dev/null 2>&1 || PY=python
if [ ! -d .venv ]; then
  echo "Creating virtual environment in .venv ..."
  "$PY" -m venv .venv
fi
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
exec .venv/bin/python run.py "$@"
