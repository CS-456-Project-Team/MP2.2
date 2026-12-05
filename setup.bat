@echo off
rem Windows: create the virtual environment, install dependencies, start the app.
rem Usage: setup.bat            (extra flags go to run.py, e.g. setup.bat --reset)
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment in .venv ...
  py -3 -m venv .venv 2>nul || python -m venv .venv
)
if not exist .venv\Scripts\python.exe (
  echo Could not create a virtual environment. Install Python 3.9+ from python.org and try again.
  exit /b 1
)
.venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check -r requirements.txt || exit /b 1
.venv\Scripts\python.exe run.py %*
