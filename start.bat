@echo off
title HomeWifiRadar
cd /d "%~dp0"

set "PY="
where py >nul 2>nul
if not errorlevel 1 (
  py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
  if not errorlevel 1 set "PY=py -3"
)
if not defined PY (
  python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
  if not errorlevel 1 set "PY=python"
)

if not defined PY (
  echo.
  echo  Python 3.10 or newer is not installed.
  echo  Please install it from https://www.python.org/downloads/ and run this file again.
  echo  ^(Check "Add python.exe to PATH" during installation.^)
  echo.
  start "" https://www.python.org/downloads/
  pause
  exit /b 1
)

%PY% run.py serve
pause
