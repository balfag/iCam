@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\.ready" (
    echo Installing dependencies, first run only...
    if not exist ".venv\Scripts\python.exe" python -m venv .venv || goto :fail
    ".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt || goto :fail
    echo ok> ".venv\.ready"
)
".venv\Scripts\python.exe" server.py %*
if errorlevel 1 pause
exit /b

:fail
echo Setup failed. Python 3.10 or newer is required.
pause
exit /b 1
