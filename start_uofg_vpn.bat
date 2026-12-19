@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv\Scripts\python.exe not found.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" "start_uofg_vpn.py" %*
echo.
pause
