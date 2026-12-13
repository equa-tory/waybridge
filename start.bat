@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
chcp 65001 >nul
where py >nul 2>nul
if %errorlevel% equ 0 (
    py -3 waybridge.py %*
) else (
    python waybridge.py %*
)
if errorlevel 1 (
    echo.
    echo Waybridge could not start. Make sure Python 3 is installed and available on PATH.
    pause
    exit /b 1
)
