@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
chcp 65001 >nul
py -3 --version >nul 2>nul
if %errorlevel% equ 0 (
    py -3 waybridge.py %*
) else (
    python -c "import sys; sys.exit(sys.version_info.major != 3)" >nul 2>nul
    if errorlevel 1 (
        echo Make sure Python 3 is installed and available on PATH.
        pause
        exit /b 1
    )
    python waybridge.py %*
)
if errorlevel 1 (
    pause
    exit /b 1
)
