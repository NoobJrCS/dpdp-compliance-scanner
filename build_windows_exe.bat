@echo off
setlocal
cd /d "%~dp0"
echo ============================================================
echo   DPDP Compliance Scanner -- Windows Desktop App Builder
echo ============================================================
powershell -ExecutionPolicy Bypass -File "%~dp0build_windows_exe.ps1"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Build failed with exit code %errorlevel%.
    pause
    exit /b %errorlevel%
)
echo.
pause
