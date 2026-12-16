@echo off
setlocal
chcp 65001 >nul 2>&1

set "SCRIPT_DIR=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%install-windows.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo Setup exited with error code %EXIT_CODE%.
    pause
) else (
    if "%~1"=="" (
        echo.
        echo Press any key to close this window...
        pause >nul
    )
)

exit /b %EXIT_CODE%
