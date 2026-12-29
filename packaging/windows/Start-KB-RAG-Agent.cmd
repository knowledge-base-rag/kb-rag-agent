@echo off
setlocal
chcp 65001 >nul 2>&1

set "SCRIPT_DIR=%~dp0"
set "MISSING_FILE="
if not exist "%SCRIPT_DIR%install-windows.ps1" set "MISSING_FILE=install-windows.ps1"
if not exist "%SCRIPT_DIR%kb-rag-agent.exe" (
    if defined MISSING_FILE (
        set "MISSING_FILE=install-windows.ps1, kb-rag-agent.exe"
    ) else (
        set "MISSING_FILE=kb-rag-agent.exe"
    )
)

if defined MISSING_FILE (
    echo.
    echo ============================================================
    echo   Please extract the ZIP file first / 请先解压整个 ZIP 压缩包
    echo ============================================================
    echo.
    echo [EN] Missing beside Start-KB-RAG-Agent.cmd: %MISSING_FILE%
    echo      It looks like you double-clicked this file inside a ZIP preview.
    echo      1. Close this window.
    echo      2. Right-click kb-rag-agent-windows-x86_64.zip -^> click "Extract All..."
    echo      3. Open the extracted folder and double-click Start-KB-RAG-Agent.cmd.
    echo.
    echo [中文] 同目录下缺少文件：%MISSING_FILE%
    echo      您可能正在未解压的 ZIP 压缩包预览窗口中直接双击运行。
    echo      1. 关闭此窗口。
    echo      2. 右键点击 kb-rag-agent-windows-x86_64.zip -^> 选择「全部解压缩...」。
    echo      3. 打开解压后的文件夹，再双击运行 Start-KB-RAG-Agent.cmd。
    echo.
    if not "%KB_RAG_NO_PAUSE%"=="1" (
        pause
    )
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%install-windows.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo Setup exited with error code %EXIT_CODE%.
    if not "%KB_RAG_NO_PAUSE%"=="1" (
        pause
    )
) else (
    if "%~1"=="" (
        echo.
        echo Press any key to close this window...
        if not "%KB_RAG_NO_PAUSE%"=="1" (
            pause >nul
        )
    )
)

exit /b %EXIT_CODE%
