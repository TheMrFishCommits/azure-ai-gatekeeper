@echo off
:: Double-click uninstaller for Azure AI Gatekeeper
setlocal
set "SCRIPT_DIR=%~dp0"
set "PS_SCRIPT=%SCRIPT_DIR%scripts\uninstall.ps1"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%PS_SCRIPT%\"' -Verb RunAs"
    exit /b %errorlevel%
)

powershell -NoProfile -ExecutionPolicy Bypass -NoExit -File "%PS_SCRIPT%"
endlocal
