@echo off
:: Double-click installer for Azure AI Gatekeeper.
:: Requests administrator elevation (UAC) and runs scripts\Install-AzureAIGatekeeper.ps1
:: with Windows PowerShell, addressed by its full path so that PATH is not consulted.
setlocal
set "SCRIPT_DIR=%~dp0"
set "PS_SCRIPT=%SCRIPT_DIR%scripts\Install-AzureAIGatekeeper.ps1"
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

"%SystemRoot%\System32\net.exe" session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    "%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%PS_EXE%' -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%PS_SCRIPT%\"' -Verb RunAs"
    exit /b %errorlevel%
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%PS_SCRIPT%"
endlocal
