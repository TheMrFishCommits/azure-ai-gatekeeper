@echo off
:: Double-click uninstaller for Azure AI Gatekeeper.
:: Default: removes the service, the logon task, running agents and the program folder;
::          KEEPS configuration, logs and per-user token caches.
:: To remove those as well:  Uninstall-Windows.cmd -Purge
setlocal
set "SCRIPT_DIR=%~dp0"
set "PS_SCRIPT=%SCRIPT_DIR%scripts\uninstall.ps1"
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "PURGE_ARG="
if /I "%~1"=="-Purge" set "PURGE_ARG= -Purge"

:: Do not keep the program folder open as the working directory while it is removed.
cd /d "%SystemRoot%"

"%SystemRoot%\System32\net.exe" session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    "%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%PS_EXE%' -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%PS_SCRIPT%\"%PURGE_ARG%' -Verb RunAs"
    exit /b %errorlevel%
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%PS_SCRIPT%"%PURGE_ARG%
endlocal
