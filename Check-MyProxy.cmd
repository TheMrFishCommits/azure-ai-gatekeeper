@echo off
:: Self-check and sign-in helper for end users. No administrator rights needed.
:: Uses the interpreter in the protected program folder, never one found on PATH.
:: Optional first argument: the program folder, if the administrator installed to a
:: location other than "%ProgramFiles%\AzureAIGatekeeper".
:: The configuration file is the one the installer recorded in config-path.txt in the
:: program folder (only administrators can change that file). Without that file the
:: default location "%ProgramData%\AzureAIGatekeeper\config.toml" is used.
setlocal DisableDelayedExpansion
title Azure AI Gatekeeper - User Check

set "GK_HOME=%ProgramFiles%\AzureAIGatekeeper"
if exist "%~dp0venv-agent\Scripts\python.exe" set "GK_HOME=%~dp0."
if not "%~1"=="" set "GK_HOME=%~1"
set "GK_PY=%GK_HOME%\venv-agent\Scripts\python.exe"
set "GK_PYW=%GK_HOME%\venv-agent\Scripts\pythonw.exe"
set "GK_CONFIG="
if exist "%GK_HOME%\config-path.txt" set /p GK_CONFIG=<"%GK_HOME%\config-path.txt"
if not defined GK_CONFIG set "GK_CONFIG=%ProgramData%\AzureAIGatekeeper\config.toml"

echo ============================================================
echo   Azure AI Gatekeeper - My Session Check
echo ============================================================
echo.

if not exist "%GK_PY%" (
    echo [ERROR] Azure AI Gatekeeper is not installed in "%GK_HOME%".
    echo         Please contact your IT administrator.
    pause
    exit /b 1
)

echo Checking your Microsoft sign-in agent...
"%GK_PY%" -I -m azure_ai_gatekeeper --config "%GK_CONFIG%" status >nul 2>&1
if %errorlevel% neq 0 (
    echo Your per-user agent is not running yet. Starting it...
    start "" "%GK_PYW%" -I -m azure_ai_gatekeeper --config "%GK_CONFIG%" agent
    "%SystemRoot%\System32\timeout.exe" /t 3 /nobreak >nul
)

echo.
echo Checking the proxy connection and the Windows identity it sees for you:
echo ------------------------------------------------------------
"%GK_PY%" -I -m azure_ai_gatekeeper --config "%GK_CONFIG%" whoami
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] The proxy did not answer.
    echo         Ask your IT administrator to verify the AzureAIGatekeeper Windows service is running.
    pause
    exit /b 1
)

echo ------------------------------------------------------------
echo.
set /p DO_LOGIN="Would you like to sign in to Microsoft now? [Y/N]: "
if /I "%DO_LOGIN%"=="Y" (
    echo Opening Microsoft sign-in...
    "%GK_PY%" -I -m azure_ai_gatekeeper --config "%GK_CONFIG%" login
)

echo.
echo Point your AI tool at the proxy address your administrator gave you
echo (default http://127.0.0.1:4000) and supply your gateway API key as usual.
echo.
pause
endlocal
