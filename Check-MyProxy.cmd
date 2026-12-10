@echo off
:: Super-simple self-check & sign-in helper for Terminal Server end users (NO Admin required)
setlocal
title Azure AI Gatekeeper - User Check

echo ============================================================
echo   Azure AI Gatekeeper - My Session Check
echo ============================================================
echo.

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not on PATH. Please contact your IT administrator.
    pause
    exit /b 1
)

echo Checking your Microsoft auth agent...
python -m azure_ai_gatekeeper status >nul 2>&1
if %errorlevel% neq 0 (
    echo Your per-user auth agent is not running yet. Starting it in the system tray...
    start "" pythonw -m azure_ai_gatekeeper agent
    timeout /t 2 /nobreak >nul
)

echo.
echo Checking proxy connection and your isolated Windows identity:
echo ------------------------------------------------------------
python -m azure_ai_gatekeeper whoami
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Could not reach http://127.0.0.1:4000.
    echo         Ask your IT administrator to verify the AzureAIGatekeeper Windows Service is running.
    pause
    exit /b 1
)

echo ------------------------------------------------------------
echo.
set /p DO_LOGIN="Would you like to sign in to Microsoft now? [Y/N]: "
if /I "%DO_LOGIN%"=="Y" (
    echo Opening Microsoft sign-in...
    python -m azure_ai_gatekeeper login
)

echo.
echo Point your AI harness at:  http://127.0.0.1:4000
echo And supply your APIM API key as usual.
echo.
pause
endlocal
