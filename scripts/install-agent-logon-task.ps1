<#
.SYNOPSIS
    Registers the logon task that starts the per-user sign-in agent in every user session.
.DESCRIPTION
    Normally called by Install-AzureAIGatekeeper.ps1. Works under Windows PowerShell 5.1
    and PowerShell 7. Must be run by an administrator.

    One machine-wide task is registered for the BUILTIN\Users group with an "at logon"
    trigger, least privileges, and MultipleInstances=Parallel, so each interactive session
    on a multi-user host gets its own unprivileged agent process. This task is the only
    autostart entry the product creates; there are no per-user Run keys or Startup items.

    The interpreter must be an absolute path in a location that only SYSTEM and
    Administrators can change (the agent environment created by the installer). The task
    runs code as every user who logs on, so a user-writable interpreter is refused.
#>
[CmdletBinding()]
param(
    [string]$PythonwExe = "$env:ProgramFiles\AzureAIGatekeeper\venv-agent\Scripts\pythonw.exe",
    [string]$ConfigPath = "$env:ProgramData\AzureAIGatekeeper\config.toml",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent"
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "Gatekeeper.Common.ps1")

if (-not (Test-GkIsAdministrator)) {
    throw "Please run this script from an elevated (Administrator) PowerShell prompt."
}

if (-not (Test-Path -LiteralPath $PythonwExe -PathType Leaf)) {
    throw "Agent interpreter not found: $PythonwExe. Run Install-AzureAIGatekeeper.ps1 first."
}
$PythonwExe = (Get-Item -LiteralPath $PythonwExe -Force).FullName
Assert-GkTrustedPath -Path $PythonwExe -What "Agent interpreter"

# -I: isolated mode (no PYTHON* environment variables, no per-user site-packages, no
# working directory on the import path).
$agentArguments = Join-GkNativeArguments -ArgumentList @("-I", "-m", "azure_ai_gatekeeper", "--config", $ConfigPath, "agent")

$action = New-ScheduledTaskAction -Execute $PythonwExe -Argument $agentArguments
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited

# MultipleInstances=Parallel: on a multi-user host every logon starts its own instance.
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances Parallel

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description "Starts the per-user Microsoft Entra ID sign-in agent for Azure AI Gatekeeper in each interactive user session." `
    -Force -ErrorAction Stop | Out-Null

if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    throw "Scheduled task '$TaskName' was not found after registering it."
}

Write-Host "      Scheduled task '$TaskName' registered for BUILTIN\Users (at logon, one instance per session)." -ForegroundColor Green
Write-Host "      Task action: `"$PythonwExe`" $agentArguments"
