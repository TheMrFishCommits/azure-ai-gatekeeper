<#
.SYNOPSIS
    Registers an All-Users Logon Scheduled Task to auto-start the per-user Microsoft auth agent
    in every Terminal Server (RDS/AVD) user session.
.DESCRIPTION
    Uses MultipleInstances=Parallel so EVERY concurrent RDS user session gets its own
    unprivileged agent process running with pythonw.exe (no console window).
#>
[CmdletBinding()]
param(
    [string]$PythonwExe = (Get-Command pythonw -ErrorAction Stop).Source,
    [string]$ConfigPath = "$env:ProgramData\AzureAIGatekeeper\config.toml",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent"
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Please run this script from an elevated (Administrator) PowerShell prompt."
}

$action = New-ScheduledTaskAction `
    -Execute $PythonwExe `
    -Argument "-m azure_ai_gatekeeper --config `"$ConfigPath`" agent"

$trigger = New-ScheduledTaskTrigger -AtLogOn

$principal = New-ScheduledTaskPrincipal `
    -GroupId "BUILTIN\Users" `
    -RunLevel Limited

# CRITICAL for Windows Terminal Servers:
# MultipleInstances = Parallel ensures User 2, User 3, ... all get their own agent on logon!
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
    -Description "Starts the per-user Microsoft Entra ID auth agent for Azure AI Gatekeeper in each interactive user session." `
    -Force | Out-Null

Write-Host "Scheduled Task '$TaskName' registered for BUILTIN\Users (AtLogOn, Parallel instances)." -ForegroundColor Green
Write-Host "Users currently logged in can start it immediately without logging off:"
Write-Host "  Start-Process `"$PythonwExe`" -ArgumentList '-m azure_ai_gatekeeper --config `"$ConfigPath`" agent'"
