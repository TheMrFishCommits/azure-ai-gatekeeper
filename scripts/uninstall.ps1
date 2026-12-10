<#
.SYNOPSIS
    Uninstalls the Azure AI Gatekeeper service and per-user logon Scheduled Task.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "AzureAIGatekeeper",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent",
    [string]$NssmExe = "nssm.exe"
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Please run this script from an elevated (Administrator) PowerShell prompt."
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed Scheduled Task '$TaskName'."
}

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    $nssmCmd = Get-Command $NssmExe -ErrorAction SilentlyContinue
    if ($nssmCmd) {
        & $nssmCmd.Source remove $ServiceName confirm
    } else {
        sc.exe delete $ServiceName | Out-Null
    }
    Write-Host "Removed Windows Service '$ServiceName'."
}

Write-Host "Uninstall complete. Configuration in $env:ProgramData\AzureAIGatekeeper and per-user DPAPI caches in %LOCALAPPDATA%\AzureAIGatekeeper were preserved."
