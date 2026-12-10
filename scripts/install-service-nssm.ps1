<#
.SYNOPSIS
    Installs the Azure AI Gatekeeper as a hardened LocalSystem Windows Service using NSSM.
.DESCRIPTION
    1. Copies config.toml to C:\ProgramData\AzureAIGatekeeper\config.toml (if not present)
       and locks NTFS permissions so only SYSTEM and Administrators can edit it (Users read-only).
    2. Registers the AzureAIGatekeeper Windows Service via NSSM with log rotation and auto-restart.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = (Get-Command python -ErrorAction Stop).Source,
    [string]$NssmExe = "nssm.exe",
    [string]$InstallDir = (Resolve-Path "$PSScriptRoot\..").Path,
    [string]$ProgramDataDir = "$env:ProgramData\AzureAIGatekeeper",
    [string]$ServiceName = "AzureAIGatekeeper"
)

$ErrorActionPreference = "Stop"

# Verify elevated administrator privileges
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw "Please run this script from an elevated (Administrator) PowerShell prompt."
}

$nssmCmd = Get-Command $NssmExe -ErrorAction SilentlyContinue
if (-not $nssmCmd) {
    throw "NSSM ('$NssmExe') not found on PATH. Download NSSM (https://nssm.cc) or install via 'winget install NSSM.NSSM', or use win_service.py with pywin32."
}

# 1. Create ProgramData directories & harden ACLs
$logDir = Join-Path $ProgramDataDir "logs"
New-Item -ItemType Directory -Force -Path $ProgramDataDir, $logDir | Out-Null

$configDest = Join-Path $ProgramDataDir "config.toml"
if (-not (Test-Path $configDest)) {
    $exampleCfg = Join-Path $InstallDir "config.example.toml"
    Copy-Item -Path $exampleCfg -Destination $configDest
    Write-Warning "Created $configDest from config.example.toml. Edit it with your Azure AI Gateway URL and Entra ID settings before starting the service!"
}

# Lock ProgramData config dir: SYSTEM & Administrators = Full, Users = Read-Only
icacls $ProgramDataDir /inheritance:r | Out-Null
icacls $ProgramDataDir /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null
# Logs dir: SYSTEM & Administrators only
icacls $logDir /inheritance:r | Out-Null
icacls $logDir /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

# 2. Install package into the target Python environment (editable or wheel)
Write-Host "Installing azure-ai-gatekeeper package into $PythonExe ..."
& $PythonExe -m pip install --no-deps --no-build-isolation "$InstallDir"
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed (exit code $LASTEXITCODE)"
}

# 3. Register NSSM service
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Stopping and removing existing service '$ServiceName' ..."
    & $nssmCmd.Source stop $ServiceName | Out-Null
    & $nssmCmd.Source remove $ServiceName confirm | Out-Null
}

Write-Host "Installing Windows Service '$ServiceName' ..."
& $nssmCmd.Source install $ServiceName $PythonExe "-m azure_ai_gatekeeper --config `"$configDest`" service"
& $nssmCmd.Source set $ServiceName DisplayName "Azure AI Gatekeeper"
& $nssmCmd.Source set $ServiceName Description "Per-user Windows SID-isolated localhost proxy for Azure AI Gateway with Microsoft Entra ID auth."
& $nssmCmd.Source set $ServiceName Start SERVICE_AUTO_START
& $nssmCmd.Source set $ServiceName ObjectName LocalSystem
& $nssmCmd.Source set $ServiceName AppStdout (Join-Path $logDir "service-stdout.log")
& $nssmCmd.Source set $ServiceName AppStderr (Join-Path $logDir "service-stderr.log")
& $nssmCmd.Source set $ServiceName AppRotateFiles 1
& $nssmCmd.Source set $ServiceName AppRotateBytes 10485760
& $nssmCmd.Source set $ServiceName AppRestartDelay 3000

Write-Host ""
Write-Host "Service '$ServiceName' installed." -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  1. Edit $configDest with your Azure AI Gateway URL, tenant_id, client_id, and scopes."
Write-Host "  2. Start the service:  Start-Service $ServiceName"
Write-Host "  3. Install the per-user logon task:  .\scripts\install-agent-logon-task.ps1"
