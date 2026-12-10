<#
.SYNOPSIS
    Guided one-step installer for Azure AI Gatekeeper on Windows / Terminal Server.
.DESCRIPTION
    Supports both interactive double-click installation (via Install-Windows.cmd) and
    unattended scripted rollout (Intune / SCCM / GPO) via command-line parameters:
      1. Verifies Python 3.11+ is installed machine-wide.
      2. Installs the azure-ai-gatekeeper package (bundled wheel if present) and agent deps.
      3. Creates/updates C:\ProgramData\AzureAIGatekeeper\config.toml with locked NTFS ACLs.
      4. Registers & starts the LocalSystem Windows Service (NSSM if available, else native pywin32).
      5. Registers the All-Users AtLogOn Scheduled Task (MultipleInstances=Parallel) so every
         Terminal Server user automatically gets their own unprivileged tray auth agent.
      6. Verifies http://127.0.0.1:<port>/_proxy/health and starts the current user's tray agent.
#>
[CmdletBinding()]
param(
    [string]$UpstreamBaseUrl = "",
    [string]$TenantId = "",
    [string]$ClientId = "",
    [string]$Scope = "",
    [ValidateSet("both", "apim", "api-key")]
    [string]$ApiKeyHeaderMode = "both",
    [int]$ListenPort = 4000,
    [string]$ServiceName = "AzureAIGatekeeper",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent",
    [string]$ProgramDataDir = "$env:ProgramData\AzureAIGatekeeper",
    [switch]$SkipDependencyInstall,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Escape-TomlString([string]$Value) {
    return $Value.Replace('\', '\\').Replace('"', '\"')
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Azure AI Gatekeeper - Windows Installer" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

if (-not (Test-IsAdministrator)) {
    throw "Administrator privileges are required. Right-click Install-Windows.cmd and choose 'Run as administrator'."
}

# 1. Verify Python 3.11+
$pythonCmd = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    throw "Python 3.11+ was not found on PATH. Install Python machine-wide first (e.g. 'winget install Python.Python.3.13 --scope machine') and re-run."
}
$pythonExe = $pythonCmd.Source
$pythonDir = Split-Path -Parent $pythonExe
$pythonwExe = Join-Path $pythonDir "pythonw.exe"
if (-not (Test-Path $pythonwExe)) {
    $pythonwExe = $pythonExe
}

$pyVer = & $pythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ([version]$pyVer -lt [version]"3.11") {
    throw "Python 3.11+ is required (found Python $pyVer at $pythonExe)."
}
Write-Host "[1/6] Found Python $pyVer at $pythonExe" -ForegroundColor Green

# Warn if Python is installed inside a single user's AppData profile on a Terminal Server
if ($pythonExe -like "$env:USERPROFILE*") {
    Write-Warning "Python appears to be installed under $env:USERPROFILE. On a multi-user Terminal Server, install Python machine-wide (e.g. C:\Program Files\Python313) so all users and LocalSystem can access it."
}

$packageRoot = (Resolve-Path "$PSScriptRoot\..").Path

# 2. Install package and agent dependencies
Write-Host "[2/6] Installing azure-ai-gatekeeper package and Microsoft auth dependencies..." -ForegroundColor Cyan
$wheelFile = Get-ChildItem -Path (Join-Path $packageRoot "dist") -Filter "azure_ai_gatekeeper-*.whl" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if ($wheelFile) {
    & $pythonExe -m pip install --upgrade --no-deps "$($wheelFile.FullName)"
} else {
    & $pythonExe -m pip install --upgrade --no-deps --no-build-isolation "$packageRoot"
}
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install azure-ai-gatekeeper package (exit code $LASTEXITCODE)."
}

if (-not $SkipDependencyInstall) {
    $reqAgent = Join-Path $packageRoot "requirements-agent.txt"
    if (Test-Path $reqAgent) {
        & $pythonExe -m pip install --upgrade -r "$reqAgent"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install agent dependencies from $reqAgent."
        }
    }
}
Write-Host "      Package and dependencies installed." -ForegroundColor Green

# 3. Create / configure ProgramData config.toml with hardened ACLs
Write-Host "[3/6] Configuring $ProgramDataDir\config.toml ..." -ForegroundColor Cyan
$logDir = Join-Path $ProgramDataDir "logs"
New-Item -ItemType Directory -Force -Path $ProgramDataDir, $logDir | Out-Null
$configPath = Join-Path $ProgramDataDir "config.toml"

$writeNewConfig = $true
if ((Test-Path $configPath) -and (-not $UpstreamBaseUrl) -and (-not $TenantId) -and (-not $ClientId)) {
    if ($NonInteractive) {
        $writeNewConfig = $false
        Write-Host "      Preserving existing $configPath" -ForegroundColor Yellow
    } else {
        $keep = Read-Host "Existing config found at $configPath. Keep existing config? [Y/n]"
        if ($keep -eq "" -or $keep -match '^[Yy]') {
            $writeNewConfig = $false
        }
    }
}

if ($writeNewConfig) {
    if (-not $NonInteractive) {
        Write-Host ""
        Write-Host "Enter your Azure AI Gateway & Microsoft Entra ID settings:" -ForegroundColor Yellow
        if (-not $UpstreamBaseUrl) {
            $UpstreamBaseUrl = Read-Host "  Azure AI Gateway URL (dedicated AI Gateway or APIM endpoint)"
        }
        if (-not $TenantId) {
            $TenantId = Read-Host "  Entra ID Tenant ID (GUID or contoso.onmicrosoft.com)"
        }
        if (-not $ClientId) {
            $ClientId = Read-Host "  Entra ID Public Client App ID (GUID)"
        }
        if (-not $Scope) {
            $Scope = Read-Host "  Entra ID API Scope (e.g. api://<gateway-app-id>/AI.Access)"
        }
    }

    if (-not $UpstreamBaseUrl) { $UpstreamBaseUrl = "https://your-ai-gateway.azure-api.net" }
    if (-not $TenantId)        { $TenantId = "00000000-0000-0000-0000-000000000000" }
    if (-not $ClientId)        { $ClientId = "11111111-1111-1111-1111-111111111111" }
    if (-not $Scope)           { $Scope = "api://22222222-2222-2222-2222-222222222222/AI.Access" }

    $headerListToml = switch ($ApiKeyHeaderMode) {
        "apim"    { '["Ocp-Apim-Subscription-Key"]' }
        "api-key" { '["api-key"]' }
        default   { '["Ocp-Apim-Subscription-Key", "api-key"]' }
    }

    $cfgContent = @"
# Azure AI Gatekeeper Configuration (generated by Install-AzureAIGatekeeper.ps1)
[proxy]
listen_host = "127.0.0.1"
listen_ipv6 = true
listen_port = $ListenPort
upstream_base_url = "$(Escape-TomlString $UpstreamBaseUrl.TrimEnd('/'))"
connect_timeout_seconds = 30.0
read_timeout_seconds = 600.0
max_concurrent_requests = 256
pipe_prefix = "AzureAIGatekeeper"
pipe_wait_timeout_ms = 5000
reject_system_callers = true
retry_on_upstream_401 = true
verify_tls = true
log_level = "INFO"

[headers]
extract_api_key_headers = ["Ocp-Apim-Subscription-Key", "api-key", "x-api-key", "x-goog-api-key", "Authorization"]
extract_api_key_query_params = ["subscription-key", "api-key", "key"]
strip_extracted_query_param = true
upstream_api_key_headers = $headerListToml
jwt_header_name = "Authorization"
jwt_header_prefix = "Bearer "
require_api_key = true
strip_client_auth_headers = ["Authorization", "Ocp-Apim-Subscription-Key", "api-key", "x-api-key", "x-goog-api-key"]

[auth]
tenant_id = "$(Escape-TomlString $TenantId)"
client_id = "$(Escape-TomlString $ClientId)"
scopes = ["$(Escape-TomlString $Scope)"]
auth_flow = "auto"
auto_interactive_login = true
token_expiry_buffer_seconds = 120
enable_tray = true
"@
    Set-Content -Path $configPath -Value $cfgContent -Encoding UTF8
}

# Harden ProgramData NTFS ACLs: SYSTEM & Administrators = Full, Users = Read-Only
icacls $ProgramDataDir /inheritance:r | Out-Null
icacls $ProgramDataDir /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null
icacls $logDir /inheritance:r | Out-Null
icacls $logDir /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
Write-Host "      Config ready and NTFS ACLs hardened." -ForegroundColor Green

# 4. Install and start LocalSystem Windows Service (NSSM preferred, pywin32 fallback)
Write-Host "[4/6] Installing Windows Service '$ServiceName'..." -ForegroundColor Cyan
$nssmPath = $null
$nssmCmd = Get-Command nssm.exe -ErrorAction SilentlyContinue
if ($nssmCmd) {
    $nssmPath = $nssmCmd.Source
} else {
    $bundledNssm = Join-Path $packageRoot "tools\nssm.exe"
    if (Test-Path $bundledNssm) {
        $nssmPath = (Resolve-Path $bundledNssm).Path
    }
}

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
}

if ($nssmPath) {
    if ($existingSvc) {
        & $nssmPath remove $ServiceName confirm | Out-Null
    }
    & $nssmPath install $ServiceName $pythonExe "-m azure_ai_gatekeeper --config `"$configPath`" service" | Out-Null
    & $nssmPath set $ServiceName DisplayName "Azure AI Gatekeeper" | Out-Null
    & $nssmPath set $ServiceName Description "Per-user Windows SID-isolated localhost proxy for Azure AI Gateway with Microsoft Entra ID auth." | Out-Null
    & $nssmPath set $ServiceName Start SERVICE_AUTO_START | Out-Null
    & $nssmPath set $ServiceName ObjectName LocalSystem | Out-Null
    & $nssmPath set $ServiceName AppStdout (Join-Path $logDir "service-stdout.log") | Out-Null
    & $nssmPath set $ServiceName AppStderr (Join-Path $logDir "service-stderr.log") | Out-Null
    & $nssmPath set $ServiceName AppRotateFiles 1 | Out-Null
    & $nssmPath set $ServiceName AppRotateBytes 10485760 | Out-Null
    & $nssmPath set $ServiceName AppRestartDelay 3000 | Out-Null
    Write-Host "      Registered service via NSSM." -ForegroundColor Green
} else {
    Write-Host "      NSSM not found; installing native pywin32 Windows Service..." -ForegroundColor Yellow
    if (-not $SkipDependencyInstall) {
        & $pythonExe -m pip install --upgrade pywin32
        if ($LASTEXITCODE -ne 0) {
            throw "Could not install pywin32 and NSSM was not found. Install NSSM (winget install NSSM.NSSM) or pywin32 and re-run."
        }
    }
    & $pythonExe -m azure_ai_gatekeeper.win_service --startup auto install
    if ($LASTEXITCODE -ne 0) {
        throw "Native pywin32 service installation failed."
    }
    Write-Host "      Registered native pywin32 Windows Service." -ForegroundColor Green
}

Start-Service -Name $ServiceName
Start-Sleep -Seconds 2

# 5. Register All-Users Logon Scheduled Task (MultipleInstances=Parallel for Terminal Servers)
Write-Host "[5/6] Registering per-user logon Scheduled Task '$TaskName'..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "install-agent-logon-task.ps1") `
    -PythonwExe $pythonwExe `
    -ConfigPath $configPath `
    -TaskName $TaskName

# 6. Verify health endpoint
Write-Host "[6/6] Verifying proxy health endpoint..." -ForegroundColor Cyan
try {
    $health = Invoke-RestMethod -Uri "http://127.0.0.1:$ListenPort/_proxy/health" -TimeoutSec 5
    Write-Host "      Health OK: status=$($health.status), version=$($health.version), upstream=$($health.upstream)" -ForegroundColor Green
} catch {
    Write-Warning "Proxy service started, but health check on http://127.0.0.1:$ListenPort/_proxy/health failed: $_"
    Write-Warning "Check logs in $logDir and config in $configPath."
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Installation Complete!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "Shared Proxy URL (all users):  http://127.0.0.1:$ListenPort"
Write-Host "Config file (admin-only edit): $configPath"
Write-Host ""
Write-Host "For end users:"
Write-Host "  - On next Windows logon, the Microsoft auth tray icon starts automatically."
Write-Host "  - Users currently logged in can double-click Check-MyProxy.cmd to start & verify now."
Write-Host "  - Point any AI harness at http://127.0.0.1:$ListenPort with its gateway API key."
