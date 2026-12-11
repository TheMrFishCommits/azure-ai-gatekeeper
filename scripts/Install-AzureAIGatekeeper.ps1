<#
.SYNOPSIS
    Installs Azure AI Gatekeeper on a Windows session host. Must be run by an administrator.
.DESCRIPTION
    Works under Windows PowerShell 5.1 and PowerShell 7, interactively (Install-Windows.cmd)
    or unattended (-NonInteractive with the four gateway/Entra settings).

    Nothing on the machine is changed until every input has been checked. The script then:

      1. Checks its inputs: the folder it runs from, the Python interpreter, nssm.exe, the
         package wheel and the hash-pinned dependency lock file. Executables are resolved to
         absolute paths and refused if they sit in a location that accounts other than
         SYSTEM and Administrators can change (see Get-GkPathTrustProblems in
         Gatekeeper.Common.ps1 for the exact rules). What will be used is printed.
         The program and data folders are checked too (see Get-GkDataDirectoryState): the
         data folder must be new, empty, or carry the marker file of an earlier
         installation, and it must not be a drive root, a top-level folder or a system
         location. The configuration that will be in use - a new one, or an existing one
         that is kept - is checked with the validator inside the package wheel, so a
         configuration the service would refuse stops the installation here.
      2. Stops a previous installation (service and running per-user agents).
      3. Creates the program folder (default C:\Program Files\AzureAIGatekeeper), owned by
         Administrators, writable only by SYSTEM and Administrators, readable by Users.
         Inside it:
           venv-service\  virtual environment for the LocalSystem service. Contains this
                          package only: no pip, no third-party packages.
           venv-agent\    virtual environment for the per-user agents. Contains this package
                          and the packages in requirements\agent.txt, installed with
                          pip --require-hashes --only-binary :all:.
           bin\nssm.exe   private copy of the service wrapper that was checked in step 1.
      4. Creates the data folder (default C:\ProgramData\AzureAIGatekeeper), replaces its
         owner and access list, and writes config.toml as UTF-8 without a byte-order mark.
         Result: SYSTEM and Administrators full control; Users may read config.toml and
         nothing else; logs\ is closed to Users. An existing config.toml is kept only if
         the folder was already protected; otherwise it is set aside and a new one written.
         An existing data folder that is not owned by SYSTEM, Administrators or
         TrustedInstaller is not taken over: it is renamed to
         "<name>.untrusted-<timestamp>" and a new folder is created.
      5. Registers and starts the LocalSystem service through NSSM, and registers the
         logon task that starts an agent in each user's session.
      6. Checks the health endpoint, on the port of the configuration in use, and fails
         if the service does not answer.

    Every permission change and every external command is checked; the script stops with
    an error on the first failure.
.PARAMETER PythonExe
    Base Python 3.11+ interpreter. Default: the first python.exe on PATH (then Python
    folders under Program Files) that passes the location check.
.PARAMETER NssmExe
    Path of nssm.exe. Default: tools\nssm.exe next to this package, then PATH.
.PARAMETER NssmSha256
    Expected SHA-256 of nssm.exe. When given, a mismatch stops the installation. The hash
    of the file that is used is always printed. This script never downloads NSSM.
.PARAMETER WheelPath
    The azure_ai_gatekeeper wheel to install. Default: the single wheel in dist\.
.PARAMETER ListenPort
    Port written into a new configuration. Ignored when an existing configuration is kept;
    the port in that file is used.
.PARAMETER ProgramDataDir
    Data folder (config.toml, logs). Must not exist yet, be empty, or be the data folder of
    an earlier installation.
.PARAMETER AdoptExistingDataDir
    Accept an existing, non-empty -ProgramDataDir that has no marker file, for the data
    folder of an installation made before marker files were written. Its owner and
    permissions are replaced, so only use this for a folder that holds nothing else.
.PARAMETER WheelhouseDir
    Folder with pre-downloaded wheels for requirements\agent.txt. When given, pip runs with
    --no-index and does not contact a package index. Hashes are still enforced.
#>
[CmdletBinding()]
param(
    [string]$UpstreamBaseUrl = "",
    [string]$TenantId = "",
    [string]$ClientId = "",
    [string]$Scope = "",
    [ValidateSet("both", "apim", "api-key")]
    [string]$ApiKeyHeaderMode = "both",
    [ValidateRange(1, 65535)]
    [int]$ListenPort = 4000,
    [string]$ServiceName = "AzureAIGatekeeper",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent",
    [string]$InstallDir = "$env:ProgramFiles\AzureAIGatekeeper",
    [string]$ProgramDataDir = "$env:ProgramData\AzureAIGatekeeper",
    [string]$PythonExe = "",
    [string]$NssmExe = "",
    [string]$NssmSha256 = "",
    [string]$WheelPath = "",
    [string]$WheelhouseDir = "",
    [switch]$AdoptExistingDataDir,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "Gatekeeper.Common.ps1")

function Write-Step([string]$Text) { Write-Host $Text -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "      $Text" -ForegroundColor Green }
function Write-Info([string]$Text) { Write-Host "      $Text" }

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Azure AI Gatekeeper - Windows Installer" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

if (-not (Test-GkIsAdministrator)) {
    throw "Administrator privileges are required. Right-click Install-Windows.cmd and choose 'Run as administrator'."
}

$currentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$packageRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$ProgramDataDir = [System.IO.Path]::GetFullPath($ProgramDataDir)

# ---------------------------------------------------------------------------
# 1. Check inputs (no changes yet)
# ---------------------------------------------------------------------------
Write-Step "[1/6] Checking installation inputs..."

# The folder this script runs from supplies code that will run as SYSTEM. It may be owned
# by the administrator who unpacked it, but no other account may be able to change it.
$sourceProblems = @(Get-GkPathTrustProblems -Path $packageRoot -AdditionalTrustedSids @($currentUserSid))
if ($sourceProblems.Count -gt 0) {
    throw ("The installation files in '$packageRoot' can be changed by accounts other than SYSTEM, Administrators " +
        "and you. Unpack the release into a folder that only administrators can write to (for example a new " +
        "folder under '$env:ProgramFiles') and run the installer from there.`n  - " + ($sourceProblems -join "`n  - "))
}

if ($WheelPath) {
    if (-not (Test-Path -LiteralPath $WheelPath -PathType Leaf)) { throw "Wheel not found: $WheelPath" }
    $wheelFile = Get-Item -LiteralPath $WheelPath -Force
    Assert-GkTrustedPath -Path $wheelFile.FullName -What "Wheel" -AdditionalTrustedSids @($currentUserSid)
} else {
    $wheels = @(Get-ChildItem -LiteralPath (Join-Path $packageRoot "dist") -Filter "azure_ai_gatekeeper-*.whl" -ErrorAction SilentlyContinue)
    if ($wheels.Count -eq 0) {
        throw ("No azure_ai_gatekeeper wheel was found in '$packageRoot\dist'. Use a release package, or build one " +
            "first with 'python -m build --wheel', or pass -WheelPath.")
    }
    if ($wheels.Count -gt 1) {
        throw "More than one wheel was found in '$packageRoot\dist'. Remove the ones you do not want or pass -WheelPath."
    }
    $wheelFile = $wheels[0]
    Assert-GkTrustedPath -Path $wheelFile.FullName -What "Wheel" -AdditionalTrustedSids @($currentUserSid)
}
$wheelHash = (Get-FileHash -LiteralPath $wheelFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()

$lockFile = Join-Path $packageRoot "requirements\agent.txt"
if (-not (Test-Path -LiteralPath $lockFile -PathType Leaf)) {
    throw "Dependency lock file not found: $lockFile"
}
Assert-GkTrustedPath -Path $lockFile -What "Dependency lock file" -AdditionalTrustedSids @($currentUserSid)
$lockHash = (Get-FileHash -LiteralPath $lockFile -Algorithm SHA256).Hash.ToLowerInvariant()

if ($WheelhouseDir) {
    if (-not (Test-Path -LiteralPath $WheelhouseDir -PathType Container)) { throw "Wheelhouse folder not found: $WheelhouseDir" }
    $WheelhouseDir = (Get-Item -LiteralPath $WheelhouseDir -Force).FullName
}

$python = Resolve-GkBasePython -Requested $PythonExe
$nssm = Resolve-GkNssm -Requested $NssmExe -PackageRoot $packageRoot -ExpectedSha256 $NssmSha256 `
    -AdditionalTrustedSids @($currentUserSid)

foreach ($rejected in $python.Rejected) {
    Write-Warning "Python candidate not used: $rejected"
}
Write-Info "Python interpreter : $($python.Path) (Python $($python.Version))"
Write-Info "NSSM               : $($nssm.Path)"
if ($nssm.HashVerified) {
    Write-Info "  SHA-256          : $($nssm.Sha256) (matches -NssmSha256)"
} else {
    Write-Info "  SHA-256          : $($nssm.Sha256) (not compared; pass -NssmSha256 to enforce a known value)"
}
Write-Info "Package wheel      : $($wheelFile.FullName)"
Write-Info "  SHA-256          : $wheelHash"
Write-Info "Dependency lock    : $lockFile"
Write-Info "  SHA-256          : $lockHash"
if ($WheelhouseDir) {
    Write-Info "Dependency source  : $WheelhouseDir (offline, hashes enforced)"
} else {
    Write-Info "Dependency source  : the package index configured for pip (hashes enforced)"
}
Write-Info "Program folder     : $InstallDir"
Write-Info "Data folder        : $ProgramDataDir"

# Existing folders must not be links, and an existing program folder must be one of ours.
$installDirExists = Test-Path -LiteralPath $InstallDir
if ($installDirExists) {
    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) { throw "'$InstallDir' exists and is not a folder." }
    $existingProblems = @(Get-GkPathTrustProblems -Path $InstallDir)
    if ($existingProblems.Count -gt 0) {
        throw ("The existing program folder '$InstallDir' is not protected, so its content cannot be trusted or safely " +
            "replaced. Inspect and remove it manually, then run the installer again.`n  - " + ($existingProblems -join "`n  - "))
    }
    $hasMarker = Test-Path -LiteralPath (Join-Path $InstallDir $script:GkInstallMarkerName) -PathType Leaf
    $isEmpty = (@(Get-ChildItem -LiteralPath $InstallDir -Force).Count -eq 0)
    if (-not $hasMarker -and -not $isEmpty) {
        throw "'$InstallDir' exists, is not empty and was not created by this installer. Choose another -InstallDir or remove it."
    }
}

# The data folder is re-owned and re-permissioned below, so it must be a folder this
# product may claim: new, empty, or marked by an earlier installation, and never a drive
# root, a top-level folder or a system location.
$dataState = Get-GkDataDirectoryState -Path $ProgramDataDir -Purpose Install -InstallDir $InstallDir `
    -AllowUnmarked:$AdoptExistingDataDir
if ($dataState.Problems.Count -gt 0) {
    throw ("The data folder '$ProgramDataDir' cannot be used. Nothing has been changed.`n  - " +
        ($dataState.Problems -join "`n  - "))
}
$ProgramDataDir = $dataState.Path
$configPath = Join-Path $ProgramDataDir "config.toml"
$logDir = Join-Path $ProgramDataDir "logs"
$dataDirExists = $dataState.Exists
$moveDataDirAside = ($dataDirExists -and -not $dataState.OwnerTrusted)
$existingConfigTrusted = $false
if ($moveDataDirAside) {
    Write-Warning ("The existing data folder '$ProgramDataDir' is not owned by SYSTEM, Administrators or " +
        "TrustedInstaller, so it is not taken over. It will be renamed to '$ProgramDataDir.untrusted-<timestamp>' " +
        "and a new, empty data folder will be created; nothing in the old folder is used.")
} elseif ($dataDirExists) {
    if ($dataState.Kind -eq 'legacy-default' -or $dataState.Kind -eq 'adopted') {
        Write-Info "Data folder        : existing folder without a marker file is taken over ($($dataState.Kind))"
    }
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        $configProblems = @(Get-GkPathTrustProblems -Path $configPath)
        $existingConfigTrusted = ($configProblems.Count -eq 0)
        if (-not $existingConfigTrusted) {
            Write-Warning ("The existing configuration '$configPath' was writable by accounts other than SYSTEM and " +
                "Administrators. It will be set aside, not used:`n  - " + ($configProblems -join "`n  - "))
        }
    }
}

# Decide whether a new configuration is written, and render it now so that bad input
# stops the installation before anything is changed.
$writeNewConfig = $true
$anySettingGiven = ($UpstreamBaseUrl -or $TenantId -or $ClientId -or $Scope)
if ($existingConfigTrusted -and -not $anySettingGiven) {
    if ($NonInteractive) {
        $writeNewConfig = $false
    } else {
        $keep = Read-Host "Existing config found at $configPath. Keep existing config? [Y/n]"
        if ($keep -eq "" -or $keep -match '^[Yy]') { $writeNewConfig = $false }
    }
}

$configText = $null
if ($writeNewConfig) {
    if (-not $NonInteractive) {
        Write-Host ""
        Write-Host "Enter your Azure AI Gateway and Microsoft Entra ID settings:" -ForegroundColor Yellow
        if (-not $UpstreamBaseUrl) { $UpstreamBaseUrl = Read-Host "  Azure AI Gateway URL (https://...)" }
        if (-not $TenantId)        { $TenantId = Read-Host "  Entra ID tenant ID (GUID or verified domain)" }
        if (-not $ClientId)        { $ClientId = Read-Host "  Entra ID public client application ID (GUID)" }
        if (-not $Scope)           { $Scope = Read-Host "  Entra ID API scope (e.g. api://<gateway-app-id>/AI.Access)" }
    }
    $missing = @()
    if (-not $UpstreamBaseUrl.Trim()) { $missing += "-UpstreamBaseUrl" }
    if (-not $TenantId.Trim())        { $missing += "-TenantId" }
    if (-not $ClientId.Trim())        { $missing += "-ClientId" }
    if (-not $Scope.Trim())           { $missing += "-Scope" }
    if ($missing.Count -gt 0) {
        throw ("A new configuration is needed but these settings are missing: $($missing -join ', '). " +
            "No placeholder values are written, because the service would send user tokens to whatever host is configured.")
    }
    $configText = New-GkConfigToml -UpstreamBaseUrl $UpstreamBaseUrl.Trim() -TenantId $TenantId.Trim() `
        -ClientId $ClientId.Trim() -Scope $Scope.Trim() -ApiKeyHeaderMode $ApiKeyHeaderMode -ListenPort $ListenPort
    # Checked with the validator in the package wheel, run by the interpreter accepted
    # above. Both files have passed the location checks; nothing is installed yet.
    $configCheck = Test-GkConfigWithPackage -PythonExe $python.Path -WheelPath $wheelFile.FullName -ConfigText $configText
    if (-not $configCheck.Ok) {
        throw ("The settings given do not make a configuration the service accepts. Nothing has been changed.`n" +
            "  $($configCheck.Message)`n" +
            "Correct -UpstreamBaseUrl (an https:// URL without user name, password, query or fragment), " +
            "-TenantId, -ClientId, -Scope or -ListenPort and run the installer again.")
    }
    Write-Info "Configuration      : a new config.toml will be written (checked with the packaged validator)"
} else {
    $configCheck = Test-GkConfigWithPackage -PythonExe $python.Path -WheelPath $wheelFile.FullName -ConfigPath $configPath
    if (-not $configCheck.Ok) {
        throw ("The existing configuration '$configPath' would be refused by the version being installed. " +
            "Nothing has been changed; the installed version keeps running.`n" +
            "  $($configCheck.Message)`n" +
            "Either edit that file as an administrator - in [proxy], upstream_base_url must be an https:// URL, " +
            "verify_tls must be true (or absent), listen_host must be `"127.0.0.1`", and every value must have the " +
            "type shown in config.example.toml - or run the installer with -UpstreamBaseUrl, -TenantId, -ClientId " +
            "and -Scope to have a new configuration written. Then run the installer again.")
    }
    Write-Info "Configuration      : the existing config.toml is kept (it was already protected; checked with the packaged validator)"
    if ($PSBoundParameters.ContainsKey('ListenPort') -and $ListenPort -ne $configCheck.ListenPort) {
        Write-Warning ("-ListenPort $ListenPort is ignored because the existing configuration is kept; it sets " +
            "listen_port = $($configCheck.ListenPort). Edit '$configPath' to change the port.")
    }
}
# The port of the configuration that will actually be in use.
$effectivePort = $configCheck.ListenPort
Write-Info "Listening port     : $effectivePort"
if ($null -eq (ConvertTo-GkConfigPointerText -ConfigPath $configPath)) {
    Write-Warning ("The path '$configPath' contains characters that Check-MyProxy.cmd cannot pass on. Users will " +
        "have to be given the command line with --config, or choose another -ProgramDataDir.")
}
Write-Ok "Inputs accepted."

# ---------------------------------------------------------------------------
# 2. Stop a previous installation
# ---------------------------------------------------------------------------
Write-Step "[2/6] Stopping any previous installation..."
$installedNssm = Join-Path $InstallDir "bin\nssm.exe"
$nssmForRemoval = $nssm.Path
if ($installDirExists -and (Test-Path -LiteralPath $installedNssm -PathType Leaf)) { $nssmForRemoval = $installedNssm }
if (Remove-GkService -ServiceName $ServiceName -NssmExe $nssmForRemoval) {
    Write-Info "Removed existing service '$ServiceName'."
}
$stoppedAgents = Stop-GkAgentProcesses
if ($stoppedAgents -gt 0) {
    Write-Info "Stopped $stoppedAgents running per-user agent process(es). They start again at next logon or via Check-MyProxy.cmd."
}
Write-Ok "Done."

# ---------------------------------------------------------------------------
# 3. Program folder and virtual environments
# ---------------------------------------------------------------------------
Write-Step "[3/6] Creating the protected program folder and virtual environments..."
if ($installDirExists) {
    $removedOld = $false
    for ($attempt = 1; $attempt -le 5 -and -not $removedOld; $attempt++) {
        try {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction Stop
            $removedOld = $true
        } catch {
            if ($attempt -eq 5) { throw "Could not remove the previous program folder '$InstallDir': $($_.Exception.Message)" }
            Start-Sleep -Seconds 1
        }
    }
}
New-Item -ItemType Directory -Path $InstallDir | Out-Null
Protect-GkInstallDirectory -Path $InstallDir
Assert-GkTrustedPath -Path $InstallDir -What "Program folder"
Write-GkUtf8NoBom -Path (Join-Path $InstallDir $script:GkInstallMarkerName) -Text "Created by Install-AzureAIGatekeeper.ps1`r`n"

$binDir = Join-Path $InstallDir "bin"
$pkgDir = Join-Path $InstallDir "pkg"
$scriptsDir = Join-Path $InstallDir "scripts"
New-Item -ItemType Directory -Path $binDir, $pkgDir, $scriptsDir | Out-Null

# Copy the checked inputs into the protected folder and confirm the copies are identical.
$nssmInstalled = Join-Path $binDir "nssm.exe"
$wheelInstalled = Join-Path $pkgDir $wheelFile.Name
$lockInstalled = Join-Path $pkgDir "agent.txt"
Copy-Item -LiteralPath $nssm.Path -Destination $nssmInstalled
Copy-Item -LiteralPath $wheelFile.FullName -Destination $wheelInstalled
Copy-Item -LiteralPath $lockFile -Destination $lockInstalled
$copies = @(
    @{ Path = $nssmInstalled; Hash = $nssm.Sha256; Name = "nssm.exe" },
    @{ Path = $wheelInstalled; Hash = $wheelHash; Name = "the package wheel" },
    @{ Path = $lockInstalled; Hash = $lockHash; Name = "the dependency lock file" }
)
foreach ($copy in $copies) {
    $actual = (Get-FileHash -LiteralPath $copy.Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $copy.Hash) {
        throw "The copy of $($copy.Name) in '$InstallDir' does not match the file that was checked (it changed during installation)."
    }
}
foreach ($name in @("Check-MyProxy.cmd", "Uninstall-Windows.cmd")) {
    $src = Join-Path $packageRoot $name
    if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Item -LiteralPath $src -Destination (Join-Path $InstallDir $name) }
}
foreach ($name in @("uninstall.ps1", "Gatekeeper.Common.ps1")) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $scriptsDir $name)
}
# Tells Check-MyProxy.cmd which configuration this installation uses (it passes --config).
if (Write-GkConfigPointer -InstallDir $InstallDir -ConfigPath $configPath) {
    Write-Info "Recorded the configuration path for Check-MyProxy.cmd in '$InstallDir\$($script:GkConfigPointerName)'."
}

$agentVenv = Join-Path $InstallDir "venv-agent"
$serviceVenv = Join-Path $InstallDir "venv-service"
$agentPython = Join-Path $agentVenv "Scripts\python.exe"
$agentPythonw = Join-Path $agentVenv "Scripts\pythonw.exe"
$servicePython = Join-Path $serviceVenv "Scripts\python.exe"

Write-Info "Creating the agent environment and installing hash-pinned dependencies (this can take a few minutes)..."
[void](Invoke-GkNative -FilePath $python.Path -ArgumentList @("-I", "-m", "venv", $agentVenv) -What "Creating the agent virtual environment")
$pipCommon = @("-I", "-m", "pip", "--disable-pip-version-check", "--no-input")
$depArgs = $pipCommon + @("install", "--require-hashes", "--only-binary", ":all:", "--no-warn-script-location")
if ($WheelhouseDir) { $depArgs += @("--no-index", "--find-links", $WheelhouseDir) }
$depArgs += @("-r", $lockInstalled)
[void](Invoke-GkNative -FilePath $agentPython -ArgumentList $depArgs -What "Installing the agent dependencies with --require-hashes")
[void](Invoke-GkNative -FilePath $agentPython -ArgumentList ($pipCommon + @("install", "--no-deps", "--no-index", $wheelInstalled)) `
    -What "Installing the package into the agent environment")
[void](Invoke-GkNative -FilePath $agentPython -ArgumentList ($pipCommon + @("check")) -What "Checking the agent environment for missing or conflicting packages")
[void](Invoke-GkNative -FilePath $agentPython -ArgumentList @("-I", "-c", "import azure_ai_gatekeeper, msal") `
    -What "Importing the package and MSAL in the agent environment")

Write-Info "Creating the service environment (this package only, no third-party packages)..."
[void](Invoke-GkNative -FilePath $python.Path -ArgumentList @("-I", "-m", "venv", "--without-pip", $serviceVenv) `
    -What "Creating the service virtual environment")
[void](Invoke-GkNative -FilePath $agentPython -ArgumentList ($pipCommon + @("--python", $servicePython, "install", "--no-deps", "--no-index", $wheelInstalled)) `
    -What "Installing the package into the service environment")
$installedVersion = (Invoke-GkNative -FilePath $servicePython -ArgumentList @("-I", "-c", "import azure_ai_gatekeeper; print(azure_ai_gatekeeper.__version__)") `
    -What "Importing the package in the service environment").Trim()

foreach ($p in @($servicePython, $agentPythonw, $nssmInstalled)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Expected file is missing after installation: $p" }
    Assert-GkTrustedPath -Path $p -What "Installed file"
}
Write-Ok "azure-ai-gatekeeper $installedVersion installed in $InstallDir"

# ---------------------------------------------------------------------------
# 4. Data folder and configuration
# ---------------------------------------------------------------------------
Write-Step "[4/6] Protecting $ProgramDataDir and writing the configuration..."
if ($moveDataDirAside) {
    $asideDir = Move-GkDirectoryAside -Path $ProgramDataDir -Suffix "untrusted"
    Write-Warning ("The previous data folder was not owned by SYSTEM, Administrators or TrustedInstaller. It was " +
        "moved aside, unchanged, to '$asideDir' and a new data folder is created. Review the old folder and delete it.")
    $dataDirExists = $false
}
if (-not $dataDirExists) {
    New-Item -ItemType Directory -Path $ProgramDataDir | Out-Null
}
# Lock the folder (and whatever is already in it) before anything is written into it.
Protect-GkDataDirectory -Path $ProgramDataDir
Write-GkDataMarker -Path $ProgramDataDir
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir | Out-Null
}

if ((Test-Path -LiteralPath $configPath -PathType Leaf) -and -not $existingConfigTrusted) {
    $aside = Join-Path $ProgramDataDir ("config.toml.untrusted-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
    Move-Item -LiteralPath $configPath -Destination $aside
    Write-Warning "The previous, unprotected configuration was moved to '$aside' (administrators only). Review and delete it."
}

if ($writeNewConfig) {
    $tempConfig = Join-Path $ProgramDataDir ("config.toml.new-" + [guid]::NewGuid().ToString("N"))
    Write-GkUtf8NoBom -Path $tempConfig -Text $configText
    Move-Item -LiteralPath $tempConfig -Destination $configPath -Force
} else {
    if (Remove-GkUtf8Bom -Path $configPath) {
        Write-Warning "The existing config.toml started with a UTF-8 byte-order mark, which the service cannot parse. The mark was removed."
    }
}

# Apply the final permissions (this is what gives Users read access to config.toml) and verify.
Protect-GkDataDirectory -Path $ProgramDataDir
Assert-GkTrustedPath -Path $configPath -What "Configuration file"
if (Test-GkUtf8Bom -Path $configPath) {
    throw "'$configPath' starts with a UTF-8 byte-order mark; the service would not be able to read it."
}
[void](Invoke-GkNative -FilePath $servicePython `
    -ArgumentList @("-I", "-c", "import sys; import azure_ai_gatekeeper.config as c; cfg = (getattr(c, 'load_trusted_config', None) or c.load_config)(sys.argv[1]); v = getattr(c, 'validate_service_config', None); v and v(cfg)", $configPath) `
    -What "Loading '$configPath' with the installed package")
Write-Ok "Configuration is in place, parses, and is writable only by SYSTEM and Administrators."

# ---------------------------------------------------------------------------
# 5. Service and logon task
# ---------------------------------------------------------------------------
Write-Step "[5/6] Registering the '$ServiceName' service and the '$TaskName' logon task..."
$nssmEncoding = [System.Text.Encoding]::Unicode
# -I: isolated mode. The interpreter ignores PYTHON* environment variables, the per-user
# site-packages folder and the working directory when it builds its import path.
$serviceArguments = Join-GkNativeArguments -ArgumentList @("-I", "-m", "azure_ai_gatekeeper", "--config", $configPath, "service")
$nssmSteps = @(
    @("install", $ServiceName, $servicePython),
    @("set", $ServiceName, "AppParameters", $serviceArguments),
    @("set", $ServiceName, "AppDirectory", $InstallDir),
    @("set", $ServiceName, "DisplayName", "Azure AI Gatekeeper"),
    @("set", $ServiceName, "Description", "Loopback proxy for Azure AI Gateway that adds each user's Microsoft Entra ID token."),
    @("set", $ServiceName, "Start", "SERVICE_AUTO_START"),
    @("set", $ServiceName, "ObjectName", "LocalSystem"),
    @("set", $ServiceName, "AppStdout", (Join-Path $logDir "service-stdout.log")),
    @("set", $ServiceName, "AppStderr", (Join-Path $logDir "service-stderr.log")),
    @("set", $ServiceName, "AppRotateFiles", "1"),
    @("set", $ServiceName, "AppRotateBytes", "10485760"),
    @("set", $ServiceName, "AppRestartDelay", "3000")
)
foreach ($step in $nssmSteps) {
    [void](Invoke-GkNative -FilePath $nssmInstalled -ArgumentList $step -OutputEncoding $nssmEncoding `
        -What "NSSM '$($step[0]) $($step[2])' for service '$ServiceName'")
}
Write-Info "Service registered: `"$servicePython`" $serviceArguments"

& (Join-Path $PSScriptRoot "install-agent-logon-task.ps1") `
    -PythonwExe $agentPythonw `
    -ConfigPath $configPath `
    -TaskName $TaskName

# ---------------------------------------------------------------------------
# 6. Start and verify
# ---------------------------------------------------------------------------
Write-Step "[6/6] Starting the service and checking the health endpoint..."
Start-Service -Name $ServiceName
$healthUrl = "http://127.0.0.1:$effectivePort/_proxy/health"
$healthy = $false
$lastError = ""
for ($attempt = 1; $attempt -le 15 -and -not $healthy; $attempt++) {
    Start-Sleep -Seconds 1
    try {
        $health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 5
        $healthy = $true
    } catch {
        $lastError = $_.Exception.Message
    }
}
if (-not $healthy) {
    $state = (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
    throw ("The service was registered but did not answer on $healthUrl within 15 seconds (service state: $state; " +
        "last error: $lastError). See the logs in '$logDir' and the configuration in '$configPath'.")
}
Write-Ok "Health check answered: status=$($health.status)"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Installation complete" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "Proxy URL (all users):         http://127.0.0.1:$effectivePort"
Write-Host "Program folder:                $InstallDir"
Write-Host "Config file (admin-only edit): $configPath"
Write-Host "Service logs (admin-only):     $logDir"
Write-Host ""
Write-Host "For end users:"
Write-Host "  - At the next Windows logon the per-user sign-in agent starts automatically."
Write-Host "  - Users who are logged on now can run `"$InstallDir\Check-MyProxy.cmd`" to start it and verify."
Write-Host "  - Point any AI harness at http://127.0.0.1:$effectivePort with its gateway API key."
Write-Host ""
Write-Host "To uninstall: `"$InstallDir\Uninstall-Windows.cmd`" (add -Purge to scripts\uninstall.ps1 to also remove config, logs and token caches)."
if ($ProgramDataDir -ine (Join-Path $env:ProgramData "AzureAIGatekeeper")) {
    Write-Host "This installation uses a custom data folder: pass -ProgramDataDir `"$ProgramDataDir`" to scripts\uninstall.ps1 -Purge."
}
